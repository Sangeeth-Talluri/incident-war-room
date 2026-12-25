"""Production webhook server (stdlib only).

Endpoints:
  GET  /health            liveness + agent roster
  GET  /ready             readiness (graph/audit checks)
  GET  /metrics           Prometheus text metrics
  POST /webhook/{source}  pagerduty|generic|slack|teams trigger
  GET  /api/scenarios                 list scenario library
  POST /api/scenarios                 register a custom scenario
  GET  /api/scenarios/{id}            one scenario (full fixture)
  POST /api/scenarios/{id}/run        fire simulated alarm, graded result
  POST /api/alarms/test               scenario alarm test or payload replay
  POST /api/alarms/replay             replay a raw webhook payload
  GET  /api/alarms/history            recent alarm tests / replays

Production behaviors: structured JSON logging, idempotency keys
(Idempotency-Key header or incident id+source), per-IP rate limiting,
body size cap, RBAC bearer tokens (when configured), graceful errors.
Nothing executes on production: gated actions stay pending approval.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .integrators import build_integrators
from .config import can, load_config, role_for_token
from .connectors import PARSERS, default_mock_connectors
from .graph import KnowledgeGraph
from .pipeline import run_pipeline
from .scenarios import Scenario, ScenarioRegistry, run_alarm_test, run_scenario

VERSION = "1.3.0"

log = logging.getLogger("incident_war_room")
if not log.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter('{"ts":"%(asctime)s","level":"%(levelname)s","msg":%(message)r}'))
    log.addHandler(handler)
    log.setLevel(logging.INFO)


class ServerState:
    def __init__(self, config, graph, audit_path, connectors=None):
        self.config, self.graph, self.audit_path = config, graph, audit_path
        self.connectors = connectors
        self.lock = threading.Lock()
        self.idempotency: dict[str, dict] = {}
        self.rate: dict[str, deque] = defaultdict(deque)
        self.metrics = {"requests_total": 0, "webhooks_total": 0, "errors_total": 0,
                        "idempotent_replays_total": 0, "rate_limited_total": 0,
                        "agent_runs_total": 0, "gated_actions_total": 0,
                        "scenarios_run_total": 0, "scenario_pass_total": 0,
                        "scenario_fail_total": 0, "alarms_tested_total": 0}
        self.scenarios = ScenarioRegistry()
        self.alarm_history: list[dict] = []

    def record_alarm(self, entry: dict) -> None:
        with self.lock:
            self.alarm_history.append(entry)
            del self.alarm_history[:-100]  # keep last 100

    def rate_limited(self, ip: str) -> bool:
        limit = int(self.config.get("server", {}).get("rate_limit_per_minute", 60))
        now = time.monotonic()
        with self.lock:
            window = self.rate[ip]
            while window and now - window[0] > 60:
                window.popleft()
            if len(window) >= limit:
                self.metrics["rate_limited_total"] += 1
                return True
            window.append(now)
            return False


def make_handler(state: ServerState):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, obj, content_type="application/json"):
            body = obj.encode() if isinstance(obj, str) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _role(self):
            auth = self.headers.get("Authorization", "")
            token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            return role_for_token(state.config, token)

        def do_GET(self):
            with state.lock:
                state.metrics["requests_total"] += 1
            path = self.path.rstrip("/") or "/"
            if path in ("/", "/health"):
                return self._send(200, {"ok": True, "service": "incident-war-room",
                                        "version": VERSION,
                                        "agents": ["context", "telemetry", "logs", "metrics",
                                                   "deploys", "tracing", "correlation", "reasoning",
                                                   "claim_checker", "containment",
                                                   "verification", "comms", "audit"],
                                        "endpoints": ["/health", "/ready", "/metrics",
                                                      "/webhook/pagerduty", "/webhook/generic",
                                                      "/webhook/slack", "/webhook/teams",
                                                      "/api/scenarios",
                                                      "/api/scenarios/{id}/run",
                                                      "/api/alarms/test",
                                                      "/api/alarms/replay",
                                                      "/api/alarms/history"]})
            if path == "/api/scenarios":
                if not can(state.config, self._role(), "read"):
                    return self._send(403, {"error": "forbidden"})
                items = [s.to_dict(full=False) for s in state.scenarios.list()]
                return self._send(200, {"scenarios": items, "count": len(items)})
            if path.startswith("/api/scenarios/"):
                if not can(state.config, self._role(), "read"):
                    return self._send(403, {"error": "forbidden"})
                scenario = state.scenarios.get(path.rsplit("/", 1)[-1])
                if scenario is None:
                    return self._send(404, {"error": "unknown scenario"})
                return self._send(200, scenario.to_dict())
            if path == "/api/alarms/history":
                if not can(state.config, self._role(), "read"):
                    return self._send(403, {"error": "forbidden"})
                with state.lock:
                    history = list(state.alarm_history)
                return self._send(200, {"history": history, "count": len(history)})
            if path == "/ready":
                checks = {"graph_loaded": state.graph is not None,
                          "audit_writable": Path(state.audit_path).parent.exists()}
                return self._send(200 if all(checks.values()) else 503,
                                  {"ready": all(checks.values()), "checks": checks})
            if path == "/metrics":
                if not can(state.config, self._role(), "read"):
                    return self._send(403, {"error": "forbidden"})
                lines = [f"war_room_{k} {v}" for k, v in sorted(state.metrics.items())]
                return self._send(200, "\n".join(lines) + "\n", "text/plain; version=0.0.4")
            return self._send(404, {"error": "not found"})

        def _run_alarm(self, fn, kind, scenario_id=None):
            try:
                out = fn()
            except (ValueError, TypeError) as exc:
                return self._send(400, {"error": str(exc)})
            except Exception as exc:
                with state.lock:
                    state.metrics["errors_total"] += 1
                log.error(json.dumps({"event": "alarm_error", "error": str(exc)}))
                return self._send(500, {"error": "alarm test failed", "detail": str(exc)})
            evaluation = out.get("evaluation") or {}
            with state.lock:
                state.metrics["alarms_tested_total"] += 1
                state.metrics["agent_runs_total"] += len(
                    out["result"]["agents"]["run"])
                if kind == "scenario" or scenario_id:
                    state.metrics["scenarios_run_total"] += 1
                    key = ("scenario_pass_total" if evaluation.get("pass")
                           else "scenario_fail_total")
                    state.metrics[key] += 1
            state.record_alarm({
                "kind": kind, "scenario_id": scenario_id,
                "source": out.get("source"), "pass": evaluation.get("pass"),
                "root_cause": evaluation.get("root_cause"),
                "suggested_action": out["result"]["report"]["suggested_action"],
                "incident_id": out["result"]["trigger"]["incident_id"]})
            log.info(json.dumps({"event": "alarm_tested", "kind": kind,
                                 "scenario_id": scenario_id,
                                 "pass": evaluation.get("pass")}))
            return self._send(200, out)

        def do_POST(self):
            with state.lock:
                state.metrics["requests_total"] += 1
            if state.rate_limited(self.client_address[0]):
                return self._send(429, {"error": "rate limited"})
            if not can(state.config, self._role(), "trigger"):
                return self._send(403, {"error": "forbidden: trigger permission required"})
            path = self.path.rstrip("/") or "/"
            length = int(self.headers.get("Content-Length") or 0)
            max_body = int(state.config.get("server", {}).get("max_body_bytes", 1048576))
            if length > max_body:
                return self._send(413, {"error": "body too large"})
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "invalid JSON"})
            if not isinstance(payload, dict):
                return self._send(400, {"error": "JSON object required"})
            # --- Scenario API + alarm simulator ---
            if path == "/api/scenarios":
                try:
                    scenario = state.scenarios.add(
                        Scenario.from_dict(payload),
                        replace=bool(payload.get("replace")))
                except (ValueError, TypeError) as exc:
                    return self._send(400, {"error": str(exc)})
                return self._send(201, scenario.to_dict())
            if path.startswith("/api/scenarios/") and path.endswith("/run"):
                scenario_id = path.split("/")[3]
                scenario = state.scenarios.get(scenario_id)
                if scenario is None:
                    return self._send(404, {"error": "unknown scenario"})
                return self._run_alarm(lambda: run_scenario(
                    scenario, source=str(payload.get("source", "pagerduty")),
                    audit_path=state.audit_path, config=state.config),
                    kind="scenario", scenario_id=scenario_id)
            if path in ("/api/alarms/test", "/api/alarms/replay",
                        "/api/webhooks/replay"):
                scenario = None
                if payload.get("scenario_id"):
                    scenario = state.scenarios.get(str(payload["scenario_id"]))
                    if scenario is None:
                        return self._send(404, {"error": "unknown scenario"})
                return self._run_alarm(lambda: run_alarm_test(
                    source=str(payload.get("source", "pagerduty")),
                    scenario=scenario, payload=payload.get("payload"),
                    telemetry=payload.get("telemetry"), graph=payload.get("graph"),
                    expected=payload.get("expected"),
                    audit_path=state.audit_path, config=state.config),
                    kind="alarm_test" if path.endswith("/test") else "replay",
                    scenario_id=payload.get("scenario_id"))
            source = path.rsplit("/", 1)[-1]
            parser = PARSERS.get(source)
            if parser is None or "/webhook/" not in path:
                return self._send(404, {"error": f"unknown source {source}"})
            trigger = parser(payload)
            idem_key = (self.headers.get("Idempotency-Key")
                        or hashlib.sha256(f"{source}:{trigger.incident_id}".encode()).hexdigest())
            with state.lock:
                cached = state.idempotency.get(idem_key)
                if cached is not None:
                    state.metrics["idempotent_replays_total"] += 1
            if cached is not None:
                return self._send(200, {**cached, "idempotent_replay": True})
            try:
                connectors = state.connectors
                if connectors is None:
                    connectors = build_integrators(state.config) or default_mock_connectors()
                result = run_pipeline(trigger, graph=state.graph, connectors=connectors,
                                      audit_path=state.audit_path, config=state.config)
            except Exception as exc:
                with state.lock:
                    state.metrics["errors_total"] += 1
                log.error(json.dumps({"event": "pipeline_error", "error": str(exc)}))
                return self._send(500, {"error": "pipeline failed", "detail": str(exc)})
            with state.lock:
                state.metrics["webhooks_total"] += 1
                state.metrics["agent_runs_total"] += len(result["agents"]["run"])
                if result.get("gated_action"):
                    state.metrics["gated_actions_total"] += 1
                state.idempotency[idem_key] = result
            log.info(json.dumps({"event": "webhook_processed", "source": source,
                                 "incident_id": trigger.incident_id,
                                 "suggested_action": result["report"]["suggested_action"]}))
            return self._send(200, result)

        def log_message(self, *args):
            pass

    return Handler


def serve(port=8080, graph_path=None, audit_path="audit.jsonl", config=None, host="0.0.0.0"):
    config = config or load_config()
    if graph_path is None:
        graph_path = config.get("graph", {}).get("path")
    graph = None
    if graph_path and Path(graph_path).exists():
        graph = KnowledgeGraph.from_dict(json.loads(Path(graph_path).read_text()))
    state = ServerState(config, graph, audit_path)
    server = ThreadingHTTPServer((host, port), make_handler(state))
    print(f"incident-war-room v{VERSION} listening on {host}:{port}  "
          f"POST /webhook/pagerduty  GET /api/scenarios  POST /api/alarms/test")
    server.serve_forever()
