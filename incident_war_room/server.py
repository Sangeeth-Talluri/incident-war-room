"""Production webhook server (stdlib only).

Endpoints:
  GET  /health            liveness + agent roster
  GET  /ready             readiness (graph/audit checks)
  GET  /metrics           Prometheus text metrics
  POST /webhook/{source}  pagerduty|generic|slack|teams trigger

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

from .adapters import build_adapters
from .config import can, load_config, role_for_token
from .connectors import PARSERS, default_mock_connectors
from .graph import KnowledgeGraph
from .pipeline import run_pipeline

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
                        "agent_runs_total": 0, "gated_actions_total": 0}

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
                                        "version": "1.0.0",
                                        "agents": ["context", "telemetry", "logs", "metrics",
                                                   "deploys", "correlation", "reasoning",
                                                   "containment", "verification", "comms", "audit"],
                                        "endpoints": ["/health", "/ready", "/metrics",
                                                      "/webhook/pagerduty", "/webhook/generic",
                                                      "/webhook/slack", "/webhook/teams"]})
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

        def do_POST(self):
            with state.lock:
                state.metrics["requests_total"] += 1
            if state.rate_limited(self.client_address[0]):
                return self._send(429, {"error": "rate limited"})
            if not can(state.config, self._role(), "trigger"):
                return self._send(403, {"error": "forbidden: trigger permission required"})
            source = self.path.rstrip("/").rsplit("/", 1)[-1]
            parser = PARSERS.get(source)
            if parser is None or "/webhook/" not in self.path:
                return self._send(404, {"error": f"unknown source {source}"})
            length = int(self.headers.get("Content-Length") or 0)
            max_body = int(state.config.get("server", {}).get("max_body_bytes", 1048576))
            if length > max_body:
                return self._send(413, {"error": "body too large"})
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "invalid JSON"})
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
                    connectors = build_adapters(state.config) or default_mock_connectors()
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
    print(f"incident-war-room v1.0.0 listening on {host}:{port}  POST /webhook/pagerduty  GET /health /metrics")
    server.serve_forever()
