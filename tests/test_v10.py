import json
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from incident_war_room import (Agent, AgentResult, Blackboard, KnowledgeGraph,
                               Orchestrator, WarRoom, agent, build_adapter,
                               can, default_agents, load_config, normalize,
                               parse_yaml_subset, role_for_token)
from incident_war_room.adapters import ADAPTER_CATALOG
from incident_war_room.agents import CorrelationAgent, LogsAgent
from incident_war_room.connectors import MockConnector, parse_pagerduty
from incident_war_room.core import Finding
from incident_war_room.pipeline import run_pipeline
from incident_war_room.server import ServerState, make_handler

GRAPH = {"nodes": [
    {"id": "checkout-api", "owner": "payments", "tier": 1, "runbooks": ["rb.md"],
     "slo": {"availability": 99.9, "p99_ms": 800},
     "recent_deploys": [{"version": "v2", "minutes_before_incident": 9}]},
    {"id": "payments-db", "kind": "database", "owner": "data", "tier": 1},
    {"id": "web", "owner": "web-team", "tier": 1}],
 "edges": [{"source": "checkout-api", "target": "payments-db"},
           {"source": "web", "target": "checkout-api"}]}

TELEMETRY = {"logs": ["ERROR connection refused to payments-db", "ERROR timeout"],
             "metrics": {"error_rate": 0.18, "p99_latency_ms": 2400},
             "deploys": [{"version": "v2", "minutes_before_incident": 9, "config_change": True}]}


def run_demo(tmp, **kw):
    trigger = parse_pagerduty({"event": {"data": {"id": "P1", "title": "5xx",
                               "service": {"summary": "checkout-api"}}}})
    return run_pipeline(trigger, graph=KnowledgeGraph.from_dict(GRAPH),
                        connectors=[MockConnector("mock", "context", TELEMETRY)],
                        audit_path=Path(tmp) / "a.jsonl", **kw)


class MultiAgentTests(unittest.TestCase):
    def test_thirteen_agents_run_in_stages(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_demo(tmp)
            self.assertEqual(r["agents"]["run"],
                             ["context", "telemetry", "logs", "metrics", "deploys", "tracing",
                              "correlation", "reasoning", "claim_checker", "containment",
                              "verification", "comms", "audit"])
            stages = [s["stage"] for s in r["agents"]["trace"]]
            self.assertEqual(stages, sorted(stages))
            self.assertTrue(all(s["status"] == "ok" for s in r["agents"]["trace"]))
            self.assertTrue(r["agents"]["messages"])
            self.assertTrue(r["agents"]["blackboard_writes"])
            self.assertTrue(r["audit_valid"])

    def test_correlation_creates_new_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_demo(tmp)
            signals = {f["signal"] for f in r["report"]["findings"]}
            self.assertIn("correlated_downstream_failure", signals)
            self.assertIn("suspect_dependency_named_in_logs", signals)
            self.assertEqual(r["correlation"]["suspects_named_in_logs"], ["payments-db"])

    def test_containment_verification_comms(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_demo(tmp)
            self.assertEqual(r["report"]["suggested_action"], "propose_rollback")
            actions = [o["action"] for o in r["containment_plan"]["options"]]
            self.assertIn("rollback_deploy", actions)
            self.assertTrue(all(o["requires_approval"] for o in r["containment_plan"]["options"]))
            self.assertFalse(r["verification"]["recovered"])
            self.assertIn("checkout-api", r["comms_draft"])
            self.assertEqual(r["gated_action"]["status"], "pending_human_approval")
            self.assertGreater(r["slo_burn"]["error_budget_burn_rate"], 100)

    def test_agent_failure_degrades_not_kills(self):
        class Boom(Agent):
            name, role = "boom", "exploding specialist"
            def run(self, board):
                raise RuntimeError("kaboom")
        with tempfile.TemporaryDirectory() as tmp:
            r = run_demo(tmp, extra_agents=[Boom(retries=1)])
            boom = [s for s in r["agents"]["trace"] if s["agent"] == "boom"][0]
            self.assertEqual(boom["status"], "failed")
            self.assertEqual(boom["attempts"], 2)
            self.assertTrue(r["audit_valid"])

    def test_agent_timeout(self):
        class Slow(Agent):
            name, role = "slow", "slow specialist"
            def run(self, board):
                time.sleep(2)
                return AgentResult(self.name, "ok", "late")
        result = Slow(timeout_s=0.1, retries=0).execute(Blackboard("i", "svc"))
        self.assertEqual(result.status, "timeout")

    def test_llm_fallback_when_model_fails(self):
        class BadLLM:
            def complete(self, role, prompt):
                raise RuntimeError("quota")
        agents = default_agents(llm=BadLLM())
        orch = Orchestrator(agents)
        out = orch.run("inc-1", "checkout-api")
        self.assertTrue(out["summary"])  # deterministic fallback summary

    def test_custom_agent_via_sdk_decorator(self):
        @agent("queue", role="queue analyst", capabilities=("backlog",))
        def queue_agent(board):
            board.put("queue_checked", True, "queue")
            return AgentResult("queue", "ok", "queue checked")
        with tempfile.TemporaryDirectory() as tmp:
            room = WarRoom(graph=KnowledgeGraph.from_dict(GRAPH),
                           audit_path=str(Path(tmp) / "a.jsonl"))
            room.add_connector(MockConnector("mock", "context", TELEMETRY))
            room.add_agent(queue_agent)
            r = room.handle({"service": "checkout-api", "title": "5xx"})
            self.assertIn("queue", r["agents"]["run"])


class AdapterTests(unittest.TestCase):
    def test_catalog_covers_all_clouds(self):
        clouds = {m["cloud"] for m in ADAPTER_CATALOG.values()}
        self.assertTrue({"aws", "gcp", "azure", "oracle", "on-prem", "generic"} <= clouds)
        for name in ADAPTER_CATALOG:
            adapter = build_adapter(name, {"mode": "mock", "data": TELEMETRY})
            self.assertEqual(adapter.name, name)

    def test_normalize_cloud_shapes(self):
        gcp = {"data": {"logs": [{"textPayload": "ERROR timeout"}],
                        "timeSeries": [{"metric": "error_ratio",
                                        "points": [{"value": 0.2}]}]}}
        out = normalize(gcp)
        self.assertEqual(out["logs"], ["ERROR timeout"])
        self.assertEqual(out["metrics"]["error_rate"], 0.2)
        azure = {"value": {"metrics": {"cpu_utilization": 95}}}
        self.assertEqual(normalize(azure)["metrics"]["cpu_percent"], 95.0)


class ConfigTests(unittest.TestCase):
    def test_yaml_subset_and_rbac(self):
        cfg = parse_yaml_subset(
            "server:\n  port: 9090\n  rate_limit_per_minute: 30\n"
            "llm:\n  enabled: false\nadapters:\n  prometheus:\n    mode: mock\n")
        self.assertEqual(cfg["server"]["port"], 9090)
        self.assertEqual(cfg["adapters"]["prometheus"]["mode"], "mock")
        config = load_config()
        config["rbac"]["tokens"] = {"tok-approve": "approver", "tok-view": "viewer"}
        self.assertEqual(role_for_token(config, "tok-approve"), "approver")
        self.assertTrue(can(config, "approver", "approve"))
        self.assertFalse(can(config, "viewer", "trigger"))
        self.assertFalse(can(config, None, "trigger"))


class ServerTests(unittest.TestCase):
    def _serve(self, tmp, config=None):
        config = config or load_config()
        state = ServerState(config, KnowledgeGraph.from_dict(GRAPH),
                            str(Path(tmp) / "a.jsonl"),
                            connectors=[MockConnector("mock", "context", TELEMETRY)])
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, f"http://127.0.0.1:{server.server_address[1]}"

    def test_health_metrics_webhook_idempotency(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, base = self._serve(tmp)
            try:
                health = json.loads(urllib.request.urlopen(base + "/health").read())
                self.assertTrue(health["ok"])
                self.assertEqual(len(health["agents"]), 13)
                payload = json.dumps({"event": {"data": {"id": "P9", "title": "5xx",
                                          "service": {"summary": "checkout-api"}}}}).encode()
                req = urllib.request.Request(base + "/webhook/pagerduty", data=payload,
                                             headers={"Content-Type": "application/json",
                                                      "Idempotency-Key": "key-1"})
                first = json.loads(urllib.request.urlopen(req).read())
                self.assertEqual(first["report"]["suggested_action"], "propose_rollback")
                req2 = urllib.request.Request(base + "/webhook/pagerduty", data=payload,
                                              headers={"Content-Type": "application/json",
                                                       "Idempotency-Key": "key-1"})
                second = json.loads(urllib.request.urlopen(req2).read())
                self.assertTrue(second["idempotent_replay"])
                metrics = urllib.request.urlopen(base + "/metrics").read().decode()
                self.assertIn("war_room_webhooks_total 1", metrics)
                self.assertIn("war_room_idempotent_replays_total 1", metrics)
            finally:
                server.shutdown()

    def test_rbac_blocks_unauthorized_trigger(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = load_config()
            config["rbac"]["tokens"] = {"secret-token": "operator"}
            server, base = self._serve(tmp, config=config)
            try:
                req = urllib.request.Request(base + "/webhook/generic",
                                             data=b'{"service":"checkout-api"}',
                                             headers={"Content-Type": "application/json"})
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req)
                self.assertEqual(ctx.exception.code, 403)
            finally:
                server.shutdown()


if __name__ == "__main__":
    unittest.main()
