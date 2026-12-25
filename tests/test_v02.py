import json, tempfile, unittest
from pathlib import Path
from incident_war_room import KnowledgeGraph, WarRoom, analyzer
from incident_war_room.connectors import (FileConnector, MockConnector, parse_generic,
                                         parse_pagerduty, parse_slack, parse_teams)
from incident_war_room.core import Finding
from incident_war_room.pipeline import run_pipeline

GRAPH = {"nodes": [
    {"id": "checkout-api", "owner": "payments", "tier": 1, "runbooks": ["rb.md"],
     "recent_deploys": [{"version": "v2", "minutes_before_incident": 9}]},
    {"id": "payments-db", "kind": "database", "owner": "data", "tier": 1},
    {"id": "web", "owner": "web-team", "tier": 1}],
 "edges": [{"source": "checkout-api", "target": "payments-db"},
           {"source": "web", "target": "checkout-api"}]}

class GraphTests(unittest.TestCase):
    def test_blast_radius_and_context(self):
        g = KnowledgeGraph.from_dict(GRAPH)
        ctx = g.context_for("checkout-api")
        self.assertEqual(ctx["owner"], "payments")
        self.assertIn("web", ctx["blast_radius"]["impacted"])
        self.assertIn("payments-db", ctx["blast_radius"]["suspect_dependencies"])
        self.assertEqual(ctx["owners_to_page"], ["web-team"])
        self.assertGreater(ctx["blast_radius"]["blast_score"], 0)
    def test_unknown_service(self):
        ctx = KnowledgeGraph.from_dict(GRAPH).context_for("nope")
        self.assertFalse(ctx["known"])

class TriggerTests(unittest.TestCase):
    def test_pagerduty(self):
        t = parse_pagerduty({"event": {"data": {"id": "P1", "title": "5xx", "service": {"summary": "checkout-api"}}}})
        self.assertEqual((t.source, t.service, t.incident_id), ("pagerduty", "checkout-api", "P1"))
    def test_generic_slack_teams(self):
        self.assertEqual(parse_generic({"service": "api", "title": "x"}).service, "api")
        self.assertEqual(parse_slack({"text": "incident checkout-api down"}).service, "checkout-api")
        self.assertEqual(parse_teams({"text": "down", "service": "api"}).source, "teams")

class PipelineTests(unittest.TestCase):
    def test_full_pipeline_gates_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = parse_pagerduty({"event": {"data": {"id": "P1", "title": "5xx", "service": {"summary": "checkout-api"}}}})
            conn = MockConnector("prometheus", "metrics", {"metrics": {"error_rate": 0.2},
                                 "logs": ["ERROR connection refused"],
                                 "deploys": [{"version": "v2", "minutes_before_incident": 5}]})
            r = run_pipeline(t, graph=KnowledgeGraph.from_dict(GRAPH), connectors=[conn],
                             audit_path=Path(tmp) / "a.jsonl")
            self.assertEqual(r["gated_action"]["status"], "pending_human_approval")
            self.assertTrue(r["audit_valid"]); self.assertTrue(r["timeline"])
            self.assertEqual(r["context"]["owner"], "payments")
    def test_approved_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            room = WarRoom(graph=KnowledgeGraph.from_dict(GRAPH), audit_path=str(Path(tmp) / "a.jsonl"))
            room.add_connector(MockConnector("loki", "logs", {"logs": ["ERROR timeout"],
                               "metrics": {"error_rate": 0.3},
                               "deploys": [{"version": "v2", "minutes_before_incident": 3}]}))
            r = room.handle({"service": "checkout-api", "title": "5xx"}, approve_by="sre-oncall")
            self.assertEqual(r["gated_action"]["execution"]["status"], "would_execute")
    def test_dead_connector_does_not_kill_pipeline(self):
        class Bad:
            name, kind = "bad", "metrics"
            def fetch(self, service, trigger): raise RuntimeError("down")
        with tempfile.TemporaryDirectory() as tmp:
            r = run_pipeline(parse_generic({"service": "checkout-api"}),
                             connectors=[Bad()], audit_path=Path(tmp) / "a.jsonl")
            self.assertTrue(any(e["event"] == "connector_failed" for e in r["timeline"]))
    def test_sdk_custom_analyzer_and_file_connector(self):
        @analyzer("custom")
        def custom(incident):
            return [Finding("custom", "x", "evidence", 0.9, 0.9, "custom hypothesis")]
        with tempfile.TemporaryDirectory() as tmp:
            tele = Path(tmp) / "t.json"; tele.write_text(json.dumps({"metrics": {"error_rate": 0.2}}))
            room = WarRoom(audit_path=str(Path(tmp) / "a.jsonl"))
            room.add_connector(FileConnector("file", tele)).add_analyzer(custom)
            r = room.handle({"service": "api", "title": "x"})
            self.assertIn("custom", r["report"]["analyzers_run"])

if __name__ == "__main__":
    unittest.main()
