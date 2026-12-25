import json
import tempfile
import unittest
from pathlib import Path

from incident_war_room.cli import main
from incident_war_room.core import (
    ActionGate, AuditLog, Commander, DeployAnalyzer, IncidentInput,
    LogAnalyzer, MetricsAnalyzer,
)

SAMPLE = {
    "service": "checkout-api",
    "logs": ["ERROR connection refused", "ERROR timeout", "502 error"],
    "metrics": {"error_rate": 0.2, "cpu_percent": 95},
    "deploys": [{"version": "v2", "minutes_before_incident": 5}],
}


class AnalyzerTests(unittest.TestCase):
    def test_log_analyzer_finds_signals(self):
        findings = LogAnalyzer().analyze(IncidentInput.from_dict(SAMPLE))
        signals = {f.signal for f in findings}
        self.assertIn("connection_refused", signals)
        self.assertIn("timeout", signals)

    def test_metrics_analyzer_thresholds(self):
        findings = MetricsAnalyzer().analyze(IncidentInput.from_dict(SAMPLE))
        self.assertEqual({f.signal for f in findings}, {"error_rate", "cpu_percent"})

    def test_metrics_quiet_when_healthy(self):
        incident = IncidentInput(service="x", metrics={"error_rate": 0.001})
        self.assertEqual(MetricsAnalyzer().analyze(incident), [])

    def test_deploy_analyzer_recent(self):
        findings = DeployAnalyzer().analyze(IncidentInput.from_dict(SAMPLE))
        self.assertEqual(findings[0].signal, "recent_deploy")

    def test_old_deploy_ignored(self):
        incident = IncidentInput(service="x", deploys=[{"version": "v1", "minutes_before_incident": 500}])
        self.assertEqual(DeployAnalyzer().analyze(incident), [])


class CommanderTests(unittest.TestCase):
    def test_parallel_run_ranks_and_suggests_rollback(self):
        report = Commander().run(IncidentInput.from_dict(SAMPLE))
        self.assertEqual(report["analyzers_run"], ["logs", "metrics", "deploys"])
        scores = [f["score"] for f in report["findings"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertTrue(report["summary"])

    def test_healthy_incident_watches(self):
        report = Commander().run(IncidentInput(service="x"))
        self.assertEqual(report["suggested_action"], "watch")
        self.assertEqual(report["findings"], [])


class AuditTests(unittest.TestCase):
    def test_hash_chain_verifies_and_tamper_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = AuditLog(path)
            log.append("one", {"a": 1})
            log.append("two", {"b": 2})
            self.assertTrue(log.verify())
            lines = path.read_text().splitlines()
            entry = json.loads(lines[0])
            entry["detail"]["a"] = 999
            lines[0] = json.dumps(entry, sort_keys=True)
            path.write_text("\n".join(lines) + "\n")
            self.assertFalse(log.verify())


class GateTests(unittest.TestCase):
    def test_unapproved_action_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            gate = ActionGate(AuditLog(Path(tmp) / "a.jsonl"))
            action_id = gate.propose("rollback", "bad deploy")
            with self.assertRaises(PermissionError):
                gate.execute(action_id)

    def test_approved_action_dry_runs_and_audits(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLog(Path(tmp) / "a.jsonl")
            gate = ActionGate(audit)
            action_id = gate.propose("rollback", "bad deploy")
            gate.approve(action_id, "sre-oncall")
            result = gate.execute(action_id, dry_run=True)
            self.assertEqual(result["status"], "would_execute")
            self.assertTrue(audit.verify())

    def test_rejected_action_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            gate = ActionGate(AuditLog(Path(tmp) / "a.jsonl"))
            action_id = gate.propose("restart", "oom")
            gate.reject(action_id, "sre-oncall")
            with self.assertRaises(PermissionError):
                gate.execute(action_id)


class CliTests(unittest.TestCase):
    def test_analyze_and_audit_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "incident.json"
            sample.write_text(json.dumps(SAMPLE))
            audit = Path(tmp) / "audit.jsonl"
            self.assertEqual(main(["analyze", str(sample), "--audit", str(audit), "--propose"]), 0)
            self.assertEqual(main(["audit-verify", str(audit)]), 0)


if __name__ == "__main__":
    unittest.main()
