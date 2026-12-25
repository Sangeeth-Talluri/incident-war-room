import unittest

from incident_war_room.agents import ClaimCheckerAgent, default_agents, DEFAULT_WORKFLOW
from incident_war_room.core import Finding, IncidentInput
from incident_war_room.groundedness import (build_ledger, check_claim,
                                           grade_hypotheses, root_cause_report)


def finding(analyzer, signal, hypothesis="Recent deploy caused the incident",
            confidence=0.85):
    return Finding(analyzer=analyzer, signal=signal,
                   evidence=f"{signal} observed", severity=0.9,
                   confidence=confidence, hypothesis=hypothesis)


class GroundednessTests(unittest.TestCase):
    def test_ledger_ids_hash_freshness(self):
        incident = IncidentInput(service="api", deploys=[
            {"version": "v2", "minutes_before_incident": 200}])
        ledger = build_ledger([finding("deploys", "recent_deploy")], incident)
        item = ledger.items[0]
        self.assertEqual(item.id, "EV-001")
        self.assertEqual(item.freshness, "stale")
        self.assertEqual(len(item.hash), 64)

    def test_unsupported_causal_claim_rejected(self):
        ledger = build_ledger([finding("logs", "timeout")])
        self.assertFalse(check_claim("The deploy caused the outage.", ledger).accepted)
        self.assertFalse(check_claim("Root cause is X [EV-999].", ledger).accepted)
        self.assertTrue(check_claim("Root cause is X [EV-001].", ledger).accepted)
        self.assertTrue(check_claim("Investigating now.", ledger).accepted)

    def test_corroboration_raises_groundedness(self):
        incident = IncidentInput(service="api", metrics={"error_rate": 0.2},
                                 deploys=[{"version": "v2", "minutes_before_incident": 9}])
        one = [finding("deploys", "recent_deploy")]
        many = one + [finding("deploys", "config_change"), finding("correlation", "correlated_bad_change")]
        g1 = grade_hypotheses(one, build_ledger(one, incident), incident)[0]
        g2 = grade_hypotheses(many, build_ledger(many, incident), incident)[0]
        self.assertGreater(g2["groundedness_pct"], g1["groundedness_pct"])
        self.assertFalse(g2["abstain"])
        self.assertIn("EV-001", g2["evidence_for"])
        self.assertTrue(g2["next_probe"])

    def test_single_finding_abstains_unknown(self):
        findings = [finding("logs", "timeout", "Timeouts in logs")]
        graded = grade_hypotheses(findings, build_ledger(findings),
                                  IncidentInput(service="api"))
        report = root_cause_report(graded)
        self.assertTrue(report["abstain"])
        self.assertEqual(report["status"], "unknown")
        self.assertIsNone(report["hypothesis"])
        self.assertIn("unknown", report["statement"].lower())

    def test_contradiction_lowers_groundedness(self):
        findings = [finding("logs", "server_error", "Server errors caused outage"),
                    finding("metrics", "error_rate", "Server errors caused outage")]
        healthy = IncidentInput(service="api", metrics={"error_rate": 0.001})
        sick = IncidentInput(service="api", metrics={"error_rate": 0.3})
        gh = grade_hypotheses(findings, build_ledger(findings), healthy)[0]
        gs = grade_hypotheses(findings, build_ledger(findings), sick)[0]
        self.assertLess(gh["groundedness_pct"], gs["groundedness_pct"])
        self.assertTrue(gh["evidence_against"])

    def test_stale_evidence_lowers_groundedness(self):
        findings = [finding("deploys", "recent_deploy"),
                    finding("deploys", "config_change"),
                    finding("correlation", "correlated_bad_change")]
        fresh = IncidentInput(service="api", metrics={"error_rate": 0.2},
                              deploys=[{"version": "v2", "minutes_before_incident": 5}])
        stale = IncidentInput(service="api", metrics={"error_rate": 0.2},
                              deploys=[{"version": "v2", "minutes_before_incident": 600}])
        gf = grade_hypotheses(findings, build_ledger(findings, fresh), fresh)[0]
        gst = grade_hypotheses(findings, build_ledger(findings, stale), stale)[0]
        self.assertLess(gst["groundedness_pct"], gf["groundedness_pct"])

    def test_failed_connector_lowers_completeness(self):
        findings = [finding("logs", "timeout", "Timeouts"),
                    finding("metrics", "error_rate", "Timeouts")]
        incident = IncidentInput(service="api", metrics={"error_rate": 0.2})
        ok = grade_hypotheses(findings, build_ledger(findings), incident)[0]
        bad = grade_hypotheses(findings, build_ledger(findings), incident,
                               {"failed": [{"connector": "loki"}]})[0]
        self.assertLess(bad["groundedness_pct"], ok["groundedness_pct"])

    def test_confidence_separate_from_groundedness(self):
        findings = [finding("logs", "timeout", "Timeouts", confidence=0.99)]
        graded = grade_hypotheses(findings, build_ledger(findings),
                                  IncidentInput(service="api"))[0]
        self.assertGreater(graded["confidence_pct"], graded["groundedness_pct"])
        self.assertTrue(graded["abstain"])  # confident but ungrounded -> abstain

    def test_claim_checker_in_roster_and_workflow(self):
        names = [a.name for a in default_agents()]
        self.assertIn("claim_checker", names)
        flat = [n for stage in DEFAULT_WORKFLOW for n in stage]
        self.assertLess(flat.index("reasoning"), flat.index("claim_checker"))
        self.assertLess(flat.index("claim_checker"), flat.index("containment"))
        self.assertIsInstance(ClaimCheckerAgent(), ClaimCheckerAgent)


if __name__ == "__main__":
    unittest.main()
