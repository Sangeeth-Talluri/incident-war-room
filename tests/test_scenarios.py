import contextlib
import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from incident_war_room.cli import main
from incident_war_room.config import load_config
from incident_war_room.connectors import PARSERS
from incident_war_room.scenarios import (BUILTIN_SCENARIOS, Scenario,
                                        ScenarioRegistry, alarm_payload,
                                        run_alarm_test, run_scenario)
from incident_war_room.server import ServerState, make_handler

EXPECTED_IDS = {"bad-deploy", "db-pool-exhaustion", "downstream-outage",
                "config-change", "traffic-spike", "memory-leak-oom",
                "certificate-expiry", "queue-backlog", "az-failure",
                "noisy-neighbor", "thin-evidence"}


class ScenarioLibraryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = str(Path(self.tmp.name) / "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def test_library_covers_real_world_scenarios(self):
        ids = {s.id for s in BUILTIN_SCENARIOS}
        self.assertTrue(EXPECTED_IDS <= ids)
        for s in BUILTIN_SCENARIOS:
            self.assertTrue(s.telemetry["logs"] and s.telemetry["metrics"])
            self.assertTrue(s.graph["nodes"] and s.expected)

    def test_every_builtin_scenario_passes(self):
        for scenario in BUILTIN_SCENARIOS:
            with self.subTest(scenario=scenario.id):
                out = run_scenario(scenario, audit_path=self.audit)
                self.assertTrue(out["evaluation"]["pass"],
                                out["evaluation"]["checks"])
                self.assertTrue(out["result"]["audit_valid"])
                self.assertEqual(len(out["result"]["agents"]["run"]), 12)

    def test_thin_evidence_abstains(self):
        s = ScenarioRegistry().get("thin-evidence")
        out = run_scenario(s, audit_path=self.audit)
        rc = out["evaluation"]["root_cause"]
        self.assertTrue(rc["abstain"])
        self.assertIsNone(rc["hypothesis"])
        self.assertIsNone(out["result"]["gated_action"])

    def test_alarm_payload_shapes_parse_and_pass(self):
        s = ScenarioRegistry().get("bad-deploy")
        for source in ("pagerduty", "generic", "slack", "teams"):
            with self.subTest(source=source):
                payload = alarm_payload(s, source=source)
                trigger = PARSERS[source](payload)
                self.assertTrue(trigger.incident_id.startswith("sim-bad-deploy-"))
                out = run_scenario(s, source=source, audit_path=self.audit)
                self.assertTrue(out["evaluation"]["pass"])
                self.assertEqual(out["result"]["trigger"]["service"],
                                 "checkout-api")

    def test_registry_custom_scenario_validation(self):
        reg = ScenarioRegistry()
        custom = Scenario.from_dict({
            "id": "my-outage", "service": "api",
            "telemetry": {"logs": ["ERROR timeout calling db"],
                          "metrics": {"error_rate": 0.2}},
            "expected": {"abstain": False}})
        reg.add(custom)
        self.assertIs(reg.get("my-outage"), custom)
        with self.assertRaises(ValueError):
            reg.add(custom)  # duplicate
        with self.assertRaises(ValueError):
            Scenario.from_dict({"id": "Bad ID!", "service": "api"})
        with self.assertRaises(ValueError):
            Scenario.from_dict({"id": "ok-id"})  # no service

    def test_alarm_replay_raw_payload(self):
        payload = json.loads(Path("examples/pagerduty-webhook.json").read_text())
        telemetry = json.loads(Path("examples/telemetry.json").read_text())["checkout-api"]
        out = run_alarm_test(source="pagerduty", payload=payload,
                             telemetry=telemetry,
                             expected={"root_cause_contains": ["deploy"],
                                       "min_groundedness": 70},
                             audit_path=self.audit)
        self.assertEqual(out["mode"], "replay")
        self.assertTrue(out["evaluation"]["pass"])
        with self.assertRaises(ValueError):
            run_alarm_test(source="pagerduty", payload=None)


class ScenarioApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        state = ServerState(load_config(), None,
                            str(Path(self.tmp.name) / "audit.jsonl"))
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.tmp.cleanup()

    def req(self, method, path, body=None):
        request = urllib.request.Request(
            self.base + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_scenario_api_endpoints(self):
        status, body = self.req("GET", "/api/scenarios")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(body["count"], 11)
        status, body = self.req("GET", "/api/scenarios/bad-deploy")
        self.assertEqual(status, 200)
        self.assertTrue(body["telemetry"]["logs"])
        status, _ = self.req("GET", "/api/scenarios/nope")
        self.assertEqual(status, 404)

        status, body = self.req("POST", "/api/scenarios/bad-deploy/run",
                                {"source": "slack"})
        self.assertEqual(status, 200)
        self.assertTrue(body["evaluation"]["pass"])
        self.assertTrue(body["alarm_payload"]["text"])

        status, body = self.req("POST", "/api/alarms/test",
                                {"scenario_id": "certificate-expiry",
                                 "source": "teams"})
        self.assertEqual(status, 200)
        self.assertTrue(body["evaluation"]["pass"])

        status, body = self.req("POST", "/api/alarms/replay", {
            "source": "generic",
            "payload": {"incident_id": "replay-1", "service": "checkout-api",
                        "title": "replay test"},
            "telemetry": {"logs": ["ERROR connection refused to payments-db",
                                   "ERROR timeout calling payments-db"],
                          "metrics": {"error_rate": 0.3,
                                      "p99_latency_ms": 3000}}})
        self.assertEqual(status, 200)
        self.assertEqual(body["mode"], "replay")

        status, body = self.req("GET", "/api/alarms/history")
        self.assertEqual(status, 200)
        self.assertEqual(body["count"], 3)

    def test_scenario_api_create_custom(self):
        custom = {"id": "custom-oom", "title": "Custom OOM", "service": "api",
                  "telemetry": {"logs": ["ERROR out of memory OOMKilled",
                                         "ERROR panic fatal crash"],
                                "metrics": {"memory_percent": 99,
                                            "error_rate": 0.2}},
                  "expected": {"root_cause_contains": ["resource"],
                               "min_groundedness": 55}}
        status, body = self.req("POST", "/api/scenarios", custom)
        self.assertEqual(status, 201)
        self.assertEqual(body["id"], "custom-oom")
        status, _ = self.req("POST", "/api/scenarios", custom)
        self.assertEqual(status, 400)  # duplicate
        status, body = self.req("POST", "/api/scenarios/custom-oom/run", {})
        self.assertEqual(status, 200)
        self.assertTrue(body["evaluation"]["pass"])
        status, _ = self.req("POST", "/api/scenarios",
                             {"id": "Bad ID", "service": "api"})
        self.assertEqual(status, 400)


class ScenarioCliTests(unittest.TestCase):
    def test_cli_scenarios_and_alarm(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = str(Path(tmp) / "audit.jsonl")

            def run(argv):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    code = main(argv)
                return code, buf.getvalue()

            code, out = run(["scenarios", "list"])
            self.assertEqual(code, 0)
            self.assertIn("bad-deploy", out)
            code, out = run(["scenarios", "run", "db-pool-exhaustion",
                             "--audit", audit])
            self.assertEqual(code, 0)
            self.assertIn("PASS", out)
            code, out = run(["scenarios", "run-all", "--audit", audit])
            self.assertEqual(code, 0)
            self.assertIn("11/11 scenarios passed", out)
            code, _ = run(["alarm", "test", "--scenario", "az-failure",
                           "--source", "generic", "--audit", audit])
            self.assertEqual(code, 0)
            code, _ = run(["scenarios", "run", "nope", "--audit", audit])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
