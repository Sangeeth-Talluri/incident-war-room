import json
import unittest

from incident_war_room import (INTEGRATOR_CATALOG, PRESETS, WarRoom,
                               build_integrators, example_config,
                               register_integrator, resolve_selection,
                               test_integrators, validate_config)
from incident_war_room.adapters import normalize
from incident_war_room.agents import Blackboard, TracingAgent, default_agents, DEFAULT_WORKFLOW
from incident_war_room.cli import main as cli_main
from incident_war_room.config import load_config
from incident_war_room.core import IncidentInput


class CatalogTests(unittest.TestCase):
    def test_catalog_covers_all_clouds_and_products(self):
        for name in ("aws-cloudwatch-logs", "aws-cloudwatch-metrics", "aws-xray",
                     "aws-ecs-events", "aws-eks-events", "gcp-cloud-logging",
                     "gcp-cloud-monitoring", "gcp-cloud-trace", "gcp-gke-events",
                     "azure-monitor-logs", "azure-log-analytics",
                     "azure-monitor-metrics", "azure-app-insights", "azure-aks-events",
                     "oci-logging", "oci-monitoring", "oci-apm", "oci-oke-events",
                     "kubernetes", "kubernetes-events", "opentelemetry",
                     "prometheus", "loki", "tempo", "jaeger", "grafana",
                     "datadog", "new-relic", "splunk", "generic-http"):
            self.assertIn(name, INTEGRATOR_CATALOG)
            self.assertTrue(INTEGRATOR_CATALOG[name]["iam_readonly"])

    def test_presets_reference_catalog(self):
        for preset in ("aws", "gcp", "azure", "oracle", "kubernetes", "onprem"):
            self.assertIn(preset, PRESETS)
            for name in PRESETS[preset]:
                self.assertIn(name, INTEGRATOR_CATALOG)


class SelectionTests(unittest.TestCase):
    def test_preset_enable_disable_items(self):
        cfg = {"integrators": {"preset": "gcp", "disable": ["gcp-gke-events"],
                               "enable": ["prometheus"],
                               "items": {"gcp-cloud-logging": {"mode": "mock"}}}}
        selected = resolve_selection(cfg)
        self.assertNotIn("gcp-gke-events", selected)
        self.assertIn("prometheus", selected)
        self.assertIn("gcp-cloud-trace", selected)

    def test_string_and_list_forms_and_legacy_adapters(self):
        self.assertEqual(set(resolve_selection({"integrators": "aws"})),
                         set(PRESETS["aws"]))
        selected = resolve_selection({"integrators": ["loki", {"name": "tempo"}],
                                      "adapters": {"prometheus": {"mode": "mock"}}})
        self.assertEqual(set(selected), {"loki", "tempo", "prometheus"})

    def test_enabled_false_excluded(self):
        cfg = {"integrators": {"preset": "aws",
                               "items": {"aws-xray": {"enabled": False}}}}
        self.assertNotIn("aws-xray", resolve_selection(cfg))


class ValidationTests(unittest.TestCase):
    def test_valid_preset_config(self):
        result = validate_config({"integrators": {"preset": "azure"}})
        self.assertTrue(result["valid"], result)

    def test_unknown_preset_and_integrator(self):
        self.assertFalse(validate_config({"integrators": {"preset": "nope"}})["valid"])
        self.assertFalse(validate_config(
            {"integrators": {"enable": ["nope-thing"]}})["valid"])

    def test_secret_value_rejected_auth_env_name_checked(self):
        bad = validate_config({"integrators": {"items": {
            "prometheus": {"mode": "http", "endpoint": "https://x/{service}",
                           "token": "abc123"}}}})
        self.assertFalse(bad["valid"])
        bad2 = validate_config({"integrators": {"items": {
            "prometheus": {"mode": "http", "endpoint": "https://x/{service}",
                           "auth_env": "not a var"}}}})
        self.assertFalse(bad2["valid"])

    def test_mode_requirements_and_placeholders(self):
        self.assertFalse(validate_config({"integrators": {"items": {
            "loki": {"mode": "http"}}}})["valid"])
        self.assertFalse(validate_config({"integrators": {"items": {
            "loki": {"mode": "file"}}}})["valid"])
        self.assertFalse(validate_config({"integrators": {"items": {
            "loki": {"mode": "http", "endpoint": "https://x/{bogus}"}}}})["valid"])
        self.assertFalse(validate_config({"integrators": {"items": {
            "loki": {"mode": "carrier-pigeon"}}}})["valid"])


class BuildAndHealthTests(unittest.TestCase):
    def test_build_and_test_preset_mock(self):
        cfg = {"integrators": {"preset": "oracle"}}
        connectors = build_integrators(cfg)
        self.assertEqual(len(connectors), len(PRESETS["oracle"]))
        results = test_integrators(cfg)
        self.assertTrue(all(r["status"] == "ok" for r in results))

    def test_example_config_round_trip_validates(self):
        for preset in PRESETS:
            text = example_config(preset)
            self.assertIn(f"preset: {preset}", text)
            parsed = json.loads(example_config(preset, "json"))
            self.assertTrue(validate_config(parsed)["valid"], preset)

    def test_example_files_validate(self):
        for preset in ("aws", "gcp", "azure", "oracle", "kubernetes", "onprem"):
            cfg = load_config(f"examples/integrators-{preset}.yaml")
            result = validate_config(cfg)
            self.assertTrue(result["valid"], (preset, result))
            self.assertEqual(set(result["selected"]), set(PRESETS[preset]))


class CustomIntegratorTests(unittest.TestCase):
    def test_register_and_use_custom(self):
        @register_integrator("test-cmdb", kind="context",
                             schema={"base_url": {"required": True, "type": "str"}})
        def cmdb(service, trigger, config):
            return {"logs": [f"cmdb knows {service} via {config['base_url']}"]}

        cfg = {"integrators": {"items": {"test-cmdb": {"base_url": "https://cmdb"}}}}
        self.assertTrue(validate_config(cfg)["valid"])
        self.assertFalse(validate_config(
            {"integrators": {"items": {"test-cmdb": {}}}})["valid"])
        results = test_integrators(cfg)
        self.assertEqual(results[0]["status"], "ok")
        self.assertEqual(results[0]["logs"], 1)

    def test_warroom_add_integrator(self):
        room = WarRoom(audit_path="/tmp/audit-integrators.jsonl")
        room.add_integrator("opentelemetry", {"mode": "mock", "data": {
            "traces": [{"trace_id": "t1", "span_id": "s1", "service": "checkout-api",
                        "name": "POST /checkout", "duration_ms": 2000, "error": True}]}})
        result = room.handle({"service": "checkout-api", "title": "5xx"})
        self.assertIn("tracing", result["agents"]["run"])
        self.assertEqual(result["tracing"]["error_spans"], 1)


class TracingTests(unittest.TestCase):
    def test_normalize_spans_and_otlp(self):
        out = normalize({"traces": [{"trace_id": "t1", "spans": [
            {"span_id": "s1", "service": "api", "name": "GET", "duration_ms": 10}]}]})
        self.assertEqual(out["traces"][0]["service"], "api")
        otlp = normalize({"resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name",
                                          "value": {"stringValue": "api"}}]},
            "scopeSpans": [{"spans": [{
                "traceId": "t9", "spanId": "s9", "name": "op",
                "startTimeUnixNano": "1000000000", "endTimeUnixNano": "3000000000",
                "status": {"code": "STATUS_CODE_ERROR"}}]}]}]})
        span = otlp["traces"][0]
        self.assertEqual((span["service"], span["duration_ms"], span["error"]),
                         ("api", 2000.0, True))

    def test_tracing_agent_findings_and_edges(self):
        board = Blackboard("inc-1", "checkout-api")
        board.put("incident", IncidentInput(service="checkout-api", traces=[
            {"trace_id": "t1", "span_id": "s1", "parent_id": "",
             "service": "checkout-api", "name": "POST", "duration_ms": 2400,
             "error": True},
            {"trace_id": "t1", "span_id": "s2", "parent_id": "s1",
             "service": "payments-db", "name": "INSERT", "duration_ms": 2100,
             "error": True}]), "test")
        result = TracingAgent().run(board)
        signals = {f.signal for f in result.findings}
        self.assertIn("trace_errors", signals)
        self.assertIn("trace_latency_hotspot", signals)
        self.assertEqual(result.outputs["dependency_edges"],
                         {"checkout-api->payments-db": 1})
        self.assertIn("payments-db", result.outputs["latency_breakdown_pct"])

    def test_tracing_in_roster_and_workflow(self):
        names = [a.name for a in default_agents()]
        self.assertIn("tracing", names)
        self.assertEqual(len(names), 13)
        self.assertIn("tracing", DEFAULT_WORKFLOW[1])


class CliTests(unittest.TestCase):
    def test_cli_integrators_commands(self):
        self.assertEqual(cli_main(["integrators", "presets"]), 0)
        self.assertEqual(cli_main(["integrators", "list", "--cloud", "gcp"]), 0)
        self.assertEqual(cli_main(["integrators", "example", "aws"]), 0)
        self.assertEqual(cli_main(["integrators", "validate", "--config",
                                   "examples/integrators-aws.yaml"]), 0)
        self.assertEqual(cli_main(["integrators", "test", "--preset", "onprem"]), 0)


if __name__ == "__main__":
    unittest.main()
