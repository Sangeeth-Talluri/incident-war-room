import json
import os
import tempfile
import unittest
import urllib.parse
from datetime import datetime, timezone
from unittest import mock

from incident_war_room import build_integrator, validate_config
from incident_war_room.connectors import Trigger
from incident_war_room.native import (NATIVE_INTEGRATORS, NativeClientError,
                                      NativeHttp, build_native,
                                      rsa_private_numbers, rsa_sha256_sign,
                                      sigv4_headers, AwsCredentials)

TRIGGER = Trigger(source="manual", incident_id="t1", title="test",
                  service="checkout-api")
NOW = datetime(2026, 12, 24, 20, 0, tzinfo=timezone.utc)

# Throwaway 1024-bit key generated for these tests only. Not a credential.
TEST_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIICeAIBADANBgkqhkiG9w0BAQEFAASCAmIwggJeAgEAAoGBANtJd1xFxjm66Qbg
z0k0jW0KLoD7Hilz3jCxR9mAUbIpNiI/cxjEnkwE0fKuogSh/AAMgek0qbxK5EPX
zhxPDVxfC5w5qw7RoOBYQ90pOiR6YeLGJ7Iu4tVqNRuUtppAUg+DJUoVEtb1L/Rs
bg+X2zZ31t5hoVGPuz+xb3MM7e0JAgMBAAECgYAMX57elAlVZJiVjMXliZOZXYO2
P3U6PZGCCd7WBQmXFgA5+n6SHTYZcAQwv23g+QrxLcN+1zvkpg0vTtQQgN1uCCnD
yWGw021TAYuEuTjKeB/JfaxooOpe0NDSn8dyxL/7h3EKveoQpRVwCHhcOmia6DCB
HZbW2eTT2/Fu5ox4oQJBAO1HjBf2UjAAeUk4Qh39/F6jXHRmmNWMTDMgicHU435E
luVRd4cjBBiJgHYV/G1sHvDiuQtcp1Y0TUBrExRdHeUCQQDsloPwCZgkCgMsf+ND
5V4uJAmcP8NHIapcoE7FTupjKQEIZZncYkko7qXzRVXY08t2Gmg0EsqSb7Q4/hYJ
xwBVAkEAgyWbghcMYCmy38xvhuI+HhTO4ite6BFOgKfIXFENmFnSyVbY6OFqvyEo
1pvaVKSBCYVW37fLabMoy6Ui+4toHQJBALjGFOUzmQ8Mgs4OU4CDcrq2iortgaXc
NSGCUgLnT0eCjrvwHepxGJJPUGxeil19jDoBBcElq/ASLb8VMkEQmsECQQCB04CI
/yrojKB135tAgz9iJYdwprj1a9XnJLxT8rG8NFU6cHxQPyoO021NHz2rNW+Ny2zB
ROZFRd2zgpNzJJ6f
-----END PRIVATE KEY-----
"""


class RecordingTransport:
    """Mocked HTTP transport: queued (status, body) responses, records calls."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append({"method": method, "url": url, "headers": headers,
                           "body": body})
        status, payload = self.responses.pop(0)
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
        elif isinstance(payload, str):
            payload = payload.encode()
        return status, {}, payload


def native(name, responses, spec=None, env=None):
    transport = RecordingTransport(responses)
    client = build_native(name, spec or {}, transport=transport)
    client.now = NOW
    with mock.patch.dict(os.environ, env or {}, clear=False):
        result = client.fetch("checkout-api", TRIGGER)
    return result, transport


class SigningTests(unittest.TestCase):
    def test_rsa_sign_and_verify_shape(self):
        signature = rsa_sha256_sign(TEST_KEY_PEM, b"hello")
        n, _ = rsa_private_numbers(TEST_KEY_PEM)
        self.assertEqual(len(signature), 128)  # 1024-bit key
        # Verify by public exponent e=65537 recovering the DigestInfo tail.
        recovered = pow(int.from_bytes(signature, "big"), 65537, n) \
            .to_bytes(128, "big")
        self.assertTrue(recovered.startswith(b"\x00\x01\xff"))
        self.assertIn(bytes.fromhex("3031300d060960864801650304020105000420"),
                      recovered)

    def test_sigv4_header_shape(self):
        headers = sigv4_headers(AwsCredentials("AKID", "secret", "tok"),
                                "us-east-1", "logs", "POST",
                                "https://logs.us-east-1.amazonaws.com/",
                                b"{}", {"X-Amz-Target": "Logs_20140328.FilterLogEvents"},
                                now=NOW)
        auth = headers["Authorization"]
        self.assertIn("AWS4-HMAC-SHA256 Credential=AKID/20261224/us-east-1/logs/aws4_request", auth)
        self.assertIn("SignedHeaders=host;x-amz-date;x-amz-security-token;x-amz-target", auth)
        self.assertRegex(auth, r"Signature=[0-9a-f]{64}$")
        self.assertEqual(headers["X-Amz-Security-Token"], "tok")


class AwsTests(unittest.TestCase):
    ENV = {"AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": "secret"}

    def test_cloudwatch_logs_pagination(self):
        result, transport = native("aws-cloudwatch-logs", [
            (200, {"events": [{"message": "ERROR boom"}], "nextToken": "p2"}),
            (200, {"events": [{"message": "ERROR again"}]})],
            {"region": "eu-west-1", "log_group": "/aws/checkout"}, self.ENV)
        self.assertEqual(result["logs"], ["ERROR boom", "ERROR again"])
        call = transport.calls[0]
        self.assertEqual(call["url"], "https://logs.eu-west-1.amazonaws.com/")
        self.assertEqual(call["headers"]["X-Amz-Target"],
                         "Logs_20140328.FilterLogEvents")
        self.assertIn("AWS4-HMAC-SHA256", call["headers"]["Authorization"])
        self.assertEqual(json.loads(transport.calls[1]["body"])["nextToken"], "p2")

    def test_cloudwatch_metrics_and_xray_and_ecs_and_eks(self):
        result, _ = native("aws-cloudwatch-metrics", [(200, {"MetricDataResults": [
            {"Id": "m0", "Values": [42.0]}, {"Id": "m1", "Values": [1.5]}]})],
            {}, self.ENV)
        self.assertEqual(result["metrics"]["HTTPCode_Target_5XX_Count"], 42.0)
        result, transport = native("aws-xray", [(200, {"TraceSummaries": [
            {"Id": "1-abc", "Duration": 2.4, "HasFault": True}]})], {}, self.ENV)
        self.assertEqual(result["traces"][0]["duration_ms"], 2400.0)
        self.assertTrue(result["traces"][0]["error"])
        result, _ = native("aws-ecs-events", [(200, {"services": [{
            "taskDefinition": "checkout:7",
            "deployments": [{"taskDefinition": "checkout:7", "status": "PRIMARY"}],
            "events": [{"message": "steady state"}]}]})], {}, self.ENV)
        self.assertEqual(result["deploys"][0]["version"], "checkout:7")
        result, transport = native("aws-eks-events", [(200, {"cluster": {
            "name": "prod", "version": "1.31", "status": "ACTIVE"}})],
            {"cluster": "prod"}, self.ENV)
        self.assertIn("/clusters/prod", transport.calls[0]["url"])
        self.assertEqual(result["deploys"][0]["version"], "1.31")

    def test_aws_error_normalized_no_secret(self):
        transport = RecordingTransport([(403, {"__type": "AccessDeniedException",
                                                "message": "nope"})])
        client = build_native("aws-cloudwatch-logs", {}, transport=transport)
        with mock.patch.dict(os.environ, self.ENV):
            with self.assertRaises(NativeClientError) as ctx:
                client.fetch("checkout-api", TRIGGER)
        self.assertEqual(ctx.exception.status, 403)
        self.assertNotIn("secret", str(ctx.exception))


class GcpTests(unittest.TestCase):
    ENV = {"WAR_ROOM_GCP_TOKEN": "gcp-token"}

    def test_logging_monitoring_trace_gke(self):
        result, transport = native("gcp-cloud-logging", [
            (200, {"entries": [{"textPayload": "ERROR db down"}],
                   "nextPageToken": "p2"}),
            (200, {"entries": [{"jsonPayload": {"message": "ERROR retry"}}]})],
            {"project": "demo-proj"}, self.ENV)
        self.assertEqual(result["logs"], ["ERROR db down", "ERROR retry"])
        self.assertEqual(transport.calls[0]["headers"]["Authorization"],
                         "Bearer gcp-token")
        body = json.loads(transport.calls[0]["body"])
        self.assertIn('severity>=ERROR', body["filter"])
        result, transport = native("gcp-cloud-monitoring", [(200, {"timeSeries": [{
            "metric": {"type": "run.googleapis.com/request_count"},
            "points": [{"value": {"int64Value": "123"}}]}]})],
            {"project": "demo-proj"}, self.ENV)
        self.assertEqual(list(result["metrics"].values()), [123.0])
        self.assertIn("monitoring.googleapis.com/v3/projects/demo-proj/timeSeries",
                      transport.calls[0]["url"])
        result, _ = native("gcp-cloud-trace", [(200, {"traces": [{
            "traceId": "t1", "spans": [{"spanId": "s1", "name": "GET /",
            "startTime": "2026-12-24T20:00:00Z", "endTime": "2026-12-24T20:00:02Z",
            "labels": {"http/status_code": "503"}}]}]})],
            {"project": "demo-proj"}, self.ENV)
        self.assertEqual(result["traces"][0]["duration_ms"], 2000.0)
        self.assertTrue(result["traces"][0]["error"])
        result, _ = native("gcp-gke-events", [(200, {"clusters": [{
            "name": "prod", "currentMasterVersion": "1.31", "status": "RUNNING"}]})],
            {"project": "demo-proj"}, self.ENV)
        self.assertEqual(result["deploys"][0]["name"], "prod")

    def test_service_account_jwt_exchange(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"type": "service_account",
                       "client_email": "war@demo.iam.gserviceaccount.com",
                       "private_key": TEST_KEY_PEM,
                       "token_uri": "https://oauth2.googleapis.com/token"}, fh)
            path = fh.name
        result, transport = native("gcp-cloud-logging", [
            (200, {"access_token": "sa-token"}),
            (200, {"entries": [{"textPayload": "ERROR x"}]})],
            {"project": "demo-proj", "credentials_path": path},
            {"WAR_ROOM_GCP_TOKEN": "", "GOOGLE_OAUTH_ACCESS_TOKEN": ""})
        self.assertEqual(result["logs"], ["ERROR x"])
        token_call = transport.calls[0]
        self.assertEqual(token_call["url"], "https://oauth2.googleapis.com/token")
        form = urllib.parse.parse_qs(token_call["body"].decode())
        assertion = form["assertion"][0]
        header, claims, _sig = assertion.split(".")
        import base64
        pad = lambda s: s + "=" * (-len(s) % 4)
        self.assertEqual(json.loads(base64.urlsafe_b64decode(pad(header)))["alg"],
                         "RS256")
        self.assertIn("logging.read",
                      json.loads(base64.urlsafe_b64decode(pad(claims)))["scope"])
        self.assertEqual(transport.calls[1]["headers"]["Authorization"],
                         "Bearer sa-token")


class AzureTests(unittest.TestCase):
    ENV = {"WAR_ROOM_AZURE_TOKEN": "az-token"}

    def test_log_analytics_metrics_app_insights_aks(self):
        table = {"tables": [{"columns": [{"name": "Message"}],
                             "rows": [["ERROR timeout"]]}]}
        result, transport = native("azure-log-analytics", [(200, table)],
                                   {"workspace_id": "ws-1"}, self.ENV)
        self.assertEqual(result["logs"], ["Message=ERROR timeout"])
        self.assertIn("api.loganalytics.io/v1/workspaces/ws-1/query",
                      transport.calls[0]["url"])
        result, _ = native("azure-monitor-logs", [(200, table)],
                           {"workspace_id": "ws-1"}, self.ENV)
        self.assertEqual(len(result["logs"]), 1)
        result, transport = native("azure-monitor-metrics", [(200, {"value": [{
            "name": {"value": "Http5xx"}, "timeseries": [{"data": [
                {"average": 3.0}, {"average": 9.0}]}]}]})],
            {"resource_id": "/subscriptions/s/resourceGroups/rg/providers/x/y"},
            self.ENV)
        self.assertEqual(result["metrics"]["Http5xx"], 9.0)
        result, _ = native("azure-app-insights", [(200, table)],
                           {"app_id": "app-1"}, self.ENV)
        self.assertTrue(result["traces"][0]["error"])
        result, transport = native("azure-aks-events", [(200, {
            "name": "prod", "properties": {"kubernetesVersion": "1.31",
                                           "provisioningState": "Succeeded"}})],
            {"subscription_id": "sub", "resource_group": "rg",
             "cluster": "prod"}, self.ENV)
        self.assertIn("managedClusters/prod", transport.calls[0]["url"])
        self.assertEqual(result["deploys"][0]["version"], "1.31")

    def test_client_credentials_token_flow(self):
        env = {"WAR_ROOM_AZURE_TOKEN": "", "AZURE_TENANT_ID": "tenant",
               "AZURE_CLIENT_ID": "client", "AZURE_CLIENT_SECRET": "shh"}
        result, transport = native("azure-aks-events", [
            (200, {"access_token": "cc-token"}),
            (200, {"name": "prod", "properties": {}})],
            {"subscription_id": "sub", "resource_group": "rg"}, env)
        self.assertIn("login.microsoftonline.com/tenant/oauth2/v2.0/token",
                      transport.calls[0]["url"])
        self.assertEqual(transport.calls[1]["headers"]["Authorization"],
                         "Bearer cc-token")


class OciTests(unittest.TestCase):
    def _spec(self):
        fh = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
        fh.write(TEST_KEY_PEM); fh.close()
        return {"tenancy": "ocid1.tenancy.oc1..t", "user": "ocid1.user.oc1..u",
                "fingerprint": "aa:bb", "key_file": fh.name,
                "region": "us-ashburn-1", "compartment_id": "ocid1.compartment.oc1..c",
                "apm_domain_id": "ocid1.apmdomain.oc1..d"}

    def test_logging_monitoring_apm_oke_signed(self):
        result, transport = native("oci-logging", [(200, {"results": [
            {"data": {"logContent": {"data": "ERROR oci"}}}]})], self._spec())
        self.assertEqual(result["logs"], ["ERROR oci"])
        auth = transport.calls[0]["headers"]["Authorization"]
        self.assertIn('Signature version="1"', auth)
        self.assertIn('algorithm="rsa-sha256"', auth)
        self.assertIn("(request-target) date host x-content-sha256", auth)
        self.assertIn("logging.us-ashburn-1.oci.oraclecloud.com/20200831/search",
                      transport.calls[0]["url"])
        result, _ = native("oci-monitoring", [(200, [{
            "name": "CpuUtilization",
            "aggregatedDatapoints": [{"value": 87.5}]}])], self._spec())
        self.assertEqual(result["metrics"]["CpuUtilization"], 87.5)
        result, _ = native("oci-apm", [(200, {"items": [{
            "traceId": "t1", "spanId": "s1", "serviceName": "checkout-api",
            "operationName": "POST", "durationInMs": 900, "error": True}]})],
            self._spec())
        self.assertTrue(result["traces"][0]["error"])
        result, _ = native("oci-oke-events", [(200, [{
            "name": "prod", "kubernetesVersion": "v1.31",
            "lifecycleState": "ACTIVE"}])], self._spec())
        self.assertEqual(result["deploys"][0]["name"], "prod")


class KubernetesTests(unittest.TestCase):
    SPEC = {"server": "https://k8s.example:6443", "namespace": "prod"}

    def test_pods_logs_metrics_events_pagination(self):
        result, transport = native("kubernetes", [
            (200, {"items": [{"metadata": {"name": "checkout-abc"},
                              "status": {"phase": "Running",
                                         "containerStatuses": [
                                             {"restartCount": 3}]}}],
                   "metadata": {"continue": "next"}}),
            (200, {"items": [], "metadata": {}}),
            (200, "INFO ok\nERROR connection refused\n"),
            (200, {"items": [{"containers": [{"usage": {
                "cpu": "250m", "memory": "128Mi"}}]}]})],
            self.SPEC, {"WAR_ROOM_K8S_TOKEN": "k8s-token"})
        self.assertEqual(result["logs"], ["ERROR connection refused"])
        self.assertEqual(result["deploys"][0]["restarts"], 3)
        self.assertEqual(result["metrics"]["cpu"], 0.25)
        self.assertEqual(transport.calls[0]["headers"]["Authorization"],
                         "Bearer k8s-token")
        self.assertIn("continue=next", transport.calls[1]["url"])
        result, _ = native("kubernetes-events", [(200, {"items": [{
            "reason": "OOMKilled", "message": "container killed",
            "involvedObject": {"name": "checkout-abc"}}], "metadata": {}})],
            self.SPEC, {"WAR_ROOM_K8S_TOKEN": "k8s-token"})
        self.assertEqual(result["deploys"][0]["reason"], "OOMKilled")


class GenericNativeTests(unittest.TestCase):
    def test_prometheus_loki_tempo_jaeger_grafana(self):
        result, transport = native("prometheus", [(200, {"data": {"result": [{
            "metric": {"__name__": "error_rate"}, "value": [0, "0.18"]}]}})],
            {"endpoint": "http://prom:9090"})
        self.assertEqual(result["metrics"]["error_rate"], 0.18)
        self.assertIn("/api/v1/query?", transport.calls[0]["url"])
        result, transport = native("loki", [(200, {"data": {"result": [{
            "values": [["1", "ERROR loki"]]}]}})], {"endpoint": "http://loki:3100"})
        self.assertEqual(result["logs"], ["ERROR loki"])
        self.assertIn("/loki/api/v1/query_range?", transport.calls[0]["url"])
        result, _ = native("tempo", [(200, {"traces": [{
            "traceID": "t1", "rootTraceName": "POST", "durationMs": 1200}]})],
            {"endpoint": "http://tempo:3200"})
        self.assertEqual(result["traces"][0]["duration_ms"], 1200.0)
        result, _ = native("jaeger", [(200, {"data": [{
            "traceID": "t1", "processes": {"p1": {"serviceName": "checkout-api"}},
            "spans": [{"spanID": "s1", "processID": "p1",
                       "operationName": "POST", "duration": 2000000,
                       "tags": [{"key": "error", "value": True}]}]}]})],
            {"endpoint": "http://jaeger:16686"})
        self.assertEqual(result["traces"][0]["duration_ms"], 2000.0)
        self.assertTrue(result["traces"][0]["error"])
        result, _ = native("grafana", [(200, [{"text": "deploy v2", "time": 1}])],
                           {"endpoint": "http://grafana:3000"})
        self.assertEqual(result["deploys"][0]["message"], "deploy v2")

    def test_datadog_new_relic_splunk(self):
        result, transport = native("datadog", [(200, {"series": [{
            "metric": "trace.web.request.errors",
            "pointlist": [[0, 1.0], [1, 5.0]]}]})], {},
            {"DD_API_KEY": "dd-key", "DD_APP_KEY": "dd-app"})
        self.assertEqual(list(result["metrics"].values()), [5.0])
        self.assertEqual(transport.calls[0]["headers"]["DD-API-KEY"], "dd-key")
        result, transport = native("new-relic", [(200, {"data": {"actor": {
            "account": {"nrql": {"results": [{"count": 7}]}}}}})],
            {"account_id": 123}, {"NEW_RELIC_API_KEY": "nr-key"})
        self.assertEqual(result["metrics"]["count"], 7.0)
        self.assertEqual(transport.calls[0]["headers"]["API-Key"], "nr-key")
        result, transport = native(
            "splunk", [(200, '{"result": {"_raw": "ERROR splunk"}}\n')],
            {"endpoint": "https://splunk:8089"}, {"SPLUNK_TOKEN": "sp-token"})
        self.assertEqual(result["logs"], ["ERROR splunk"])
        self.assertIn("/services/search/jobs", transport.calls[0]["url"])


class TransportBehaviorTests(unittest.TestCase):
    def test_retry_on_429_then_success(self):
        transport = RecordingTransport([(429, {"error": "slow down"}),
                                        (200, {"ok": True})])
        http = NativeHttp("test", transport, retries=2, sleep=lambda s: None)
        self.assertEqual(http.json("GET", "https://x.example"), {"ok": True})
        self.assertEqual(len(transport.calls), 2)

    def test_error_normalization(self):
        transport = RecordingTransport([(500, {"error": {"code": "Internal",
                                                          "message": "boom"}})])
        http = NativeHttp("test", transport, retries=0, sleep=lambda s: None)
        with self.assertRaises(NativeClientError) as ctx:
            http.json("GET", "https://x.example")
        self.assertEqual((ctx.exception.status, ctx.exception.code),
                         (500, "Internal"))


class WiringTests(unittest.TestCase):
    def test_native_mode_validation_and_build(self):
        self.assertIn("aws-cloudwatch-logs", NATIVE_INTEGRATORS)
        self.assertNotIn("opentelemetry", NATIVE_INTEGRATORS)
        self.assertNotIn("generic-http", NATIVE_INTEGRATORS)
        ok = validate_config({"integrators": {"items": {
            "prometheus": {"mode": "native", "endpoint": "http://prom:9090"}}}})
        self.assertTrue(ok["valid"], ok)
        bad = validate_config({"integrators": {"items": {
            "opentelemetry": {"mode": "native"}}}})
        self.assertFalse(bad["valid"])
        connector = build_integrator("prometheus", {
            "mode": "native", "endpoint": "http://prom:9090",
            "transport": RecordingTransport([(200, {"data": {"result": []}})])})
        self.assertEqual(connector.fetch("checkout-api", TRIGGER),
                         {"metrics": {}})


if __name__ == "__main__":
    unittest.main()
