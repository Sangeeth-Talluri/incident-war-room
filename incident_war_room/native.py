"""Native read-only cloud/observability API clients (mode: native).

Real request construction against each provider's own API, stdlib only:
AWS SigV4, GCP OAuth2 (service-account JWT RS256 / access token / metadata
server), Azure tokens (managed identity / client credentials), OCI request
signing (RSA-SHA256), Kubernetes API, and native HTTP query APIs for
Prometheus/Loki/Tempo/Jaeger/Grafana/Datadog/New Relic/Splunk.

RSA PKCS#1 v1.5 signing is implemented over parsed PEM/DER keys with the
stdlib big-int pow(), so no third-party crypto is required. Optional SDK
extras (boto3, google-cloud-*, azure-*, oci, kubernetes) are documented in
docs/NATIVE-CLIENTS.md but never required.

Credentials are read from environment / standard credential files at call
time and are never stored in config or logged. Every client is read-only,
paginates, retries 429/5xx with backoff, and normalizes responses into
{logs, metrics, deploys, traces}. A transport callable can be injected for
tests: transport(method, url, headers, body, timeout) ->
(status, headers, body_bytes).
"""
from __future__ import annotations

import base64
import configparser
import hashlib
import hmac
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .connectors import Trigger

Transport = Callable[[str, str, dict, bytes | None, float], tuple[int, dict, bytes]]

# Integrators with a native client. opentelemetry (collector has no query
# API) and generic-http remain http/file proxy modes by design.
NATIVE_INTEGRATORS = {
    "aws-cloudwatch-logs", "aws-cloudwatch-metrics", "aws-xray",
    "aws-ecs-events", "aws-eks-events",
    "gcp-cloud-logging", "gcp-cloud-monitoring", "gcp-cloud-trace",
    "gcp-gke-events",
    "azure-monitor-logs", "azure-log-analytics", "azure-monitor-metrics",
    "azure-app-insights", "azure-aks-events",
    "oci-logging", "oci-monitoring", "oci-apm", "oci-oke-events",
    "kubernetes", "kubernetes-events",
    "prometheus", "loki", "tempo", "jaeger", "grafana",
    "datadog", "new-relic", "splunk",
}


class NativeClientError(RuntimeError):
    """Normalized provider error. Never carries credentials or raw bodies
    beyond a short provider message."""

    def __init__(self, provider: str, status: int | None, message: str,
                 code: str = ""):
        super().__init__(f"{provider} native client error "
                         f"[{status or 'network'}] {code} {message}".strip())
        self.provider, self.status, self.code = provider, status, code


@dataclass
class HttpResult:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body or b"{}")

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def urllib_transport(method: str, url: str, headers: dict, body: bytes | None,
                     timeout: float, ssl_context: ssl.SSLContext | None = None
                     ) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:  # 4xx/5xx still carry a body
        return exc.code, dict(exc.headers or {}), exc.read()


class NativeHttp:
    """Retry/backoff + error normalization over an injectable transport."""

    def __init__(self, provider: str, transport: Transport | None = None,
                 timeout: float = 10.0, retries: int = 2,
                 sleep: Callable[[float], None] = time.sleep):
        self.provider, self.timeout, self.retries = provider, timeout, retries
        self.transport = transport or urllib_transport
        self.sleep = sleep

    def request(self, method: str, url: str, headers: dict | None = None,
                body: bytes | None = None) -> HttpResult:
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                status, resp_headers, resp_body = self.transport(
                    method, url, dict(headers or {}), body, self.timeout)
            except Exception as exc:  # network error: retry, then normalize
                last = exc
                if attempt < self.retries:
                    self.sleep(min(0.5 * 2 ** attempt, 4.0))
                    continue
                raise NativeClientError(self.provider, None,
                                        f"{type(exc).__name__}: {exc}") from exc
            if status in (429, 500, 502, 503, 504) and attempt < self.retries:
                retry_after = (resp_headers or {}).get("Retry-After")
                try:
                    delay = min(float(retry_after), 10.0) if retry_after else 0.5 * 2 ** attempt
                except ValueError:
                    delay = 0.5 * 2 ** attempt
                self.sleep(delay)
                continue
            if status >= 400:
                raise NativeClientError(self.provider, status,
                                        _provider_message(resp_body),
                                        _provider_code(resp_body))
            return HttpResult(status, resp_headers or {}, resp_body or b"")
        raise NativeClientError(self.provider, None, str(last))

    def json(self, method: str, url: str, headers: dict | None = None,
             payload: Any = None) -> Any:
        hdrs = {"Accept": "application/json", **(headers or {})}
        body = None
        if payload is not None:
            body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            hdrs.setdefault("Content-Type", "application/json")
        return self.request(method, url, hdrs, body).json()


def _provider_message(body: bytes) -> str:
    try:
        data = json.loads(body or b"{}")
    except (ValueError, TypeError):
        return (body or b"")[:200].decode("utf-8", "replace")
    if isinstance(data, dict):
        err = data.get("error") or data.get("__type") or data
        if isinstance(err, dict):
            return str(err.get("message") or err.get("Message") or err)[:300]
        return str(data.get("message") or data.get("Message") or err)[:300]
    return str(data)[:300]


def _provider_code(body: bytes) -> str:
    try:
        data = json.loads(body or b"{}")
    except (ValueError, TypeError):
        return ""
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            return str(err.get("code") or err.get("status") or "")
        return str(data.get("__type") or data.get("code") or "")
    return ""


# --------------------------------------------------------------------------
# RSA signing with stdlib only (PEM/DER parse + PKCS#1 v1.5)
# --------------------------------------------------------------------------

def _der_read(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag = data[pos]; pos += 1
    length = data[pos]; pos += 1
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos:pos + count], "big"); pos += count
    return tag, data[pos:pos + length], pos + length


def _sequence_children(sequence: bytes) -> list[tuple[int, bytes]]:
    children, pos = [], 0
    while pos < len(sequence):
        tag, value, pos = _der_read(sequence, pos)
        children.append((tag, value))
    return children


def rsa_private_numbers(pem: str | bytes) -> tuple[int, int]:
    """(n, d) from a PKCS#8 or PKCS#1 RSA private key PEM."""
    text = pem.decode() if isinstance(pem, bytes) else pem
    b64 = "".join(line.strip() for line in text.splitlines()
                  if line.strip() and "-----" not in line)
    der = base64.b64decode(b64)
    tag, sequence, _ = _der_read(der, 0)
    if tag != 0x30:
        raise ValueError("not a DER sequence private key")
    children = _sequence_children(sequence)
    # PKCS#8: version, algorithm SEQUENCE, OCTET STRING wrapping PKCS#1.
    for child_tag, value in children:
        if child_tag == 0x04:
            inner_tag, inner, _ = _der_read(value, 0)
            if inner_tag == 0x30:
                children = _sequence_children(inner)
            break
    ints = [int.from_bytes(value, "big") for child_tag, value in children
            if child_tag == 0x02]
    # PKCS#1 order: version, n, e, d, p, q, ...
    if len(ints) < 4:
        raise ValueError("RSA private key missing modulus/exponent")
    return ints[1], ints[3]


_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_sha256_sign(pem: str | bytes, message: bytes) -> bytes:
    """RSASSA-PKCS1-v1_5 with SHA-256 (RS256 / OCI SHA256withRSA)."""
    n, d = rsa_private_numbers(pem)
    digest_info = _SHA256_DER_PREFIX + hashlib.sha256(message).digest()
    key_len = (n.bit_length() + 7) // 8
    padding = b"\xff" * (key_len - len(digest_info) - 3)
    encoded = b"\x00\x01" + padding + b"\x00" + digest_info
    return pow(int.from_bytes(encoded, "big"), d, n).to_bytes(key_len, "big")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

def _window(spec: dict, now: datetime | None = None) -> tuple[datetime, datetime]:
    end = now or datetime.now(timezone.utc)
    minutes = float(spec.get("window_minutes", 30))
    return end - timedelta(minutes=minutes), end


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _env(spec: dict, key: str, *names: str, default: str = "") -> str:
    """Config value, else first set env var among names."""
    if spec.get(key):
        return str(spec[key])
    for name in names:
        if os.environ.get(name):
            return os.environ[name]
    return default


def _render(template: str, service: str, spec: dict) -> str:
    out = template.replace("{service}", service)
    for key in ("namespace", "project", "region", "window_minutes"):
        if spec.get(key) is not None:
            out = out.replace("{" + key + "}", str(spec[key]))
    return out


def _span(trace_id, span_id, service, name, duration_ms=0.0, error=False,
          parent_id=""):
    return {"trace_id": str(trace_id or ""), "span_id": str(span_id or ""),
            "parent_id": str(parent_id or ""), "service": str(service or "unknown"),
            "name": str(name or "span"), "duration_ms": float(duration_ms or 0),
            "error": bool(error)}


@dataclass
class _Base:
    name: str
    spec: dict = field(default_factory=dict)
    transport: Transport | None = None
    now: datetime | None = None
    kind: str = "context"

    @property
    def http(self) -> NativeHttp:
        return NativeHttp(self.name, self.transport,
                          float(self.spec.get("timeout", 10)),
                          int(self.spec.get("retries", 2)),
                          sleep=lambda s: None if self.transport else time.sleep(s))

    def window(self):
        return _window(self.spec, self.now)


# --------------------------------------------------------------------------
# AWS: SigV4 + JSON APIs (CloudWatch Logs/Metrics, X-Ray, ECS, EKS)
# --------------------------------------------------------------------------

@dataclass
class AwsCredentials:
    access_key: str
    secret_key: str
    session_token: str = ""


def aws_credentials(spec: dict) -> AwsCredentials:
    """Env first, then shared credentials file / profile. No IMDS call is
    made implicitly; set AWS_CONTAINER_CREDENTIALS_* handling is left to a
    proxy/SDK extra (documented)."""
    key = os.environ.get("AWS_ACCESS_KEY_ID", "")
    secret = os.environ.get("AWS_SECRET_ACCESS_KEY", "")
    token = os.environ.get("AWS_SESSION_TOKEN", "")
    if not (key and secret):
        path = Path(os.environ.get("AWS_SHARED_CREDENTIALS_FILE",
                                   "~/.aws/credentials")).expanduser()
        profile = str(spec.get("profile") or os.environ.get("AWS_PROFILE", "default"))
        if path.exists():
            parser = configparser.ConfigParser()
            parser.read(path)
            if parser.has_section(profile):
                section = parser[profile]
                key = section.get("aws_access_key_id", "")
                secret = section.get("aws_secret_access_key", "")
                token = section.get("aws_session_token", "")
    if not (key and secret):
        raise NativeClientError("aws", None,
                                "no AWS credentials in env or shared credentials file")
    return AwsCredentials(key, secret, token)


def sigv4_headers(creds: AwsCredentials, region: str, service: str,
                  method: str, url: str, body: bytes,
                  extra_headers: dict | None = None,
                  now: datetime | None = None) -> dict[str, str]:
    """AWS Signature Version 4 signing (real canonical request)."""
    parsed = urllib.parse.urlsplit(url)
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    date = stamp[:8]
    headers = {"host": parsed.netloc, "x-amz-date": stamp,
               **{k.lower(): v for k, v in (extra_headers or {}).items()}}
    if creds.session_token:
        headers["x-amz-security-token"] = creds.session_token
    signed = ";".join(sorted(headers))
    canonical_headers = "".join(f"{k}:{headers[k].strip()}\n" for k in sorted(headers))
    query = urllib.parse.quote(parsed.query, safe="=&%") if parsed.query else ""
    canonical = "\n".join([method, parsed.path or "/", query, canonical_headers,
                           signed, hashlib.sha256(body).hexdigest()])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])

    def hmac256(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    signing_key = hmac256(hmac256(hmac256(hmac256(
        ("AWS4" + creds.secret_key).encode(), date), region), service), "aws4_request")
    signature = hmac.new(signing_key, to_sign.encode(), hashlib.sha256).hexdigest()
    out = dict(extra_headers or {})
    out.update({"X-Amz-Date": stamp,
                "Authorization": (f"AWS4-HMAC-SHA256 Credential={creds.access_key}/{scope}, "
                                  f"SignedHeaders={signed}, Signature={signature}")})
    if creds.session_token:
        out["X-Amz-Security-Token"] = creds.session_token
    return out


class AwsNative(_Base):
    kind = "context"

    def _call(self, aws_service: str, target: str, payload: dict) -> dict:
        region = _env(self.spec, "region", "AWS_REGION", "AWS_DEFAULT_REGION",
                      default="us-east-1")
        host_service = {"logs": "logs", "monitoring": "monitoring",
                        "xray": "xray", "ecs": "ecs", "eks": "eks"}[aws_service]
        url = f"https://{host_service}.{region}.amazonaws.com/"
        body = json.dumps(payload).encode()
        headers = sigv4_headers(aws_credentials(self.spec), region, aws_service,
                                "POST", url, body,
                                {"Content-Type": "application/x-amz-json-1.1",
                                 "X-Amz-Target": target}, now=self.now)
        return self.http.json("POST", url, headers, body)

    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        start, end = self.window()
        name = self.name
        if name == "aws-cloudwatch-logs":
            logs, token = [], None
            for _ in range(5):  # pagination, bounded
                payload = {"logGroupName": self.spec.get("log_group", f"/aws/{service}"),
                           "startTime": int(start.timestamp() * 1000),
                           "endTime": int(end.timestamp() * 1000),
                           "filterPattern": self.spec.get("filter_pattern", "?ERROR ?Error ?error"),
                           "limit": 100}
                if token:
                    payload["nextToken"] = token
                data = self._call("logs", "Logs_20140328.FilterLogEvents", payload)
                logs += [str(e.get("message", "")).strip()
                         for e in data.get("events", [])]
                token = data.get("nextToken")
                if not token:
                    break
            return {"logs": logs}
        if name == "aws-cloudwatch-metrics":
            namespace = self.spec.get("metric_namespace", "AWS/ApplicationELB")
            metric_names = self.spec.get("metric_names") or [
                "HTTPCode_Target_5XX_Count", "TargetResponseTime"]
            queries = [{"Id": f"m{i}", "MetricStat": {
                "Metric": {"Namespace": namespace, "MetricName": metric,
                           "Dimensions": [{"Name": self.spec.get("dimension_name", "LoadBalancer"),
                                           "Value": self.spec.get("dimension_value", service)}]},
                "Period": 300, "Stat": "Average"}, "ReturnData": True}
                for i, metric in enumerate(metric_names)]
            data = self._call("monitoring", "GraniteServiceVersion20100801.GetMetricData",
                              {"MetricDataQueries": queries,
                               "StartTime": _iso(start), "EndTime": _iso(end)})
            metrics = {}
            for result, metric in zip(data.get("MetricDataResults", []), metric_names):
                values = result.get("Values") or []
                if values:
                    metrics[metric] = float(values[0])
            return {"metrics": metrics}
        if name == "aws-xray":
            traces, token = [], None
            for _ in range(5):
                payload = {"StartTime": _iso(start), "EndTime": _iso(end),
                           "FilterExpression": _render(
                               self.spec.get("query", "service({service}) AND fault = true"),
                               service, self.spec)}
                if token:
                    payload["NextToken"] = token
                data = self._call("xray", "XRay_20160712.GetTraceSummaries", payload)
                for summary in data.get("TraceSummaries", []):
                    traces.append(_span(summary.get("Id"), summary.get("Id"),
                                        service, "xray-trace",
                                        float(summary.get("Duration", 0)) * 1000,
                                        bool(summary.get("HasFault") or summary.get("HasError"))))
                token = data.get("NextToken")
                if not token:
                    break
            return {"traces": traces}
        if name == "aws-ecs-events":
            cluster = self.spec.get("cluster", "default")
            data = self._call("ecs", "AmazonEC2ContainerServiceV20141113.DescribeServices",
                              {"cluster": cluster, "services": [service]})
            deploys = []
            for svc in data.get("services", []):
                for deployment in svc.get("deployments", []):
                    deploys.append({"version": deployment.get("taskDefinition", ""),
                                    "status": deployment.get("status", ""),
                                    "created_at": deployment.get("createdAt", "")})
                for event in svc.get("events", [])[:20]:
                    deploys.append({"version": svc.get("taskDefinition", ""),
                                    "message": event.get("message", ""),
                                    "created_at": event.get("createdAt", "")})
            return {"deploys": deploys}
        if name == "aws-eks-events":
            region = _env(self.spec, "region", "AWS_REGION", default="us-east-1")
            cluster = self.spec.get("cluster", service)
            url = f"https://eks.{region}.amazonaws.com/clusters/{urllib.parse.quote(cluster)}"
            headers = sigv4_headers(aws_credentials(self.spec), region, "eks",
                                    "GET", url, b"", now=self.now)
            data = self.http.json("GET", url, headers)
            cluster_data = data.get("cluster", {})
            return {"deploys": [{"version": cluster_data.get("version", ""),
                                 "status": cluster_data.get("status", ""),
                                 "name": cluster_data.get("name", cluster)}]}
        raise NativeClientError("aws", None, f"no native client for {name}")


# --------------------------------------------------------------------------
# GCP: OAuth2 + Logging / Monitoring / Trace / GKE
# --------------------------------------------------------------------------

class GcpNative(_Base):
    def _token(self) -> str:
        token = _env(self.spec, "access_token", "WAR_ROOM_GCP_TOKEN",
                     "GOOGLE_OAUTH_ACCESS_TOKEN")
        if token:
            return token
        creds_path = _env(self.spec, "credentials_path",
                          "GOOGLE_APPLICATION_CREDENTIALS")
        if creds_path and Path(creds_path).expanduser().exists():
            info = json.loads(Path(creds_path).expanduser().read_text())
            if info.get("type") == "service_account":
                return self._service_account_token(info)
            if info.get("access_token"):
                return str(info["access_token"])
        # GCE/GKE metadata server (workload identity)
        try:
            result = self.http.request(
                "GET",
                "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
                {"Metadata-Flavor": "Google"})
            return str(result.json()["access_token"])
        except Exception as exc:
            raise NativeClientError(
                "gcp", None, "no GCP access token (env, service account file, "
                "or metadata server)") from exc

    def _service_account_token(self, info: dict) -> str:
        now = int((self.now or datetime.now(timezone.utc)).timestamp())
        header = {"alg": "RS256", "typ": "JWT"}
        claims = {"iss": info["client_email"],
                  "scope": " ".join(self.spec.get("scopes") or [
                      "https://www.googleapis.com/auth/logging.read",
                      "https://www.googleapis.com/auth/monitoring.read",
                      "https://www.googleapis.com/auth/trace.readonly",
                      "https://www.googleapis.com/auth/cloud-platform.read-only"]),
                  "aud": info.get("token_uri", "https://oauth2.googleapis.com/token"),
                  "iat": now, "exp": now + 3600}
        signing_input = ".".join([_b64url(json.dumps(header).encode()),
                                  _b64url(json.dumps(claims).encode())])
        signature = rsa_sha256_sign(info["private_key"], signing_input.encode())
        assertion = f"{signing_input}.{_b64url(signature)}"
        body = urllib.parse.urlencode({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion}).encode()
        data = self.http.json("POST", claims["aud"],
                              {"Content-Type": "application/x-www-form-urlencoded"}, body)
        return str(data["access_token"])

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._token()}"}

    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        start, end = self.window()
        project = _env(self.spec, "project", "GOOGLE_CLOUD_PROJECT", "GCP_PROJECT")
        if not project:
            raise NativeClientError("gcp", None, "project required (config or GOOGLE_CLOUD_PROJECT)")
        headers = self._headers()
        name = self.name
        if name == "gcp-cloud-logging":
            logs, page_token = [], None
            filter_expr = _render(self.spec.get(
                "query", 'resource.labels.service_name="{service}" severity>=ERROR'),
                service, self.spec)
            filter_expr += f' timestamp>="{_iso(start)}" timestamp<="{_iso(end)}"'
            for _ in range(5):
                payload = {"resourceNames": [f"projects/{project}"],
                           "filter": filter_expr, "orderBy": "timestamp desc",
                           "pageSize": 100}
                if page_token:
                    payload["pageToken"] = page_token
                data = self.http.json(
                    "POST", "https://logging.googleapis.com/v2/entries:list",
                    headers, payload)
                for entry in data.get("entries", []):
                    logs.append(str(entry.get("textPayload")
                                    or (entry.get("jsonPayload") or {}).get("message")
                                    or entry.get("protoPayload") or "")[:500])
                page_token = data.get("nextPageToken")
                if not page_token:
                    break
            return {"logs": [line for line in logs if line]}
        if name == "gcp-cloud-monitoring":
            filter_expr = _render(self.spec.get(
                "query", 'metric.type="run.googleapis.com/request_count" '
                'resource.label.service_name="{service}"'), service, self.spec)
            params = {"filter": filter_expr, "interval.startTime": _iso(start),
                      "interval.endTime": _iso(end), "view": "FULL"}
            metrics, page_token = {}, None
            for _ in range(5):
                query = dict(params)
                if page_token:
                    query["pageToken"] = page_token
                url = (f"https://monitoring.googleapis.com/v3/projects/{project}"
                       f"/timeSeries?{urllib.parse.urlencode(query)}")
                data = self.http.json("GET", url, headers)
                for series in data.get("timeSeries", []):
                    points = series.get("points") or []
                    if points:
                        value = points[0].get("value", {})
                        raw = value.get("doubleValue", value.get("int64Value"))
                        if raw is not None:
                            metrics[str((series.get("metric") or {}).get("type", "metric"))] = float(raw)
                page_token = data.get("nextPageToken")
                if not page_token:
                    break
            return {"metrics": metrics}
        if name == "gcp-cloud-trace":
            params = {"startTime": _iso(start), "endTime": _iso(end),
                      "filter": _render(self.spec.get("query", "+span:{service}"),
                                        service, self.spec), "view": "COMPLETE"}
            traces, page_token = [], None
            for _ in range(5):
                query = dict(params)
                if page_token:
                    query["pageToken"] = page_token
                url = (f"https://cloudtrace.googleapis.com/v1/projects/{project}"
                       f"/traces?{urllib.parse.urlencode(query)}")
                data = self.http.json("GET", url, headers)
                for trace in data.get("traces", []):
                    for span in trace.get("spans", []) or [{}]:
                        labels = span.get("labels") or {}
                        traces.append(_span(
                            trace.get("traceId"), span.get("spanId"),
                            labels.get("service.name", service), span.get("name", "span"),
                            _duration_ms(span.get("startTime"), span.get("endTime")),
                            str(labels.get("http/status_code", "")).startswith("5")
                            or "/error" in labels))
                page_token = data.get("nextPageToken")
                if not page_token:
                    break
            return {"traces": traces}
        if name == "gcp-gke-events":
            location = self.spec.get("location", "-")
            url = (f"https://container.googleapis.com/v1/projects/{project}"
                   f"/locations/{location}/clusters")
            data = self.http.json("GET", url, headers)
            return {"deploys": [{"version": c.get("currentMasterVersion", ""),
                                 "status": c.get("status", ""),
                                 "name": c.get("name", "")}
                                for c in data.get("clusters", [])]}
        raise NativeClientError("gcp", None, f"no native client for {name}")


def _duration_ms(start: Any, end: Any) -> float:
    try:
        fmt = lambda v: datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return max((fmt(end) - fmt(start)).total_seconds() * 1000, 0.0)
    except (TypeError, ValueError):
        return 0.0


# --------------------------------------------------------------------------
# Azure: managed identity / client credentials + Monitor / Log Analytics /
# Application Insights / AKS
# --------------------------------------------------------------------------

class AzureNative(_Base):
    def _token(self, scope: str = "https://management.azure.com/.default") -> str:
        token = _env(self.spec, "access_token", "WAR_ROOM_AZURE_TOKEN",
                     "AZURE_ACCESS_TOKEN")
        if token:
            return token
        tenant = _env(self.spec, "tenant_id", "AZURE_TENANT_ID")
        client_id = _env(self.spec, "client_id", "AZURE_CLIENT_ID")
        client_secret = os.environ.get(
            str(self.spec.get("client_secret_env", "AZURE_CLIENT_SECRET")), "")
        if tenant and client_id and client_secret:
            body = urllib.parse.urlencode({
                "grant_type": "client_credentials", "client_id": client_id,
                "client_secret": client_secret, "scope": scope}).encode()
            data = self.http.json(
                "POST", f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
                {"Content-Type": "application/x-www-form-urlencoded"}, body)
            return str(data["access_token"])
        # Managed identity: App Service endpoint, else IMDS.
        identity_endpoint = os.environ.get("IDENTITY_ENDPOINT")
        if identity_endpoint:
            url = (f"{identity_endpoint}?api-version=2019-08-01"
                   f"&resource={urllib.parse.quote(scope.replace('/.default', ''))}")
            headers = {"X-IDENTITY-HEADER": os.environ.get("IDENTITY_HEADER", "")}
            return str(self.http.json("GET", url, headers)["access_token"])
        try:
            url = ("http://169.254.169.254/metadata/identity/oauth2/token"
                   f"?api-version=2018-02-01&resource={urllib.parse.quote(scope.replace('/.default', ''))}")
            return str(self.http.json("GET", url, {"Metadata": "true"})["access_token"])
        except Exception as exc:
            raise NativeClientError(
                "azure", None, "no Azure token (env, client credentials, or "
                "managed identity)") from exc

    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        start, end = self.window()
        name = self.name
        if name in ("azure-monitor-logs", "azure-log-analytics"):
            workspace = _env(self.spec, "workspace_id", "AZURE_LOG_ANALYTICS_WORKSPACE_ID")
            if not workspace:
                raise NativeClientError("azure", None, "workspace_id required")
            query = _render(self.spec.get(
                "query", "AppExceptions | where AppRoleName == '{service}' "
                "| order by TimeGenerated desc | take 100"), service, self.spec)
            data = self.http.json(
                "POST", f"https://api.loganalytics.io/v1/workspaces/{workspace}/query",
                {"Authorization": f"Bearer {self._token('https://api.loganalytics.io/.default')}"},
                {"query": query, "timespan": f"{_iso(start)}/{_iso(end)}"})
            return {"logs": _azure_table_rows(data)}
        if name == "azure-app-insights":
            app_id = _env(self.spec, "app_id", "AZURE_APP_INSIGHTS_APP_ID")
            if not app_id:
                raise NativeClientError("azure", None, "app_id required")
            query = _render(self.spec.get(
                "query", "dependencies | where cloud_RoleName == '{service}' "
                "| where success == false | take 100"), service, self.spec)
            params = urllib.parse.urlencode({"query": query,
                                             "timespan": f"{_iso(start)}/{_iso(end)}"})
            data = self.http.json(
                "GET", f"https://api.applicationinsights.io/v1/apps/{app_id}/query?{params}",
                {"Authorization": f"Bearer {self._token('https://api.applicationinsights.io/.default')}"})
            rows = _azure_table_rows(data)
            return {"traces": [_span("", "", service, row[:80], 0, True) for row in rows]}
        if name == "azure-monitor-metrics":
            resource_id = _env(self.spec, "resource_id", "AZURE_RESOURCE_ID")
            if not resource_id:
                raise NativeClientError("azure", None, "resource_id required")
            metric_names = ",".join(self.spec.get("metric_names") or ["Http5xx"])
            params = urllib.parse.urlencode({
                "api-version": "2018-01-01", "metricnames": metric_names,
                "timespan": f"{_iso(start)}/{_iso(end)}", "interval": "PT5M",
                "aggregation": "Average,Total"})
            url = (f"https://management.azure.com{resource_id}"
                   f"/providers/Microsoft.Insights/metrics?{params}")
            metrics = {}
            headers = {"Authorization": f"Bearer {self._token()}"}
            for _ in range(5):  # nextLink pagination
                data = self.http.json("GET", url, headers)
                for metric in data.get("value", []):
                    for series in metric.get("timeseries", []):
                        points = [p for p in series.get("data", [])
                                  if p.get("average") is not None or p.get("total") is not None]
                        if points:
                            last = points[-1]
                            metrics[str((metric.get("name") or {}).get("value", "metric"))] = \
                                float(last.get("average", last.get("total")))
                url = data.get("nextLink")
                if not url:
                    break
            return {"metrics": metrics}
        if name == "azure-aks-events":
            subscription = _env(self.spec, "subscription_id", "AZURE_SUBSCRIPTION_ID")
            resource_group = self.spec.get("resource_group", "")
            cluster = self.spec.get("cluster", service)
            if not (subscription and resource_group):
                raise NativeClientError("azure", None,
                                        "subscription_id and resource_group required")
            url = (f"https://management.azure.com/subscriptions/{subscription}"
                   f"/resourceGroups/{resource_group}/providers/Microsoft.ContainerService"
                   f"/managedClusters/{cluster}?api-version=2024-02-01")
            data = self.http.json("GET", url,
                                  {"Authorization": f"Bearer {self._token()}"})
            props = data.get("properties", {})
            return {"deploys": [{"version": props.get("kubernetesVersion", ""),
                                 "status": props.get("provisioningState", ""),
                                 "name": data.get("name", cluster)}]}
        raise NativeClientError("azure", None, f"no native client for {name}")


def _azure_table_rows(data: dict) -> list[str]:
    rows: list[str] = []
    for table in data.get("tables", []) or []:
        columns = [c.get("name", "") for c in table.get("columns", [])]
        for row in table.get("rows", []) or []:
            rows.append(" ".join(f"{col}={val}" for col, val in zip(columns, row))[:500])
    return rows


# --------------------------------------------------------------------------
# Oracle OCI: request signing + Logging / Monitoring / APM / OKE
# --------------------------------------------------------------------------

@dataclass
class OciCredentials:
    tenancy: str
    user: str
    fingerprint: str
    key_file: str
    region: str


def oci_credentials(spec: dict) -> OciCredentials:
    values = {"tenancy": _env(spec, "tenancy", "OCI_TENANCY_OCID"),
              "user": _env(spec, "user", "OCI_USER_OCID"),
              "fingerprint": _env(spec, "fingerprint", "OCI_FINGERPRINT"),
              "key_file": _env(spec, "key_file", "OCI_KEY_FILE"),
              "region": _env(spec, "region", "OCI_REGION")}
    if not all(values.values()):
        path = Path(os.environ.get("OCI_CONFIG_FILE", "~/.oci/config")).expanduser()
        profile = str(spec.get("profile") or os.environ.get("OCI_PROFILE", "DEFAULT"))
        if path.exists():
            parser = configparser.ConfigParser()
            parser.read(path)
            if parser.has_section(profile):
                section = parser[profile]
                for key in values:
                    values[key] = values[key] or section.get(key, "")
    if not all(values.values()):
        raise NativeClientError("oci", None,
                                "OCI credentials incomplete (env or ~/.oci/config)")
    return OciCredentials(**values)


def oci_signed_headers(creds: OciCredentials, method: str, url: str,
                       body: bytes | None = None,
                       now: datetime | None = None) -> dict[str, str]:
    """OCI HTTP request signing (rsa-sha256)."""
    parsed = urllib.parse.urlsplit(url)
    target = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    date = (now or datetime.now(timezone.utc)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    headers = {"date": date, "host": parsed.netloc}
    signing = [f"(request-target): {method.lower()} {target}",
               f"date: {date}", f"host: {parsed.netloc}"]
    names = ["(request-target)", "date", "host"]
    out = {"Date": date}
    if body is not None:
        digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
        headers.update({"x-content-sha256": digest,
                        "content-type": "application/json",
                        "content-length": str(len(body))})
        for key in ("x-content-sha256", "content-type", "content-length"):
            signing.append(f"{key}: {headers[key]}")
            names.append(key)
        out.update({"X-Content-Sha256": digest,
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body))})
    key_pem = Path(creds.key_file).expanduser().read_text()
    signature = base64.b64encode(
        rsa_sha256_sign(key_pem, "\n".join(signing).encode())).decode()
    key_id = f"{creds.tenancy}/{creds.user}/{creds.fingerprint}"
    out["Authorization"] = (
        f'Signature version="1",keyId="{key_id}",algorithm="rsa-sha256",'
        f'headers="{" ".join(names)}",signature="{signature}"')
    return out


class OciNative(_Base):
    def _call(self, method: str, url: str, payload: Any = None) -> Any:
        creds = oci_credentials(self.spec)
        body = json.dumps(payload).encode() if payload is not None else None
        headers = oci_signed_headers(creds, method, url, body, now=self.now)
        return self.http.json(method, url, headers, body)

    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        start, end = self.window()
        creds = oci_credentials(self.spec)
        region = creds.region
        compartment = _env(self.spec, "compartment_id", "OCI_COMPARTMENT_OCID",
                           default=creds.tenancy)
        name = self.name
        if name == "oci-logging":
            query = _render(self.spec.get(
                "query", 'search "{compartment}" | where level = ERROR'),
                service, self.spec).replace("{compartment}", compartment)
            data = self._call(
                "POST", f"https://logging.{region}.oci.oraclecloud.com/20200831/search",
                {"timeStart": _iso(start), "timeEnd": _iso(end),
                 "searchQuery": query, "isReturnFieldInfo": False})
            logs = []
            for result in data.get("results", []) or []:
                content = (result.get("data") or {}).get("logContent") or result
                logs.append(str(content.get("data") or content)[:500])
            return {"logs": logs}
        if name == "oci-monitoring":
            query = _render(self.spec.get(
                "query", 'CpuUtilization[5m]{{resourceDisplayName = "{service}"}}.mean()'),
                service, self.spec)
            data = self._call(
                "POST",
                f"https://telemetry.{region}.oraclecloud.com/20180401/metrics/actions/summarizeMetricsData?compartmentId={compartment}",
                {"namespace": self.spec.get("metric_namespace", "oci_computeagent"),
                 "query": query, "startTime": _iso(start), "endTime": _iso(end),
                 "resolution": "5m"})
            metrics = {}
            for item in data if isinstance(data, list) else []:
                points = item.get("aggregatedDatapoints") or []
                if points:
                    metrics[str(item.get("name", "metric"))] = float(points[-1]["value"])
            return {"metrics": metrics}
        if name == "oci-apm":
            domain_id = _env(self.spec, "apm_domain_id", "OCI_APM_DOMAIN_OCID")
            if not domain_id:
                raise NativeClientError("oci", None, "apm_domain_id required")
            params = urllib.parse.urlencode({
                "apmDomainId": domain_id,
                "timeStartGreaterThanOrEqualTo": _iso(start),
                "timeStartLessThanOrEqualTo": _iso(end),
                "serviceName": service})
            data = self._call(
                "GET", f"https://apm-traces.{region}.oci.oraclecloud.com/20200630/traces?{params}")
            traces = []
            for trace in data.get("items", []) or []:
                traces.append(_span(trace.get("traceId"), trace.get("spanId"),
                                    trace.get("serviceName", service),
                                    trace.get("operationName", "span"),
                                    float(trace.get("durationInMs", 0) or 0),
                                    bool(trace.get("error"))))
            return {"traces": traces}
        if name == "oci-oke-events":
            params = urllib.parse.urlencode({"compartmentId": compartment})
            data = self._call(
                "GET", f"https://containerengine.{region}.oci.oraclecloud.com/20180222/clusters?{params}")
            return {"deploys": [{"version": c.get("kubernetesVersion", ""),
                                 "status": c.get("lifecycleState", ""),
                                 "name": c.get("name", "")}
                                for c in data if isinstance(data, list)]}
        raise NativeClientError("oci", None, f"no native client for {name}")


# --------------------------------------------------------------------------
# Kubernetes API (in-cluster serviceaccount, kubeconfig token, env token)
# --------------------------------------------------------------------------

class KubernetesNative(_Base):
    def _connection(self) -> tuple[str, str, str]:
        server = _env(self.spec, "server", "WAR_ROOM_K8S_SERVER")
        token = _env(self.spec, "access_token", "WAR_ROOM_K8S_TOKEN")
        namespace = str(self.spec.get("namespace", "default"))
        if not server and os.environ.get("KUBERNETES_SERVICE_HOST"):
            host = os.environ["KUBERNETES_SERVICE_HOST"]
            port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
            server = f"https://{host}:{port}"
        token_path = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
        if not token and token_path.exists():
            token = token_path.read_text().strip()
        ns_path = Path("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
        if ns_path.exists() and "namespace" not in self.spec:
            namespace = ns_path.read_text().strip()
        if not (server and token):
            server, token = self._kubeconfig(server, token)
        if not server:
            raise NativeClientError("kubernetes", None,
                                    "no Kubernetes API server (config, in-cluster, or kubeconfig)")
        return server.rstrip("/"), token, namespace

    def _kubeconfig(self, server: str, token: str) -> tuple[str, str]:
        path = Path(os.environ.get("KUBECONFIG", "~/.kube/config")).expanduser()
        if path.exists():
            text = path.read_text()
            if not server:
                match = re.search(r"^\s*server:\s*(\S+)", text, re.M)
                server = match.group(1) if match else ""
            if not token:
                match = re.search(r"^\s*token:\s*(\S+)", text, re.M)
                token = match.group(1) if match else ""
        return server, token

    def _get(self, path: str) -> Any:
        server, token, _ = self._connection()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return self.http.json("GET", server + path, headers)

    def _list(self, path: str) -> list[dict]:
        items, continue_token = [], ""
        for _ in range(10):  # continue-token pagination, bounded
            separator = "&" if "?" in path else "?"
            suffix = f"{separator}limit=500" + \
                (f"&continue={urllib.parse.quote(continue_token)}" if continue_token else "")
            data = self._get(path + suffix)
            items += data.get("items", []) or []
            continue_token = (data.get("metadata") or {}).get("continue", "")
            if not continue_token:
                break
        return items

    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        _, _, namespace = self._connection()
        selector = urllib.parse.quote(f"app={service}")
        if self.name == "kubernetes-events":
            events = self._list(
                f"/api/v1/namespaces/{namespace}/events?fieldSelector=type%3DWarning")
            return {"deploys": [{"version": "", "reason": e.get("reason", ""),
                                 "message": e.get("message", ""),
                                 "name": (e.get("involvedObject") or {}).get("name", "")}
                                for e in events]}
        pods = self._list(f"/api/v1/namespaces/{namespace}/pods?labelSelector={selector}")
        logs: list[str] = []
        deploys = []
        for pod in pods[:5]:
            pod_name = (pod.get("metadata") or {}).get("name", "")
            statuses = (pod.get("status") or {}).get("containerStatuses", []) or []
            restarts = sum(int(s.get("restartCount", 0)) for s in statuses)
            deploys.append({"version": "", "name": pod_name,
                            "status": (pod.get("status") or {}).get("phase", ""),
                            "restarts": restarts})
            if pod_name and self.spec.get("pod_logs", True):
                server, token, _ = self._connection()
                result = self.http.request(
                    "GET", f"{server}/api/v1/namespaces/{namespace}/pods/"
                    f"{pod_name}/log?tailLines=100",
                    {"Authorization": f"Bearer {token}"} if token else {})
                logs += [line for line in result.text().splitlines()
                         if "ERROR" in line or "Error" in line][:50]
        metrics: dict[str, float] = {}
        try:  # metrics-server API is optional in many clusters
            data = self._get(f"/apis/metrics.k8s.io/v1beta1/namespaces/{namespace}"
                             f"/pods?labelSelector={selector}")
            for item in data.get("items", []) or []:
                for container in item.get("containers", []) or []:
                    usage = container.get("usage") or {}
                    if usage.get("cpu"):
                        metrics["cpu"] = metrics.get("cpu", 0) + _k8s_cpu(usage["cpu"])
                    if usage.get("memory"):
                        metrics["memory_bytes"] = metrics.get("memory_bytes", 0) + \
                            _k8s_memory(usage["memory"])
        except NativeClientError:
            pass
        out: dict[str, Any] = {"deploys": deploys}
        if logs:
            out["logs"] = logs
        if metrics:
            out["metrics"] = metrics
        return out


def _k8s_cpu(value: str) -> float:
    text = str(value)
    return float(text[:-1]) / 1000 if text.endswith("m") else float(text.rstrip("n")) / 1e9 \
        if text.endswith("n") else float(text)


def _k8s_memory(value: str) -> float:
    match = re.match(r"([\d.]+)(Ki|Mi|Gi|Ti|K|M|G)?$", str(value))
    if not match:
        return 0.0
    factor = {"Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4,
              "K": 1000, "M": 1000 ** 2, "G": 1000 ** 3, None: 1}[match.group(2)]
    return float(match.group(1)) * factor


# --------------------------------------------------------------------------
# Generic observability native HTTP query APIs
# --------------------------------------------------------------------------

class GenericNative(_Base):
    def _base(self, env_name: str, default: str = "") -> str:
        base = _env(self.spec, "endpoint", env_name) or _env(self.spec, "url") or default
        if not base:
            raise NativeClientError(self.name, None,
                                    f"endpoint required (config or {env_name})")
        return base.rstrip("/")

    def _auth_headers(self, env_name: str, header: str = "Authorization",
                      prefix: str = "Bearer ") -> dict:
        token = _env(self.spec, "access_token", env_name,
                     str(self.spec.get("auth_env", "")))
        return {header: f"{prefix}{token}"} if token else {}

    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        start, end = self.window()
        name = self.name
        if name == "prometheus":
            base = self._base("PROMETHEUS_URL", "http://localhost:9090")
            query = _render(self.spec.get(
                "query", 'rate(http_requests_total{{service="{service}",code=~"5.."}}[5m])'),
                service, self.spec)
            params = urllib.parse.urlencode({"query": query, "time": int(end.timestamp())})
            data = self.http.json("GET", f"{base}/api/v1/query?{params}",
                                  self._auth_headers("WAR_ROOM_PROMETHEUS_TOKEN"))
            metrics = {}
            for series in (data.get("data") or {}).get("result", []) or []:
                labels = series.get("metric") or {}
                key = labels.get("__name__", "prometheus_value")
                value = series.get("value") or [None, None]
                if value[1] is not None:
                    metrics[str(key)] = float(value[1])
            return {"metrics": metrics}
        if name == "loki":
            base = self._base("LOKI_URL", "http://localhost:3100")
            query = _render(self.spec.get("query", '{{service="{service}"}} |= "ERROR"'),
                            service, self.spec)
            params = urllib.parse.urlencode({
                "query": query, "start": int(start.timestamp() * 1e9),
                "end": int(end.timestamp() * 1e9), "limit": 100, "direction": "backward"})
            headers = self._auth_headers("WAR_ROOM_LOKI_TOKEN")
            if self.spec.get("tenant"):
                headers["X-Scope-OrgID"] = str(self.spec["tenant"])
            data = self.http.json("GET", f"{base}/loki/api/v1/query_range?{params}", headers)
            logs = []
            for stream in (data.get("data") or {}).get("result", []) or []:
                logs += [str(entry[1]) for entry in stream.get("values", []) if len(entry) > 1]
            return {"logs": logs}
        if name == "tempo":
            base = self._base("TEMPO_URL", "http://localhost:3200")
            query = _render(self.spec.get(
                "query", '{{ resource.service.name = "{service}" && status = error }}'),
                service, self.spec)
            params = urllib.parse.urlencode({"q": query, "limit": 20,
                                             "start": int(start.timestamp()),
                                             "end": int(end.timestamp())})
            headers = self._auth_headers("WAR_ROOM_TEMPO_TOKEN")
            if self.spec.get("tenant"):
                headers["X-Scope-OrgID"] = str(self.spec["tenant"])
            data = self.http.json("GET", f"{base}/api/search?{params}", headers)
            return {"traces": [_span(t.get("traceID"), t.get("traceID"), service,
                                     t.get("rootTraceName", "trace"),
                                     float(t.get("durationMs", 0) or 0), True)
                               for t in data.get("traces", []) or []]}
        if name == "jaeger":
            base = self._base("JAEGER_URL", "http://localhost:16686")
            params = urllib.parse.urlencode({
                "service": service, "start": int(start.timestamp() * 1e6),
                "end": int(end.timestamp() * 1e6), "limit": 20,
                "tags": json.dumps({"error": "true"})})
            data = self.http.json("GET", f"{base}/api/traces?{params}",
                                  self._auth_headers("WAR_ROOM_JAEGER_TOKEN"))
            traces = []
            for trace in data.get("data", []) or []:
                processes = trace.get("processes") or {}
                for span in trace.get("spans", []) or []:
                    process = processes.get(span.get("processID"), {})
                    tags = {t.get("key"): t.get("value") for t in span.get("tags", [])}
                    traces.append(_span(trace.get("traceID"), span.get("spanID"),
                                        process.get("serviceName", service),
                                        span.get("operationName", "span"),
                                        float(span.get("duration", 0)) / 1000,
                                        tags.get("error") in (True, "true")))
            return {"traces": traces}
        if name == "grafana":
            base = self._base("GRAFANA_URL", "http://localhost:3000")
            params = urllib.parse.urlencode({
                "from": int(start.timestamp() * 1000), "to": int(end.timestamp() * 1000),
                "tags": service, "limit": 100})
            data = self.http.json("GET", f"{base}/api/annotations?{params}",
                                  self._auth_headers("WAR_ROOM_GRAFANA_TOKEN"))
            return {"deploys": [{"version": "", "message": a.get("text", ""),
                                 "created_at": a.get("time", "")}
                                for a in data if isinstance(data, list)]}
        if name == "datadog":
            site = self.spec.get("site", "datadoghq.com")
            headers = {"DD-API-KEY": os.environ.get("DD_API_KEY", ""),
                       "DD-APPLICATION-KEY": os.environ.get("DD_APP_KEY", "")}
            if not headers["DD-API-KEY"]:
                raise NativeClientError("datadog", None, "DD_API_KEY env required")
            query = _render(self.spec.get(
                "query", "avg:trace.web.request.errors{{service:{service}}}"),
                service, self.spec)
            params = urllib.parse.urlencode({"from": int(start.timestamp()),
                                             "to": int(end.timestamp()), "query": query})
            data = self.http.json("GET", f"https://api.{site}/api/v1/query?{params}", headers)
            metrics = {}
            for series in data.get("series", []) or []:
                points = [p for p in series.get("pointlist", []) if p and p[1] is not None]
                if points:
                    metrics[str(series.get("metric", "datadog_value"))] = float(points[-1][1])
            return {"metrics": metrics}
        if name == "new-relic":
            api_key = _env(self.spec, "access_token", "NEW_RELIC_API_KEY",
                           "WAR_ROOM_NEWRELIC_TOKEN")
            if not api_key:
                raise NativeClientError("new-relic", None, "NEW_RELIC_API_KEY env required")
            account = _env(self.spec, "account_id", "NEW_RELIC_ACCOUNT_ID")
            if not account:
                raise NativeClientError("new-relic", None, "account_id required")
            nrql = _render(self.spec.get(
                "query", "SELECT count(*) FROM TransactionError WHERE appName = '{service}'"),
                service, self.spec)
            graphql = {"query": "query($accountId: Int!, $nrql: Nrql!) { actor { "
                                "account(id: $accountId) { nrql(query: $nrql) { results } } } }",
                       "variables": {"accountId": int(account), "nrql": nrql}}
            data = self.http.json("POST", "https://api.newrelic.com/graphql",
                                  {"API-Key": api_key}, graphql)
            results = (((data.get("data") or {}).get("actor") or {}).get("account") or {}) \
                .get("nrql", {}).get("results", [])
            metrics = {}
            for row in results:
                for key, value in row.items():
                    if isinstance(value, (int, float)):
                        metrics[str(key)] = float(value)
            return {"metrics": metrics}
        if name == "splunk":
            base = self._base("SPLUNK_URL")
            token = _env(self.spec, "access_token", "SPLUNK_TOKEN", "WAR_ROOM_SPLUNK_TOKEN")
            query = _render(self.spec.get(
                "query", 'search index=main service="{service}" ERROR'), service, self.spec)
            if not query.lstrip().startswith("search"):
                query = "search " + query
            body = urllib.parse.urlencode({
                "search": query, "output_mode": "json", "exec_mode": "oneshot",
                "earliest_time": _iso(start), "latest_time": _iso(end),
                "count": 100}).encode()
            headers = {"Authorization": f"Bearer {token}",
                       "Content-Type": "application/x-www-form-urlencoded"}
            result = self.http.request("POST", f"{base}/services/search/jobs", headers, body)
            logs = []
            for line in result.text().splitlines():  # Splunk streams JSON lines
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                row = entry.get("result") or entry
                if isinstance(row, dict) and row.get("_raw"):
                    logs.append(str(row["_raw"])[:500])
            return {"logs": logs}
        raise NativeClientError(name, None, f"no native client for {name}")


_CLIENTS: list[tuple[set[str], type]] = [
    ({"aws-cloudwatch-logs", "aws-cloudwatch-metrics", "aws-xray",
      "aws-ecs-events", "aws-eks-events"}, AwsNative),
    ({"gcp-cloud-logging", "gcp-cloud-monitoring", "gcp-cloud-trace",
      "gcp-gke-events"}, GcpNative),
    ({"azure-monitor-logs", "azure-log-analytics", "azure-monitor-metrics",
      "azure-app-insights", "azure-aks-events"}, AzureNative),
    ({"oci-logging", "oci-monitoring", "oci-apm", "oci-oke-events"}, OciNative),
    ({"kubernetes", "kubernetes-events"}, KubernetesNative),
    ({"prometheus", "loki", "tempo", "jaeger", "grafana", "datadog",
      "new-relic", "splunk"}, GenericNative),
]


def build_native(name: str, spec: dict | None = None,
                 transport: Transport | None = None, kind: str = "context"):
    """Native connector for one integrator name (mode: native)."""
    for names, client in _CLIENTS:
        if name in names:
            return client(name=name, spec=dict(spec or {}),
                          transport=transport, kind=kind)
    raise NativeClientError(name, None,
                            f"{name} has no native client; use mode http/file/mock")
