"""Cloud-agnostic telemetry adapters.

One normalized shape everywhere: fetch(service, trigger) ->
{logs: [...], metrics: {...}, deploys: [...]}.

Modes per adapter:
- mock/file: deterministic demo + tests, no network, no credentials.
- http: real REST call with stdlib urllib. Endpoint + auth header come from
  config/environment in YOUR deployment; this repo never stores credentials.
  Response mapping is tolerant: nested {data|result|items} wrappers and the
  common field spellings of each cloud are normalized.

Supported backends (same interface, any environment):
  AWS CloudWatch Logs/Metrics, X-Ray, ECS/EKS events
  GCP Cloud Logging, Cloud Monitoring, GKE events
  Azure Monitor / Log Analytics, AKS events
  Oracle OCI Logging, OCI Monitoring, OKE events
  Kubernetes events/metrics (any distro, on-prem included)
  Prometheus, Loki, Grafana, Datadog, generic HTTP JSON
"""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request
from typing import Any

from .connectors import FileConnector, MockConnector, Trigger

# backend -> (kind, default env prefix, what it provides)
ADAPTER_CATALOG: dict[str, dict[str, str]] = {
    "aws-cloudwatch-logs": {"kind": "logs", "cloud": "aws", "provides": "CloudWatch Logs error lines"},
    "aws-cloudwatch-metrics": {"kind": "metrics", "cloud": "aws", "provides": "CloudWatch metrics (5xx, latency, CPU/mem)"},
    "aws-xray": {"kind": "traces", "cloud": "aws", "provides": "X-Ray fault/throttle traces"},
    "aws-ecs-events": {"kind": "deploys", "cloud": "aws", "provides": "ECS/EKS deployment + task events"},
    "gcp-cloud-logging": {"kind": "logs", "cloud": "gcp", "provides": "Cloud Logging severity>=ERROR entries"},
    "gcp-cloud-monitoring": {"kind": "metrics", "cloud": "gcp", "provides": "Cloud Monitoring time series"},
    "gcp-gke-events": {"kind": "deploys", "cloud": "gcp", "provides": "GKE rollout + pod events"},
    "azure-monitor-logs": {"kind": "logs", "cloud": "azure", "provides": "Log Analytics / Azure Monitor logs"},
    "azure-monitor-metrics": {"kind": "metrics", "cloud": "azure", "provides": "Azure Monitor platform metrics"},
    "azure-aks-events": {"kind": "deploys", "cloud": "azure", "provides": "AKS deployment + pod events"},
    "oci-logging": {"kind": "logs", "cloud": "oracle", "provides": "OCI Logging search results"},
    "oci-monitoring": {"kind": "metrics", "cloud": "oracle", "provides": "OCI Monitoring metric data points"},
    "oci-oke-events": {"kind": "deploys", "cloud": "oracle", "provides": "OKE deployment + pod events"},
    "kubernetes": {"kind": "context", "cloud": "on-prem", "provides": "K8s events, pod restarts, rollout history"},
    "prometheus": {"kind": "metrics", "cloud": "generic", "provides": "PromQL instant queries"},
    "loki": {"kind": "logs", "cloud": "generic", "provides": "LogQL log streams"},
    "grafana": {"kind": "context", "cloud": "generic", "provides": "Grafana annotations + alert state"},
    "datadog": {"kind": "metrics", "cloud": "generic", "provides": "Datadog metrics/logs/monitors"},
    "generic-http": {"kind": "context", "cloud": "generic", "provides": "Any internal JSON telemetry endpoint"},
}

METRIC_ALIASES = {
    "error_rate": ("error_rate", "5xx_rate", "http_5xx_rate", "error_ratio", "fault_rate"),
    "p99_latency_ms": ("p99_latency_ms", "p99_ms", "latency_p99_ms", "duration_p99_ms"),
    "cpu_percent": ("cpu_percent", "cpu_utilization", "cpu_pct"),
    "memory_percent": ("memory_percent", "memory_utilization", "mem_pct"),
    "queue_depth": ("queue_depth", "backlog", "messages_visible"),
}


def normalize(payload: Any) -> dict[str, Any]:
    """Tolerantly normalize any cloud response into the war-room shape."""
    if not isinstance(payload, dict):
        return {}
    for wrapper in ("data", "result", "items", "results", "value"):
        inner = payload.get(wrapper)
        if isinstance(inner, dict) and not any(k in payload for k in ("logs", "metrics", "deploys")):
            payload = inner
            break
    logs: list[str] = []
    for entry in payload.get("logs", []) or []:
        if isinstance(entry, dict):
            logs.append(str(entry.get("message") or entry.get("textPayload")
                            or entry.get("msg") or json.dumps(entry)[:300]))
        else:
            logs.append(str(entry))
    raw_metrics: dict[str, Any] = {}
    if isinstance(payload.get("metrics"), dict):
        raw_metrics.update(payload["metrics"])
    for series in payload.get("timeSeries", []) or []:  # GCP/Azure style points
        if isinstance(series, dict) and "metric" in series:
            points = series.get("points") or series.get("data") or []
            if points:
                last = points[-1]
                raw_metrics[str(series["metric"])] = (
                    last.get("value", last) if isinstance(last, dict) else last)
    metrics: dict[str, float] = {}
    for canonical, aliases in METRIC_ALIASES.items():
        for alias in aliases:
            if alias in raw_metrics:
                try:
                    metrics[canonical] = float(raw_metrics[alias])
                except (TypeError, ValueError):
                    pass
                break
    for key, value in raw_metrics.items():
        if key not in metrics:
            try:
                metrics[str(key)] = float(value)
            except (TypeError, ValueError):
                pass
    deploys = [d for d in (payload.get("deploys") or payload.get("deployments") or [])
               if isinstance(d, dict)]
    out: dict[str, Any] = {}
    if logs:
        out["logs"] = logs
    if metrics:
        out["metrics"] = metrics
    if deploys:
        out["deploys"] = deploys
    return out


class HttpAdapter:
    """Real HTTP adapter. URL may contain {service}. Auth header value is read
    from the named environment variable at call time, never stored in config."""

    def __init__(self, name: str, url: str, kind: str = "context",
                 auth_env: str = "", auth_header: str = "Authorization",
                 timeout: float = 10.0, headers: dict[str, str] | None = None):
        self.name, self.url, self.kind = name, url, kind
        self.auth_env, self.auth_header = auth_env, auth_header
        self.timeout, self.headers = timeout, headers or {}

    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        url = self.url.replace("{service}", urllib.parse.quote(service, safe=""))
        headers = {"Accept": "application/json", **self.headers}
        if self.auth_env and os.environ.get(self.auth_env):
            headers[self.auth_header] = os.environ[self.auth_env]
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return normalize(json.loads(resp.read() or b"{}"))


def build_adapter(name: str, spec: dict[str, Any] | None = None):
    """Build one adapter from config spec: {mode: mock|file|http, ...}."""
    spec = spec or {}
    meta = ADAPTER_CATALOG.get(name, {"kind": "context"})
    mode = str(spec.get("mode", "mock")).lower()
    if mode == "file":
        return FileConnector(name, spec["path"])
    if mode == "http":
        return HttpAdapter(name=name, url=spec["url"], kind=meta["kind"],
                           auth_env=spec.get("auth_env", ""),
                           auth_header=spec.get("auth_header", "Authorization"),
                           timeout=float(spec.get("timeout", 10)))
    return MockConnector(name, meta["kind"], spec.get("data") or {})


def build_adapters(config: dict[str, Any] | None) -> list:
    """config['adapters'] = {name: spec, ...} -> connector list."""
    adapters_cfg = (config or {}).get("adapters", {}) or {}
    return [build_adapter(name, spec or {}) for name, spec in adapters_cfg.items()]
