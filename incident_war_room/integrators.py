"""Programmable, configurable integrators: pick-and-choose observability.

Declarative config (YAML/JSON) selects integrators by name, per-cloud
presets expand to that cloud's out-of-box observability products, and each
integrator can be enabled/disabled, pointed at an endpoint, given an
auth env-var NAME (never a secret value), and a query template.

    integrators:
      preset: aws            # aws|gcp|azure|oracle|kubernetes|onprem
      disable: [aws-xray]
      items:
        aws-cloudwatch-logs:
          mode: native       # mock|file|http|native
          endpoint: https://proxy.internal/cloudwatch/logs/{service}
          auth_env: WAR_ROOM_AWS_TOKEN
          query: "filter @message like /ERROR/  # {service} {window_minutes}m"

Programmable: register your own with @register_integrator (see sdk docs).
Every integrator returns the normalized shape
{logs, metrics, deploys, traces}; a dead integrator degrades, never kills
the war room. Credentials come from the environment / cloud workload
identity in YOUR deployment; this repo never stores secrets.
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Callable

from .adapters import HttpAdapter, normalize
from .connectors import FileConnector, MockConnector, Trigger
from .native import NATIVE_INTEGRATORS, build_native

# name -> catalog entry. iam = least-privilege READ-ONLY access to grant.
def _e(cloud, kind, product, provides, iam, auth_env, query):
    return {"cloud": cloud, "kind": kind, "product": product,
            "provides": provides, "iam_readonly": iam,
            "auth_env": auth_env, "query_template": query}


INTEGRATOR_CATALOG: dict[str, dict[str, str]] = {
    # AWS
    "aws-cloudwatch-logs": _e("aws", "logs", "Amazon CloudWatch Logs",
        "error log lines per log group", "logs:FilterLogEvents, logs:GetLogEvents (read-only)",
        "WAR_ROOM_AWS_TOKEN", "filter @message like /ERROR/ | sort @timestamp desc"),
    "aws-cloudwatch-metrics": _e("aws", "metrics", "Amazon CloudWatch Metrics",
        "5xx, latency, CPU/mem, queue depth", "cloudwatch:GetMetricData, cloudwatch:ListMetrics",
        "WAR_ROOM_AWS_TOKEN", "AWS/ApplicationELB HTTPCode_Target_5XX_Count {service}"),
    "aws-xray": _e("aws", "traces", "AWS X-Ray",
        "fault/throttle traces, segment latency", "xray:GetTraceSummaries, xray:BatchGetTraces",
        "WAR_ROOM_AWS_TOKEN", "service({service}) AND fault = true"),
    "aws-ecs-events": _e("aws", "deploys", "Amazon ECS",
        "service deployment + task stop events", "ecs:DescribeServices, ecs:ListTasks",
        "WAR_ROOM_AWS_TOKEN", "ecs service events {service}"),
    "aws-eks-events": _e("aws", "deploys", "Amazon EKS",
        "rollout + pod events", "eks:DescribeCluster + k8s get/list events,pods (read-only)",
        "WAR_ROOM_AWS_TOKEN", "kubectl get events --field-selector involvedObject.name={service}"),
    # GCP
    "gcp-cloud-logging": _e("gcp", "logs", "Google Cloud Logging",
        "severity>=ERROR entries", "roles/logging.viewer",
        "WAR_ROOM_GCP_TOKEN", 'resource.labels.service_name="{service}" severity>=ERROR'),
    "gcp-cloud-monitoring": _e("gcp", "metrics", "Google Cloud Monitoring",
        "time series: request count/latency, CPU/mem", "roles/monitoring.viewer",
        "WAR_ROOM_GCP_TOKEN", 'metric.type="run.googleapis.com/request_count" resource.label.service_name="{service}"'),
    "gcp-cloud-trace": _e("gcp", "traces", "Google Cloud Trace",
        "trace spans, error traces, latency breakdown", "roles/cloudtrace.user (read traces)",
        "WAR_ROOM_GCP_TOKEN", "+span:{service} +error:true"),
    "gcp-gke-events": _e("gcp", "deploys", "Google Kubernetes Engine",
        "rollout + pod events", "roles/container.viewer",
        "WAR_ROOM_GCP_TOKEN", "kubectl get events --field-selector involvedObject.name={service}"),
    # Azure
    "azure-monitor-logs": _e("azure", "logs", "Azure Monitor Logs",
        "platform + diagnostic logs", "Log Analytics Reader",
        "WAR_ROOM_AZURE_TOKEN", "AzureDiagnostics | where Resource == '{service}' | where Level == 'Error'"),
    "azure-log-analytics": _e("azure", "logs", "Azure Log Analytics (KQL)",
        "KQL log queries over workspace", "Log Analytics Reader",
        "WAR_ROOM_AZURE_TOKEN", "AppExceptions | where AppRoleName == '{service}' | summarize count() by bin(TimeGenerated, 5m)"),
    "azure-monitor-metrics": _e("azure", "metrics", "Azure Monitor Metrics",
        "platform metrics: 5xx, latency, CPU/mem", "Monitoring Reader",
        "WAR_ROOM_AZURE_TOKEN", "Http5xx, AverageResponseTime for {service}"),
    "azure-app-insights": _e("azure", "traces", "Azure Application Insights",
        "requests, dependencies, exceptions, traces", "Log Analytics Reader / Application Insights Component Contributor (read)",
        "WAR_ROOM_AZURE_TOKEN", "dependencies | where cloud_RoleName == '{service}' | where success == false"),
    "azure-aks-events": _e("azure", "deploys", "Azure Kubernetes Service",
        "rollout + pod events", "Azure Kubernetes Service Cluster User Role + k8s get/list (read-only)",
        "WAR_ROOM_AZURE_TOKEN", "kubectl get events --field-selector involvedObject.name={service}"),
    # Oracle
    "oci-logging": _e("oracle", "logs", "OCI Logging",
        "log search results", "allow group war-room to read log-content in compartment (read-only)",
        "WAR_ROOM_OCI_TOKEN", 'search "{service}" | where level = ERROR'),
    "oci-monitoring": _e("oracle", "metrics", "OCI Monitoring",
        "metric data points + alarms", "allow group war-room to read metrics in compartment",
        "WAR_ROOM_OCI_TOKEN", "CpuUtilization[5m]{{resourceDisplayName = \"{service}\"}}.mean()"),
    "oci-apm": _e("oracle", "traces", "OCI APM",
        "trace spans, error traces, service topology", "allow group war-room to read apm-traces in compartment",
        "WAR_ROOM_OCI_TOKEN", "service = {service} AND error = true"),
    "oci-oke-events": _e("oracle", "deploys", "OCI Container Engine (OKE)",
        "rollout + pod events", "allow group war-room to read clusters in compartment + k8s get/list",
        "WAR_ROOM_OCI_TOKEN", "kubectl get events --field-selector involvedObject.name={service}"),
    # Kubernetes / OpenTelemetry / generic observability
    "kubernetes": _e("kubernetes", "context", "Kubernetes API",
        "events, pod restarts, rollout history, node conditions",
        "ClusterRole: get/list/watch events,pods,deployments,nodes (read-only)",
        "WAR_ROOM_K8S_TOKEN", "GET /api/v1/namespaces/{namespace}/events"),
    "kubernetes-events": _e("kubernetes", "deploys", "Kubernetes Events",
        "Warning events: OOMKilled, CrashLoopBackOff, FailedScheduling",
        "ClusterRole: get/list/watch events (read-only)",
        "WAR_ROOM_K8S_TOKEN", "GET /api/v1/events?fieldSelector=type=Warning"),
    "opentelemetry": _e("generic", "traces", "OpenTelemetry (OTLP)",
        "OTLP traces/metrics/logs from any collector", "collector read endpoint token (read-only)",
        "WAR_ROOM_OTEL_TOKEN", "service.name={service} status=ERROR"),
    "prometheus": _e("generic", "metrics", "Prometheus",
        "PromQL instant/range queries", "read-only query API token",
        "WAR_ROOM_PROMETHEUS_TOKEN", 'rate(http_requests_total{{service="{service}",code=~"5.."}}[5m])'),
    "loki": _e("generic", "logs", "Grafana Loki",
        "LogQL log streams", "read-only tenant token",
        "WAR_ROOM_LOKI_TOKEN", '{{service="{service}"}} |= "ERROR"'),
    "tempo": _e("generic", "traces", "Grafana Tempo",
        "TraceQL trace search", "read-only tenant token",
        "WAR_ROOM_TEMPO_TOKEN", '{{ resource.service.name = "{service}" && status = error }}'),
    "jaeger": _e("generic", "traces", "Jaeger",
        "trace search by service/tag/error", "read-only query API",
        "WAR_ROOM_JAEGER_TOKEN", "service={service}&tags={{\"error\":\"true\"}}"),
    "grafana": _e("generic", "context", "Grafana",
        "annotations, alert state, dashboard links", "Viewer role / read-only service account",
        "WAR_ROOM_GRAFANA_TOKEN", "GET /api/annotations?tags={service}"),
    "datadog": _e("generic", "metrics", "Datadog",
        "metrics, logs, monitors, APM traces", "read-only API+app keys (metrics/logs/traces read)",
        "WAR_ROOM_DATADOG_TOKEN", "avg(last_5m):trace.web.request.errors{{service:{service}}}"),
    "new-relic": _e("generic", "metrics", "New Relic",
        "NRQL metrics/logs/traces", "read-only user API key (NerdGraph query)",
        "WAR_ROOM_NEWRELIC_TOKEN", "SELECT count(*) FROM TransactionError WHERE appName = '{service}'"),
    "splunk": _e("generic", "logs", "Splunk",
        "SPL log search results", "search-only role (read indexes)",
        "WAR_ROOM_SPLUNK_TOKEN", 'index=main service="{service}" ERROR | stats count by host'),
    "generic-http": _e("generic", "context", "Generic HTTP JSON",
        "any internal JSON telemetry endpoint", "your endpoint's read-only token",
        "WAR_ROOM_GENERIC_TOKEN", "GET /telemetry/{service}"),
}

PRESETS: dict[str, list[str]] = {
    "aws": ["aws-cloudwatch-logs", "aws-cloudwatch-metrics", "aws-xray",
            "aws-ecs-events", "aws-eks-events"],
    "gcp": ["gcp-cloud-logging", "gcp-cloud-monitoring", "gcp-cloud-trace",
            "gcp-gke-events"],
    "azure": ["azure-monitor-logs", "azure-log-analytics", "azure-monitor-metrics",
              "azure-app-insights", "azure-aks-events"],
    "oracle": ["oci-logging", "oci-monitoring", "oci-apm", "oci-oke-events"],
    "kubernetes": ["kubernetes", "kubernetes-events", "prometheus", "loki",
                   "opentelemetry", "grafana"],
    "onprem": ["prometheus", "loki", "tempo", "grafana", "kubernetes",
               "opentelemetry"],
    "generic": ["prometheus", "loki", "opentelemetry", "grafana", "generic-http"],
}

ALLOWED_KEYS = {"enabled", "mode", "endpoint", "url", "path", "auth_env",
                "auth_header", "query", "timeout", "headers", "data",
                "namespace", "project", "region", "window_minutes",
                # native client options (values are identifiers, never secrets)
                "retries", "profile", "log_group", "filter_pattern", "cluster",
                "metric_namespace", "metric_names", "dimension_name",
                "dimension_value", "credentials_path", "scopes", "location",
                "tenant_id", "client_id", "client_secret_env", "workspace_id",
                "app_id", "resource_id", "subscription_id", "resource_group",
                "tenancy", "user", "fingerprint", "key_file", "compartment_id",
                "apm_domain_id", "server", "pod_logs", "tenant", "site",
                "account_id", "transport"}
SECRET_KEYS = {"token", "password", "secret", "api_key", "apikey", "credential"}
PLACEHOLDERS = {"service", "namespace", "project", "region", "window_minutes"}
MODES = {"mock", "file", "http", "native"}

# Programmable registry: name -> {kind, cloud, schema, factory}
CUSTOM_INTEGRATORS: dict[str, dict[str, Any]] = {}


def register_integrator(name: str, kind: str = "context", cloud: str = "custom",
                        schema: dict[str, Any] | None = None,
                        provides: str = "custom integrator") -> Callable:
    """Decorator: register a custom integrator.

    The function receives (service, trigger, config) and returns the
    normalized {logs, metrics, deploys, traces} dict; or decorate a class
    with fetch(service, trigger). schema = {key: {"required": bool,
    "type": "str"|"number"|"bool"}} validated before build.
    """
    def wrap(target):
        CUSTOM_INTEGRATORS[name] = {"kind": kind, "cloud": cloud,
                                    "schema": schema or {},
                                    "provides": provides, "target": target}
        INTEGRATOR_CATALOG.setdefault(name, _e(cloud, kind, name, provides,
                                               "your read-only access", "", ""))
        return target
    return wrap


# Back-compat alias name for SDK users.
integrator = register_integrator


def resolve_selection(config: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Config -> ordered {integrator_name: spec} after preset/enable/disable.

    Accepts integrators as: preset name string, list of names/dicts, or
    {preset, enable, disable, items}. Legacy config['adapters'] merges in.
    """
    cfg = (config or {}).get("integrators") or {}
    selected: dict[str, dict[str, Any]] = {}
    if isinstance(cfg, str):
        cfg = {"preset": cfg}
    if isinstance(cfg, list):
        for entry in cfg:
            if isinstance(entry, str):
                selected[entry] = {}
            elif isinstance(entry, dict) and entry.get("name"):
                selected[str(entry["name"])] = {k: v for k, v in entry.items() if k != "name"}
        cfg = {}
    preset = cfg.get("preset")
    if preset:
        for name in PRESETS.get(str(preset), []):
            selected.setdefault(name, {})
    for name in cfg.get("enable", []) or []:
        selected.setdefault(str(name), {})
    items = cfg.get("items", {}) or {}
    if isinstance(items, dict):
        for name, spec in items.items():
            merged = dict(selected.get(str(name), {}))
            merged.update(spec or {})
            selected[str(name)] = merged
    for name, spec in ((config or {}).get("adapters", {}) or {}).items():
        merged = dict(selected.get(str(name), {}))
        merged.update(spec or {})
        selected[str(name)] = merged
    for name in cfg.get("disable", []) or []:
        selected.pop(str(name), None)
    return {n: s for n, s in selected.items() if s.get("enabled", True) is not False}


def validate_config(config: dict[str, Any] | None) -> dict[str, Any]:
    """Schema validation. Returns {valid, errors, warnings, selected}."""
    errors: list[str] = []
    warnings: list[str] = []
    cfg = (config or {}).get("integrators") or {}
    if isinstance(cfg, dict) and cfg.get("preset") and str(cfg["preset"]) not in PRESETS:
        errors.append(f"unknown preset '{cfg['preset']}' (choose {sorted(PRESETS)})")
    selected = resolve_selection(config)
    if not selected:
        warnings.append("no integrators selected; telemetry will be empty/mock")
    for name, spec in selected.items():
        if name not in INTEGRATOR_CATALOG:
            errors.append(f"{name}: unknown integrator (see `integrators list`)")
            continue
        if not isinstance(spec, dict):
            errors.append(f"{name}: spec must be a mapping")
            continue
        for key in spec:
            if key in SECRET_KEYS:
                errors.append(f"{name}: '{key}' looks like a secret value; "
                              "use auth_env with an env var NAME instead")
            elif key not in ALLOWED_KEYS:
                warnings.append(f"{name}: unknown config key '{key}'")
        mode = str(spec.get("mode", "mock")).lower()
        if mode not in MODES:
            errors.append(f"{name}: mode must be one of {sorted(MODES)}")
        if mode == "http" and not (spec.get("endpoint") or spec.get("url")):
            errors.append(f"{name}: mode=http requires endpoint (or url)")
        if mode == "file" and not spec.get("path"):
            errors.append(f"{name}: mode=file requires path")
        if mode == "native" and name not in NATIVE_INTEGRATORS:
            errors.append(f"{name}: no native client (collector/proxy only); "
                          "use mode http/file/mock")
        auth_env = spec.get("auth_env")
        if auth_env and not re.fullmatch(r"[A-Z_][A-Z0-9_]*", str(auth_env)):
            errors.append(f"{name}: auth_env must be an ENV VAR NAME like WAR_ROOM_AWS_TOKEN")
        elif mode == "http" and auth_env and not os.environ.get(str(auth_env)):
            warnings.append(f"{name}: env var {auth_env} not set in this environment")
        timeout = spec.get("timeout", 10)
        if not isinstance(timeout, (int, float)) or not 0 < float(timeout) <= 120:
            errors.append(f"{name}: timeout must be a number in (0, 120]")
        for template_key in ("endpoint", "url", "query"):
            template = str(spec.get(template_key, ""))
            for placeholder in re.findall(r"\{(\w+)\}", template):
                if placeholder not in PLACEHOLDERS:
                    errors.append(f"{name}: unknown placeholder {{{placeholder}}} "
                                  f"in {template_key} (allowed {sorted(PLACEHOLDERS)})")
        schema = CUSTOM_INTEGRATORS.get(name, {}).get("schema", {})
        for key, rule in schema.items():
            if rule.get("required") and key not in spec:
                errors.append(f"{name}: custom schema requires '{key}'")
            if key in spec and rule.get("type") == "number" and \
                    not isinstance(spec[key], (int, float)):
                errors.append(f"{name}: '{key}' must be a number")
            if key in spec and rule.get("type") == "bool" and \
                    not isinstance(spec[key], bool):
                errors.append(f"{name}: '{key}' must be a bool")
    return {"valid": not errors, "errors": errors, "warnings": warnings,
            "selected": sorted(selected)}


class _CustomConnector:
    def __init__(self, name, kind, target, spec):
        self.name, self.kind, self.target, self.spec = name, kind, target, spec

    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        target = self.target
        if isinstance(target, type):
            return normalize(target(**self.spec).fetch(service, trigger))
        return normalize(target(service, trigger, self.spec))


def build_integrator(name: str, spec: dict[str, Any] | None = None):
    spec = dict(spec or {})
    meta = INTEGRATOR_CATALOG.get(name, {"kind": "context"})
    if name in CUSTOM_INTEGRATORS:
        custom = CUSTOM_INTEGRATORS[name]
        return _CustomConnector(name, custom["kind"], custom["target"], spec)
    mode = str(spec.get("mode", "mock")).lower()
    if mode == "native":
        transport = spec.pop("transport", None)
        return build_native(name, spec, transport=transport, kind=meta["kind"])
    if mode == "file":
        return FileConnector(name, spec["path"])
    if mode == "http":
        url = str(spec.get("endpoint") or spec.get("url"))
        for key in ("namespace", "project", "region", "window_minutes"):
            if spec.get(key) is not None:
                url = url.replace("{" + key + "}", str(spec[key]))
        return HttpAdapter(name=name, url=url, kind=meta["kind"],
                           auth_env=spec.get("auth_env") or meta.get("auth_env", ""),
                           auth_header=spec.get("auth_header", "Authorization"),
                           timeout=float(spec.get("timeout", 10)),
                           headers=spec.get("headers") or {})
    return MockConnector(name, meta["kind"], spec.get("data") or {})


def build_integrators(config: dict[str, Any] | None) -> list:
    """Declarative config -> connector list (preset + pick-and-choose)."""
    return [build_integrator(name, spec)
            for name, spec in resolve_selection(config).items()]


def test_integrator(name: str, spec: dict[str, Any] | None = None,
                    service: str = "checkout-api") -> dict[str, Any]:
    """Health check one integrator: build + fetch, report shape/latency."""
    started = time.monotonic()
    result: dict[str, Any] = {"integrator": name,
                              "mode": str((spec or {}).get("mode", "mock")).lower(),
                              "service": service}
    try:
        connector = build_integrator(name, spec)
        data = connector.fetch(service, Trigger(
            source="manual", incident_id="health-check",
            title="integrator test", service=service)) or {}
        result.update(status="ok",
                      logs=len(data.get("logs", [])),
                      metrics=len(data.get("metrics", {})),
                      deploys=len(data.get("deploys", [])),
                      traces=len(data.get("traces", [])))
    except Exception as exc:  # health check reports, never raises
        result.update(status="error", error=f"{type(exc).__name__}: {exc}")
    result["latency_ms"] = round((time.monotonic() - started) * 1000, 2)
    return result


def test_integrators(config: dict[str, Any] | None,
                     service: str = "checkout-api") -> list[dict[str, Any]]:
    return [test_integrator(name, spec, service)
            for name, spec in resolve_selection(config).items()]


def example_config(preset: str, fmt: str = "yaml") -> str:
    """Copy-paste starter config for one cloud preset."""
    if preset not in PRESETS:
        raise ValueError(f"unknown preset '{preset}' (choose {sorted(PRESETS)})")
    names = PRESETS[preset]
    if fmt == "json":
        import json
        return json.dumps({"integrators": {"preset": preset, "items": {
            n: ({"mode": "native", "query": INTEGRATOR_CATALOG[n]["query_template"]}
                if n in NATIVE_INTEGRATORS else
                {"mode": "http", "endpoint": f"https://proxy.internal/{n}/{{service}}",
                 "auth_env": INTEGRATOR_CATALOG[n]["auth_env"],
                 "query": INTEGRATOR_CATALOG[n]["query_template"]})
            for n in names}}}, indent=2)
    lines = [f"# Incident War Room integrators: {preset} preset.",
             "# mode: native calls the provider API directly (SigV4 / OAuth2 /",
             "# managed identity / OCI signing / k8s API). Credentials come from",
             "# env / workload identity / standard credential files; secret",
             "# values never go in this file. See docs/NATIVE-CLIENTS.md.",
             "integrators:", f"  preset: {preset}", "  items:"]
    for name in names:
        meta = INTEGRATOR_CATALOG[name]
        if name in NATIVE_INTEGRATORS:
            lines += [f"    {name}:", "      mode: native"]
        else:
            lines += [f"    {name}:", "      mode: http",
                      f"      endpoint: https://proxy.internal/{name}/{{service}}",
                      f"      auth_env: {meta['auth_env']}"]
        lines += [f"      # {meta['product']}: {meta['provides']}",
                  f"      # read-only access: {meta['iam_readonly']}"]
    return "\n".join(lines) + "\n"
