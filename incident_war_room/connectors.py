from __future__ import annotations
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

@dataclass
class Trigger:
    source: str            # pagerduty|generic|slack|teams|manual
    incident_id: str
    title: str
    service: str
    severity: str = "high"
    status: str = "triggered"
    url: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

def parse_pagerduty(payload: dict[str, Any]) -> Trigger:
    """PagerDuty Events API v2 / webhook v3 shapes, tolerant parsing."""
    event = payload.get("event", payload)
    data = event.get("data", event)
    service = data.get("service", {})
    if isinstance(service, dict):
        service = service.get("summary") or service.get("name") or service.get("id", "unknown")
    custom = (payload.get("payload", {}) or {}).get("custom_details", {}) or data.get("custom_details", {})
    return Trigger(
        source="pagerduty",
        incident_id=str(data.get("id") or payload.get("dedup_key") or "pd-unknown"),
        title=str(data.get("title") or (payload.get("payload", {}) or {}).get("summary") or "PagerDuty incident"),
        service=str(custom.get("service") or service or "unknown"),
        severity=str(data.get("urgency") or (payload.get("payload", {}) or {}).get("severity") or "high"),
        status=str(data.get("status") or event.get("event_type") or "triggered"),
        url=str(data.get("html_url") or ""), raw=payload)

def parse_generic(payload: dict[str, Any]) -> Trigger:
    return Trigger(source=str(payload.get("source", "generic")),
                   incident_id=str(payload.get("incident_id") or payload.get("id") or "inc-unknown"),
                   title=str(payload.get("title") or payload.get("summary") or "Incident"),
                   service=str(payload.get("service") or "unknown"),
                   severity=str(payload.get("severity", "high")),
                   status=str(payload.get("status", "triggered")),
                   url=str(payload.get("url", "")), raw=payload)

def parse_slack(payload: dict[str, Any]) -> Trigger:
    text = str(payload.get("text") or (payload.get("event", {}) or {}).get("text") or "")
    service = "unknown"
    for tok in text.replace(":", " ").split():
        if "-" in tok and tok.islower():
            service = tok; break
    return Trigger(source="slack", incident_id=str(payload.get("event_id") or "slack-unknown"),
                   title=text[:120] or "Slack incident", service=service, raw=payload)

def parse_teams(payload: dict[str, Any]) -> Trigger:
    text = str(payload.get("text") or payload.get("summary") or "")
    return Trigger(source="teams", incident_id=str(payload.get("id") or "teams-unknown"),
                   title=text[:120] or "Teams incident",
                   service=str(payload.get("service") or "unknown"), raw=payload)

PARSERS = {"pagerduty": parse_pagerduty, "generic": parse_generic, "slack": parse_slack, "teams": parse_teams}

class Connector(Protocol):
    """Telemetry/context connector. Implement fetch() for a real backend;
    credentials come from your environment, never from this repo."""
    name: str
    kind: str  # metrics|logs|deploys|traces|context
    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]: ...

class FileConnector:
    """Reads telemetry from a local JSON file: {service: {logs, metrics, deploys}} or flat."""
    kind = "context"
    def __init__(self, name: str, path: str | Path):
        self.name, self.path = name, Path(path)
    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        if not self.path.exists(): return {}
        data = json.loads(self.path.read_text())
        return data.get(service, data) if isinstance(data, dict) else {}

class MockConnector:
    """Deterministic stand-in for Datadog/Grafana/Prometheus/Loki/CloudWatch/GitHub.
    Swap fetch() with a real API call in your deployment; shape stays the same."""
    def __init__(self, name: str, kind: str, data: dict[str, Any] | None = None):
        self.name, self.kind, self.data = name, kind, data or {}
    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]:
        return dict(self.data.get(service, self.data))

def default_mock_connectors() -> list[MockConnector]:
    return [
        MockConnector("prometheus", "metrics", {"metrics": {"error_rate": 0.18, "p99_latency_ms": 2400}}),
        MockConnector("loki", "logs", {"logs": ["ERROR connection refused to payments-db", "ERROR timeout calling payments-db"]}),
        MockConnector("github-deploys", "deploys", {"deploys": [{"version": "v2.4.1", "minutes_before_incident": 9, "config_change": True}]}),
        MockConnector("datadog", "metrics", {}),
        MockConnector("grafana", "context", {}),
        MockConnector("cloudwatch", "logs", {}),
    ]

# Alerting/messaging alternatives that can trigger the same pipeline via webhook:
TRIGGER_SOURCES = ["pagerduty", "opsgenie", "victorops-splunk-oncall", "xmatters",
                   "grafana-alerting", "alertmanager", "datadog-monitors", "slack", "teams", "generic"]
