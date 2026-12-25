"""Scenario API + alarm simulator: test the war room on real-world failures.

Built-in scenarios are deterministic incident fixtures (telemetry + knowledge
graph + expected graded root cause). Running one fires a simulated alarm
(PagerDuty / generic / Slack / Teams payload) through the full multi-agent
pipeline and grades the result against expectations: root-cause family,
groundedness band, abstention, and suggested action. Custom scenarios can be
registered at runtime (POST /api/scenarios) or in code.

Nothing here touches production: containment stays approval-gated and
execution defaults to dry-run, exactly like a real trigger.
"""
from __future__ import annotations

import copy
import re
import threading
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

from .connectors import PARSERS, MockConnector
from .graph import KnowledgeGraph
from .pipeline import run_pipeline

ALARM_SOURCES = ("pagerduty", "generic", "slack", "teams")


def _graph(service: str, owner: str, deps: list[tuple[str, str, str]],
           slo_p99: int = 800) -> dict[str, Any]:
    nodes = [{"id": service, "kind": "service", "owner": owner, "tier": 1,
              "runbooks": [f"runbooks/{service}.md"],
              "slo": {"availability": 99.9, "p99_ms": slo_p99},
              "infra": {"runtime": "kubernetes", "replicas": 6}}]
    edges = []
    for dep_id, kind, dep_owner in deps:
        nodes.append({"id": dep_id, "kind": kind, "owner": dep_owner, "tier": 1,
                      "runbooks": [f"runbooks/{dep_id}.md"]})
        edges.append({"source": service, "target": dep_id, "kind": "calls"})
    nodes.append({"id": "web-storefront", "kind": "service", "owner": "web-team", "tier": 1})
    edges.append({"source": "web-storefront", "target": service, "kind": "calls"})
    return {"nodes": nodes, "edges": edges}


@dataclass
class Scenario:
    id: str
    title: str
    description: str
    service: str
    severity: str = "high"
    telemetry: dict[str, Any] = field(default_factory=dict)   # logs/metrics/deploys
    graph: dict[str, Any] = field(default_factory=dict)
    expected: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    builtin: bool = True

    def to_dict(self, full: bool = True) -> dict[str, Any]:
        data = asdict(self)
        if not full:
            data.pop("telemetry", None)
            data.pop("graph", None)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any], builtin: bool = False) -> "Scenario":
        if not isinstance(data, dict):
            raise ValueError("scenario must be a JSON object")
        sid = str(data.get("id", "")).strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,63}", sid):
            raise ValueError("id must be lowercase slug [a-z0-9_-], 2-64 chars")
        service = str(data.get("service", "")).strip()
        if not service:
            raise ValueError("service is required")
        telemetry = data.get("telemetry") or {}
        if not isinstance(telemetry, dict):
            raise ValueError("telemetry must be an object {logs, metrics, deploys}")
        logs = [str(x) for x in telemetry.get("logs", [])]
        metrics = {str(k): float(v) for k, v in (telemetry.get("metrics") or {}).items()}
        deploys = list(telemetry.get("deploys", []))
        expected = data.get("expected") or {}
        if not isinstance(expected, dict):
            raise ValueError("expected must be an object")
        graph = data.get("graph") or _graph(service, "oncall-team", [])
        return cls(id=sid, title=str(data.get("title") or sid),
                   description=str(data.get("description", "")),
                   service=service, severity=str(data.get("severity", "high")),
                   telemetry={"logs": logs, "metrics": metrics, "deploys": deploys},
                   graph=graph, expected=expected,
                   tags=[str(t) for t in data.get("tags", [])], builtin=builtin)


def _s(sid, title, desc, service, logs, metrics, deploys, deps, expected, tags,
       owner="payments-team"):
    return Scenario(id=sid, title=title, description=desc, service=service,
                    telemetry={"logs": logs, "metrics": metrics, "deploys": deploys},
                    graph=_graph(service, owner, deps), expected=expected, tags=tags)


BUILTIN_SCENARIOS: list[Scenario] = [
    _s("bad-deploy", "Bad deploy breaks checkout",
       "New version deployed 9 minutes before error rate spikes; rollback candidate.",
       "checkout-api",
       ["ERROR 502 internal server error on /checkout",
        "ERROR connection refused to payments-db:5432",
        "ERROR timeout calling payments-db"],
       {"error_rate": 0.18, "p99_latency_ms": 2400, "cpu_percent": 62},
       [{"version": "v2.4.1", "minutes_before_incident": 9, "config_change": True}],
       [("payments-db", "database", "data-team"), ("fraud-check", "service", "risk-team")],
       {"root_cause_contains": ["deploy"], "min_groundedness": 70,
        "abstain": False, "suggested_action": "propose_rollback"},
       ["deploy", "rollback"]),
    _s("db-pool-exhaustion", "Database connection pool exhaustion",
       "Pool saturated, requests queue for connections, latency climbs, no recent deploy.",
       "checkout-api",
       ["ERROR connection pool exhausted: no free connections to payments-db",
        "ERROR too many connections on payments-db, remaining connection slots reserved",
        "WARN waiting for connection from pool payments-db"],
       {"error_rate": 0.12, "p99_latency_ms": 3200, "db_pool_percent": 99, "cpu_percent": 55},
       [],
       [("payments-db", "database", "data-team")],
       {"root_cause_contains": ["connection pool"], "min_groundedness": 55,
        "abstain": False},
       ["database", "saturation"]),
    _s("downstream-outage", "Downstream dependency outage",
       "Payments DB unreachable: connection refused and timeouts across replicas.",
       "checkout-api",
       ["ERROR connection refused to payments-db:5432",
        "ERROR timeout calling payments-db",
        "ERROR 502 internal server error on /checkout",
        "ERROR connection reset by payments-db"],
       {"error_rate": 0.42, "p99_latency_ms": 5000, "cpu_percent": 48},
       [],
       [("payments-db", "database", "data-team"), ("fraud-check", "service", "risk-team")],
       {"root_cause_contains": ["downstream"], "min_groundedness": 70,
        "abstain": False, "suggested_action": "investigate"},
       ["dependency", "outage"]),
    _s("config-change", "Config change breaks auth",
       "Config pushed 20 minutes ago; permission errors start immediately after.",
       "checkout-api",
       ["ERROR permission denied reading feature flags",
        "ERROR unauthorized calling fraud-check after config reload"],
       {"error_rate": 0.15, "p99_latency_ms": 1500},
       [{"version": "config-2026.12.24", "minutes_before_incident": 20, "config_change": True}],
       [("fraud-check", "service", "risk-team")],
       {"root_cause_contains": ["deploy", "config"], "min_groundedness": 55,
        "abstain": False, "suggested_action": "propose_rollback"},
       ["config", "change"]),
    _s("traffic-spike", "Traffic spike saturates service",
       "Marketing launch triples traffic; CPU, queue, and throttling all climb.",
       "checkout-api",
       ["WARN 429 rate limit exceeded for tenant web-storefront",
        "WARN queue backlog growing on checkout workers",
        "ERROR throttling downstream fraud-check calls"],
       {"error_rate": 0.09, "p99_latency_ms": 2800, "cpu_percent": 96,
        "queue_depth": 4200, "traffic_spike_ratio": 3.4},
       [],
       [("fraud-check", "service", "risk-team")],
       {"root_cause_contains": ["traffic", "resource", "queue"],
        "min_groundedness": 55, "abstain": False},
       ["traffic", "saturation", "scale"]),
    _s("memory-leak-oom", "Memory leak ends in OOMKill",
       "Heap grows for hours, pods OOMKilled and crash-looping.",
       "checkout-api",
       ["ERROR out of memory: container OOMKilled",
        "ERROR panic: runtime heap exhausted, fatal crash",
        "ERROR out of memory in checkout worker"],
       {"error_rate": 0.22, "p99_latency_ms": 1900, "memory_percent": 98, "cpu_percent": 71},
       [],
       [("payments-db", "database", "data-team")],
       {"root_cause_contains": ["resource"], "min_groundedness": 70,
        "abstain": False, "suggested_action": "propose_restart_or_scale"},
       ["memory", "oom"]),
    _s("certificate-expiry", "TLS certificate expired",
       "Partner API certificate expired at midnight; TLS handshakes failing.",
       "checkout-api",
       ["ERROR x509: certificate has expired for fraud-check",
        "ERROR tls handshake failure calling fraud-check",
        "ERROR certificate expired for fraud-check, peer rejected"],
       {"error_rate": 0.16, "p99_latency_ms": 900, "tls_error_rate": 0.31},
       [],
       [("fraud-check", "service", "risk-team")],
       {"root_cause_contains": ["certificate", "tls"], "min_groundedness": 55,
        "abstain": False},
       ["tls", "certificate"]),
    _s("queue-backlog", "Queue backlog / consumer lag",
       "Consumers fall behind; lag and queue depth grow, processing latency climbs.",
       "order-worker",
       ["WARN queue backlog growing on orders topic",
        "WARN consumer lag above threshold on orders",
        "ERROR queue full: messages piling up"],
       {"error_rate": 0.06, "p99_latency_ms": 4500, "queue_depth": 8500,
        "consumer_lag": 62000},
       [],
       [("orders-db", "database", "data-team")],
       {"root_cause_contains": ["queue"], "min_groundedness": 55,
        "abstain": False},
       ["queue", "async"], owner="commerce-team"),
    _s("az-failure", "Availability-zone failure",
       "One AZ impaired; nodes NotReady, a third of capacity unavailable.",
       "checkout-api",
       ["ERROR availability zone us-east-1b impaired, nodes unreachable",
        "ERROR node ip-10-0-3-17 NotReady, zone failure suspected",
        "WARN pods pending: zone unavailable for scheduling"],
       {"error_rate": 0.28, "p99_latency_ms": 2600, "unavailable_nodes_percent": 34,
        "cpu_percent": 88},
       [],
       [("payments-db", "database", "data-team")],
       {"root_cause_contains": ["availability-zone", "zone", "downstream"],
        "min_groundedness": 55, "abstain": False},
       ["cloud", "az", "infra"]),
    _s("noisy-neighbor", "Noisy neighbor resource contention",
       "Shared node saturated by another workload; CPU/memory pressure, no deploy.",
       "checkout-api",
       ["WARN slow request: cpu throttling on shared node",
        "WARN node pressure high, neighbor workload saturating host"],
       {"error_rate": 0.08, "p99_latency_ms": 3100, "cpu_percent": 97,
        "memory_percent": 93},
       [],
       [("fraud-check", "service", "risk-team")],
       {"root_cause_contains": ["resource"], "min_groundedness": 55,
        "abstain": False},
       ["resource", "kubernetes"]),
    _s("thin-evidence", "Thin evidence: must abstain",
       "One vague error line, healthy metrics. Correct behavior: root cause "
       "unknown, investigate, no risky action on a guess.",
       "checkout-api",
       ["ERROR 500 internal server error on /checkout"],
       {"error_rate": 0.004, "p99_latency_ms": 420, "cpu_percent": 35},
       [],
       [("payments-db", "database", "data-team")],
       {"abstain": True, "max_groundedness": 55,
        "suggested_action": "investigate"},
       ["groundedness", "abstention"]),
]


class ScenarioRegistry:
    """Thread-safe in-memory registry: built-ins plus runtime-registered."""

    def __init__(self, scenarios: list[Scenario] | None = None):
        self._lock = threading.Lock()
        self._by_id = {s.id: s for s in (scenarios if scenarios is not None
                                         else BUILTIN_SCENARIOS)}

    def list(self) -> list[Scenario]:
        with self._lock:
            return list(self._by_id.values())

    def get(self, scenario_id: str) -> Scenario | None:
        with self._lock:
            return self._by_id.get(scenario_id)

    def add(self, scenario: Scenario, replace: bool = False) -> Scenario:
        with self._lock:
            if scenario.id in self._by_id and not replace:
                raise ValueError(f"scenario '{scenario.id}' already exists")
            self._by_id[scenario.id] = scenario
            return scenario


def alarm_payload(scenario: Scenario, source: str = "pagerduty",
                  incident_id: str | None = None) -> dict[str, Any]:
    """Generate a realistic alarm payload for the chosen source."""
    if source not in ALARM_SOURCES:
        raise ValueError(f"source must be one of {ALARM_SOURCES}")
    iid = incident_id or f"sim-{scenario.id}-{uuid.uuid4().hex[:8]}"
    title = f"[{scenario.service}] {scenario.title}"
    if source == "pagerduty":
        return {"event": {"event_type": "incident.triggered", "data": {
            "id": iid, "title": title, "status": "triggered",
            "urgency": scenario.severity,
            "html_url": f"https://example.pagerduty.com/incidents/{iid}",
            "service": {"summary": scenario.service}}}}
    if source == "slack":
        return {"event_id": iid,
                "text": f":rotating_light: {scenario.service}: {scenario.title} "
                        f"(severity {scenario.severity})"}
    if source == "teams":
        return {"id": iid, "service": scenario.service,
                "text": f"{scenario.service}: {scenario.title}"}
    return {"source": "generic", "incident_id": iid, "title": title,
            "service": scenario.service, "severity": scenario.severity,
            "status": "triggered"}


def _connectors_for(telemetry: dict[str, Any]) -> list[MockConnector]:
    return [
        MockConnector("scenario-logs", "logs", {"logs": list(telemetry.get("logs", []))}),
        MockConnector("scenario-metrics", "metrics",
                      {"metrics": dict(telemetry.get("metrics", {}))}),
        MockConnector("scenario-deploys", "deploys",
                      {"deploys": list(telemetry.get("deploys", []))}),
    ]


def evaluate(result: dict[str, Any], expected: dict[str, Any]) -> dict[str, Any]:
    """Grade a pipeline result against scenario expectations."""
    rc = result["report"].get("root_cause", {}) or {}
    hypothesis = (rc.get("hypothesis") or rc.get("leading_hypothesis") or "")
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str):
        checks.append({"check": name, "pass": bool(ok), "detail": detail})

    contains = [str(c).lower() for c in expected.get("root_cause_contains", [])]
    if contains:
        check("root_cause_family",
              any(c in hypothesis.lower() for c in contains),
              f"hypothesis={hypothesis!r} expected one of {contains}")
    if "abstain" in expected:
        check("abstention", bool(rc.get("abstain")) == bool(expected["abstain"]),
              f"abstain={rc.get('abstain')} expected {expected['abstain']}")
    grounded = float(rc.get("groundedness_pct", 0.0))
    if "min_groundedness" in expected:
        check("min_groundedness", grounded >= float(expected["min_groundedness"]),
              f"groundedness={grounded}% min {expected['min_groundedness']}%")
    if "max_groundedness" in expected:
        check("max_groundedness", grounded <= float(expected["max_groundedness"]),
              f"groundedness={grounded}% max {expected['max_groundedness']}%")
    if expected.get("suggested_action"):
        actual = result["report"].get("suggested_action")
        check("suggested_action", actual == expected["suggested_action"],
              f"action={actual} expected {expected['suggested_action']}")
    return {"pass": all(c["pass"] for c in checks), "checks": checks,
            "root_cause": {"hypothesis": rc.get("hypothesis"),
                           "leading_hypothesis": rc.get("leading_hypothesis"),
                           "groundedness_pct": grounded,
                           "groundedness_grade": rc.get("groundedness_grade"),
                           "confidence_pct": rc.get("confidence_pct"),
                           "abstain": rc.get("abstain"),
                           "statement": rc.get("statement")},
            "suggested_action": result["report"].get("suggested_action")}


def run_scenario(scenario: Scenario, source: str = "pagerduty",
                 audit_path: str = "audit.jsonl", config: dict | None = None,
                 incident_id: str | None = None) -> dict[str, Any]:
    """Fire a simulated alarm for the scenario through the full pipeline."""
    payload = alarm_payload(scenario, source=source, incident_id=incident_id)
    trigger = PARSERS[source](copy.deepcopy(payload))
    # Slack text parsing is heuristic; the simulator knows the service.
    trigger.service = scenario.service
    graph = KnowledgeGraph.from_dict(copy.deepcopy(scenario.graph)) if scenario.graph else None
    result = run_pipeline(trigger, graph=graph,
                          connectors=_connectors_for(scenario.telemetry),
                          audit_path=audit_path, config=config)
    return {"scenario_id": scenario.id, "source": source, "alarm_payload": payload,
            "evaluation": evaluate(result, scenario.expected), "result": result}


def run_alarm_test(source: str = "pagerduty", scenario: Scenario | None = None,
                   payload: dict[str, Any] | None = None,
                   telemetry: dict[str, Any] | None = None,
                   graph: dict[str, Any] | None = None,
                   expected: dict[str, Any] | None = None,
                   audit_path: str = "audit.jsonl",
                   config: dict | None = None) -> dict[str, Any]:
    """Alarm test: scenario-driven, or replay a raw webhook payload.

    With a scenario, telemetry/graph/expected come from the scenario.
    With a raw payload, telemetry/graph may be supplied inline; without
    telemetry the run still executes (and should abstain on thin evidence).
    """
    if scenario is not None:
        out = run_scenario(scenario, source=source, audit_path=audit_path,
                           config=config)
        out["mode"] = "scenario"
        return out
    if source not in PARSERS:
        raise ValueError(f"source must be one of {tuple(PARSERS)}")
    if not isinstance(payload, dict) or not payload:
        raise ValueError("payload (webhook JSON object) is required without scenario_id")
    trigger = PARSERS[source](copy.deepcopy(payload))
    graph_obj = KnowledgeGraph.from_dict(copy.deepcopy(graph)) if graph else None
    connectors = _connectors_for(telemetry or {})
    result = run_pipeline(trigger, graph=graph_obj, connectors=connectors,
                          audit_path=audit_path, config=config)
    out = {"mode": "replay", "source": source, "alarm_payload": payload,
           "result": result}
    if expected:
        out["evaluation"] = evaluate(result, expected)
    return out
