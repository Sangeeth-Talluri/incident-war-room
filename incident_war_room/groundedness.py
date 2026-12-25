"""Groundedness grading: no root cause without cited, checked evidence.

Confidence says how strongly signals point one way. Groundedness says how
well that claim is supported by independent, fresh, non-contradicted
evidence in the ledger. They are graded separately. Below the abstain
threshold the commander must say "unknown", never present a guess as fact,
and must not recommend a risky action on it.

Every finding becomes an evidence-ledger entry (id, source agent/connector,
timestamp, excerpt, sha256 hash, age/freshness). Every causal claim in
AI-generated text must cite ledger ids like [EV-001]; uncited or
unknown-id claims are rejected by the claim checker.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from .core import Finding, IncidentInput

ABSTAIN_THRESHOLD = 55.0   # groundedness % below this -> abstain / unknown
STALE_AFTER_MINUTES = 120.0
_CAUSAL = re.compile(r"\b(caused|cause|root cause|because|due to|led to|triggered|"
                     r"resulted in|responsible for|fault of)\b", re.I)
_CITATION = re.compile(r"\[(EV-\d+)\]")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def grade_letter(pct: float) -> str:
    return "A" if pct >= 85 else "B" if pct >= 70 else "C" if pct >= 55 \
        else "D" if pct >= 40 else "F"


@dataclass
class EvidenceItem:
    id: str
    source: str            # agent / connector that produced it
    signal: str
    excerpt: str
    timestamp: str
    age_minutes: float
    freshness: str         # fresh | aging | stale
    hash: str
    hypothesis: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class EvidenceLedger:
    """Append-only ledger; ids are stable within a run (EV-001, EV-002...)."""

    def __init__(self, now: datetime | None = None):
        self.now = now or _now()
        self.items: list[EvidenceItem] = []
        self._by_id: dict[str, EvidenceItem] = {}

    def add(self, source: str, signal: str, excerpt: str, hypothesis: str = "",
            age_minutes: float = 0.0) -> EvidenceItem:
        age = max(0.0, float(age_minutes))
        item = EvidenceItem(
            id=f"EV-{len(self.items) + 1:03d}", source=source, signal=signal,
            excerpt=str(excerpt)[:300],
            timestamp=(self.now - timedelta(minutes=age)).isoformat(),
            age_minutes=round(age, 2),
            freshness="fresh" if age <= 30 else "aging" if age <= STALE_AFTER_MINUTES else "stale",
            hash=hashlib.sha256(f"{source}|{signal}|{excerpt}".encode()).hexdigest(),
            hypothesis=hypothesis)
        self.items.append(item)
        self._by_id[item.id] = item
        return item

    def get(self, evidence_id: str) -> EvidenceItem | None:
        return self._by_id.get(evidence_id)

    def ids(self) -> set[str]:
        return set(self._by_id)

    def to_list(self) -> list[dict[str, Any]]:
        return [i.to_dict() for i in self.items]


def build_ledger(findings: list[Finding], incident: IncidentInput | None = None,
                 now: datetime | None = None) -> EvidenceLedger:
    """Ledger from findings; deploy evidence ages by minutes_before_incident."""
    ledger = EvidenceLedger(now=now)
    deploy_age = None
    if incident:
        ages = [float(d["minutes_before_incident"]) for d in incident.deploys
                if d.get("minutes_before_incident") is not None]
        deploy_age = min(ages) if ages else None
    for f in findings:
        age = deploy_age if (f.signal in ("recent_deploy", "config_change")
                             and deploy_age is not None) else 0.0
        ledger.add(source=f.analyzer, signal=f.signal, excerpt=f.evidence,
                   hypothesis=f.hypothesis, age_minutes=age)
    return ledger


def _contradictions(hypothesis: str, incident: IncidentInput | None,
                    findings: list[Finding]) -> list[str]:
    """Evidence against: healthy signals that argue against the hypothesis."""
    against: list[str] = []
    if incident is None:
        return against
    m, h = incident.metrics, hypothesis.lower()
    if m.get("error_rate") is not None and m["error_rate"] < 0.01 and \
            any(w in h for w in ("error", "deploy", "downstream", "failure", "server")):
        against.append(f"error_rate={m['error_rate']} is healthy (<0.01)")
    if m.get("cpu_percent") is not None and m["cpu_percent"] < 50 and "cpu" in h:
        against.append(f"cpu_percent={m['cpu_percent']} is healthy (<50)")
    if m.get("memory_percent") is not None and m["memory_percent"] < 50 and \
            any(w in h for w in ("memory", "oom", "exhaustion")):
        against.append(f"memory_percent={m['memory_percent']} is healthy (<50)")
    if "deploy" in h and not any(f.signal == "recent_deploy" for f in findings):
        against.append("no deploy in the incident window")
    return against


def grade_hypotheses(findings: list[Finding], ledger: EvidenceLedger,
                     incident: IncidentInput | None = None,
                     connector_health: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Rank hypotheses with separate groundedness% and confidence%.

    Groundedness (0-100) = coverage 25 + corroboration 20 + temporal 15 +
    causal-chain 15 + freshness 15 + completeness 10, minus contradiction
    penalty (up to 30). Missing connectors and stale evidence reduce it.
    """
    # Group findings into cause families: deploy+config+correlated change
    # are one hypothesis, not three weak ones. Symptoms stay separate.
    FAMILIES = {
        "recent_deploy": "Recent deploy/change caused the incident",
        "config_change": "Recent deploy/change caused the incident",
        "correlated_bad_change": "Recent deploy/change caused the incident",
        "connection_refused": "Downstream dependency failure",
        "timeout": "Downstream dependency failure",
        "server_error": "Downstream dependency failure",
        "correlated_downstream_failure": "Downstream dependency failure",
        "suspect_dependency_named_in_logs": "Downstream dependency failure",
        "oom": "Resource exhaustion", "crash": "Resource exhaustion",
        "cpu_percent": "Resource exhaustion", "memory_percent": "Resource exhaustion",
        "queue_depth": "Resource exhaustion",
        "correlated_resource_exhaustion": "Resource exhaustion",
        "connection_pool_exhausted": "Database connection pool exhaustion",
        "db_pool_percent": "Database connection pool exhaustion",
        "certificate_expired": "Expired or invalid TLS certificate",
        "tls_error_rate": "Expired or invalid TLS certificate",
        "queue_backlog": "Queue backlog growing",
        "consumer_lag": "Queue backlog growing",
        "disk_full": "Disk exhaustion", "disk_percent": "Disk exhaustion",
        "throttling": "Traffic spike saturating the service",
        "traffic_spike_ratio": "Traffic spike saturating the service",
        "az_failure": "Availability-zone / node failure",
        "unavailable_nodes_percent": "Availability-zone / node failure",
    }
    by_hyp: dict[str, list[tuple[Finding, EvidenceItem]]] = defaultdict(list)
    for f, item in zip(findings, ledger.items):
        by_hyp[FAMILIES.get(f.signal, f.hypothesis)].append((f, item))
    failed = (connector_health or {}).get("failed", []) or []
    graded: list[dict[str, Any]] = []
    for hypothesis, pairs in by_hyp.items():
        sources = {f.analyzer for f, _ in pairs}
        signals = {f.signal for f, _ in pairs}
        ages = [i.age_minutes for _, i in pairs]
        stale = [i for _, i in pairs if i.freshness == "stale"]
        against = _contradictions(hypothesis, incident, findings)
        coverage = min(len(signals), 3) / 3 * 25
        corroboration = min(len(sources), 3) / 3 * 20
        # temporal: evidence clustered near incident start aligns better
        temporal = 15.0 if max(ages, default=0) <= 60 else 9.0 if max(ages) <= 180 else 4.0
        causal = 15.0 if len(pairs) >= 3 else 10.0 if len(pairs) == 2 else 5.0
        freshness = 15.0 * (1 - len(stale) / len(pairs)) if pairs else 0.0
        completeness = max(0.0, 10.0 - 3.0 * len(failed))
        contradiction_penalty = min(30.0, 15.0 * len(against))
        grounded = max(0.0, min(100.0, coverage + corroboration + temporal + causal
                                + freshness + completeness - contradiction_penalty))
        confidence = max(0.0, min(100.0,
            (sum(f.confidence for f, _ in pairs) / len(pairs)) * 100
            + 5 * (len(sources) - 1) - 10 * len(against)))
        abstain = grounded < ABSTAIN_THRESHOLD or len(pairs) < 2
        graded.append({
            "hypothesis": hypothesis,
            "groundedness_pct": round(grounded, 1),
            "groundedness_grade": grade_letter(grounded),
            "confidence_pct": round(confidence, 1),
            "confidence_grade": grade_letter(confidence),
            "abstain": abstain,
            "verdict": "unknown — insufficient grounded evidence" if abstain
                       else "supported hypothesis (not proven fact)",
            "evidence_for": [i.id for _, i in pairs],
            "evidence_against": against,
            "sources": sorted(sources), "signals": sorted(signals),
            "components": {"coverage": round(coverage, 1),
                           "corroboration": round(corroboration, 1),
                           "temporal_alignment": temporal,
                           "causal_chain": causal, "freshness": round(freshness, 1),
                           "completeness": completeness,
                           "contradiction_penalty": -contradiction_penalty},
            "would_raise": _raise_hints(sources, stale, failed),
            "would_lower": ["contradicting healthy signals", "evidence going stale",
                            "a connector source dropping out"],
            "next_probe": _next_probe(hypothesis, sources, failed),
        })
    graded.sort(key=lambda g: (g["groundedness_pct"], g["confidence_pct"]), reverse=True)
    return graded


def _raise_hints(sources: set[str], stale: list, failed: list) -> list[str]:
    hints = []
    if len(sources) < 3:
        hints.append("independent corroboration from another signal type "
                     "(logs + metrics + deploys)")
    if stale:
        hints.append("fresh evidence inside the incident window")
    if failed:
        hints.append("restoring failed connectors: "
                     + ", ".join(str(f.get("connector", f)) for f in failed))
    return hints or ["direct causal proof (e.g. rollback/feature-flag test result)"]


def _next_probe(hypothesis: str, sources: set[str], failed: list) -> str:
    if failed:
        return "Restore failed connector(s) and re-run before acting."
    if "deploys" not in sources and "deploy" in hypothesis.lower():
        return "Fetch deploy/change history for the hour before the incident."
    if "metrics" not in sources:
        return "Pull error-rate/latency/saturation metrics for the incident window."
    if "logs" not in sources:
        return "Pull error logs naming the failing dependency or exception."
    return "Run a reversible test (flag off / canary rollback) and watch recovery criteria."


@dataclass
class ClaimCheck:
    accepted: bool
    cited: list[str] = field(default_factory=list)
    unknown_citations: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def check_claim(text: str, ledger: EvidenceLedger) -> ClaimCheck:
    """Reject causal claims with no citation or citations not in the ledger."""
    cited = _CITATION.findall(text or "")
    unknown = [c for c in cited if c not in ledger.ids()]
    if unknown:
        return ClaimCheck(False, cited, unknown,
                          f"citations not in evidence ledger: {unknown}")
    if "root cause unknown" in (text or "").lower():
        return ClaimCheck(True, cited, [], "abstention statement, no causal claim")
    if _CAUSAL.search(text or "") and not cited:
        return ClaimCheck(False, cited, [],
                          "causal claim without evidence citation [EV-...]")
    return ClaimCheck(True, cited, [], "grounded" if cited else "no causal claim")


def root_cause_report(graded: list[dict[str, Any]]) -> dict[str, Any]:
    """Overall RC: top hypothesis only if grounded; otherwise abstain."""
    if not graded:
        return {"status": "unknown", "abstain": True, "groundedness_pct": 0.0,
                "groundedness_grade": "F", "confidence_pct": 0.0,
                "hypothesis": None, "ranked": [],
                "statement": "Root cause unknown: no evidence collected. "
                             "Collect logs, metrics, and deploy history first."}
    top = graded[0]
    if top["abstain"]:
        return {"status": "unknown", "abstain": True,
                "groundedness_pct": top["groundedness_pct"],
                "groundedness_grade": top["groundedness_grade"],
                "confidence_pct": top["confidence_pct"],
                "hypothesis": None, "leading_hypothesis": top["hypothesis"],
                "ranked": graded,
                "statement": (f"Root cause unknown: leading hypothesis "
                              f"'{top['hypothesis']}' is only "
                              f"{top['groundedness_pct']}% grounded "
                              f"(grade {top['groundedness_grade']}), below the "
                              f"{ABSTAIN_THRESHOLD:.0f}% threshold. "
                              f"Next probe: {top['next_probe']}")}
    cites = " ".join(f"[{i}]" for i in top["evidence_for"])
    return {"status": "supported", "abstain": False,
            "groundedness_pct": top["groundedness_pct"],
            "groundedness_grade": top["groundedness_grade"],
            "confidence_pct": top["confidence_pct"],
            "hypothesis": top["hypothesis"], "ranked": graded,
            "statement": (f"Most likely root cause: {top['hypothesis']} {cites} — "
                          f"groundedness {top['groundedness_pct']}% "
                          f"(grade {top['groundedness_grade']}), confidence "
                          f"{top['confidence_pct']}%. Supported hypothesis, "
                          f"not proven fact until verification passes.")}
