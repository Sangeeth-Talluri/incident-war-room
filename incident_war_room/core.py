from __future__ import annotations

import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol


@dataclass
class Finding:
    analyzer: str
    signal: str
    evidence: str
    severity: float  # 0..1
    confidence: float  # 0..1
    hypothesis: str

    @property
    def score(self) -> float:
        return round(self.severity * self.confidence, 4)


@dataclass
class IncidentInput:
    service: str
    logs: list[str] = field(default_factory=list)
    metrics: dict[str, float] = field(default_factory=dict)
    deploys: list[dict[str, Any]] = field(default_factory=list)
    traces: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IncidentInput":
        return cls(
            service=str(data.get("service", "unknown")),
            logs=[str(x) for x in data.get("logs", [])],
            metrics={str(k): float(v) for k, v in data.get("metrics", {}).items()},
            deploys=list(data.get("deploys", [])),
            traces=[t for t in data.get("traces", []) if isinstance(t, dict)],
        )


class ModelAdapter(Protocol):
    """Optional model hook. The core works fully without any model."""

    def summarize(self, findings: list[Finding]) -> str: ...


class NullModelAdapter:
    def summarize(self, findings: list[Finding]) -> str:
        if not findings:
            return "No strong signal found. Keep watching."
        top = findings[0]
        return f"Top hypothesis: {top.hypothesis} (evidence: {top.evidence})"


class LogAnalyzer:
    name = "logs"
    PATTERNS = [
        (r"out of memory|oomkilled", "oom", "Memory exhaustion in logs", 0.95),
        (r"connection refused|connection reset", "connection_refused", "Downstream connection failures", 0.85),
        (r"timeout|timed out|deadline exceeded", "timeout", "Timeouts in logs", 0.8),
        (r"\b5\d\d\b|internal server error", "server_error", "Server errors in logs", 0.75),
        (r"panic|fatal|segfault", "crash", "Process crash in logs", 0.9),
        (r"permission denied|unauthorized|forbidden", "auth", "Auth/permission failures", 0.7),
        (r"certificate.*(expired|expir|invalid)|x509|tls handshake", "certificate_expired",
         "Expired or invalid TLS certificate", 0.9),
        (r"connection pool|pool exhausted|too many connections|remaining connection slots",
         "connection_pool_exhausted", "Database connection pool exhaustion", 0.9),
        (r"queue.*(backlog|full|depth)|consumer lag|messages? piling up",
         "queue_backlog", "Queue backlog growing", 0.8),
        (r"\b429\b|rate limit|throttl", "throttling", "Throttling / rate limiting", 0.8),
        (r"no space left|disk full|filesystem.*full", "disk_full", "Disk exhaustion", 0.9),
        (r"availability zone|zone.*(unavailable|failure|impaired)|node.*notready",
         "az_failure", "Availability-zone / node failure", 0.9),
    ]

    def analyze(self, incident: IncidentInput) -> list[Finding]:
        findings = []
        text = "\n".join(incident.logs).lower()
        for pattern, signal, hypothesis, severity in self.PATTERNS:
            hits = len(re.findall(pattern, text))
            if hits:
                findings.append(Finding(
                    analyzer=self.name, signal=signal,
                    evidence=f"{hits} log line(s) matched '{signal}'",
                    severity=severity, confidence=min(0.55 + hits * 0.1, 0.95),
                    hypothesis=hypothesis,
                ))
        return findings


class MetricsAnalyzer:
    name = "metrics"
    RULES = [
        ("error_rate", 0.05, "High error rate", 0.9),
        ("p99_latency_ms", 1000, "High p99 latency", 0.8),
        ("cpu_percent", 90, "CPU saturation", 0.85),
        ("memory_percent", 90, "Memory saturation", 0.85),
        ("queue_depth", 1000, "Queue backlog growing", 0.75),
        ("db_pool_percent", 90, "Database connection pool exhaustion", 0.9),
        ("disk_percent", 90, "Disk exhaustion", 0.85),
        ("traffic_spike_ratio", 2.0, "Traffic spike saturating the service", 0.85),
        ("consumer_lag", 10000, "Queue backlog growing", 0.8),
        ("tls_error_rate", 0.05, "Expired or invalid TLS certificate", 0.9),
        ("unavailable_nodes_percent", 20, "Availability-zone / node failure", 0.9),
    ]

    def analyze(self, incident: IncidentInput) -> list[Finding]:
        findings = []
        for key, threshold, hypothesis, severity in self.RULES:
            value = incident.metrics.get(key)
            if value is not None and value >= threshold:
                ratio = value / threshold
                findings.append(Finding(
                    analyzer=self.name, signal=key,
                    evidence=f"{key}={value} (threshold {threshold})",
                    severity=severity, confidence=min(0.6 + ratio * 0.1, 0.95),
                    hypothesis=hypothesis,
                ))
        return findings


class DeployAnalyzer:
    name = "deploys"

    def analyze(self, incident: IncidentInput) -> list[Finding]:
        findings = []
        for deploy in incident.deploys:
            minutes = deploy.get("minutes_before_incident")
            if minutes is not None and float(minutes) <= 60:
                findings.append(Finding(
                    analyzer=self.name, signal="recent_deploy",
                    evidence=f"{deploy.get('version', 'unknown')} deployed {minutes} min before incident",
                    severity=0.85, confidence=0.8 if float(minutes) <= 15 else 0.65,
                    hypothesis="Recent deploy caused the incident; rollback candidate",
                ))
            if deploy.get("config_change"):
                findings.append(Finding(
                    analyzer=self.name, signal="config_change",
                    evidence=f"Config change in {deploy.get('version', 'unknown')}",
                    severity=0.7, confidence=0.65,
                    hypothesis="Config change caused the incident",
                ))
        return findings


class Commander:
    """Ranks findings from parallel specialists into one evidence list."""

    def __init__(self, analyzers=None, model: ModelAdapter | None = None):
        self.analyzers = analyzers or [LogAnalyzer(), MetricsAnalyzer(), DeployAnalyzer()]
        self.model = model or NullModelAdapter()

    def run(self, incident: IncidentInput) -> dict[str, Any]:
        with ThreadPoolExecutor(max_workers=len(self.analyzers)) as pool:
            results = list(pool.map(lambda a: a.analyze(incident), self.analyzers))
        findings = sorted(
            [f for group in results for f in group],
            key=lambda f: f.score, reverse=True,
        )
        # Corroboration: same theme from 2+ analyzers raises trust in summary.
        analyzers_hit = sorted({f.analyzer for f in findings})
        return {
            "service": incident.service,
            "analyzers_run": [a.name for a in self.analyzers],
            "analyzers_with_signal": analyzers_hit,
            "findings": [{**asdict(f), "score": f.score} for f in findings],
            "summary": self.model.summarize(findings),
            "suggested_action": self._suggest(findings),
        }

    @staticmethod
    def _suggest(findings: list[Finding]) -> str:
        if not findings:
            return "watch"
        top = findings[0]
        if any(f.signal == "recent_deploy" for f in findings[:3]):
            return "propose_rollback"
        if top.signal in ("oom", "crash", "cpu_percent", "memory_percent"):
            return "propose_restart_or_scale"
        return "investigate"


class AuditLog:
    """Append-only hash-chained audit log. Any edit breaks the chain."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "GENESIS"
        lines = [l for l in self.path.read_text().splitlines() if l.strip()]
        return json.loads(lines[-1])["hash"] if lines else "GENESIS"

    def append(self, event: str, detail: dict[str, Any]) -> dict[str, Any]:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "detail": detail,
            "prev": self._last_hash(),
        }
        entry["hash"] = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()
        ).hexdigest()
        with self.path.open("a") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify(self) -> bool:
        if not self.path.exists():
            return True
        prev = "GENESIS"
        for line in self.path.read_text().splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("prev") != prev:
                return False
            claimed = entry.pop("hash", None)
            actual = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()
            ).hexdigest()
            if claimed != actual:
                return False
            prev = claimed
        return True


class ActionGate:
    """Risky actions need explicit human approval. Nothing runs by itself."""

    def __init__(self, audit: AuditLog):
        self.audit = audit
        self.pending: dict[str, dict[str, Any]] = {}
        self._counter = 0

    def propose(self, action: str, reason: str) -> str:
        self._counter += 1
        action_id = f"action-{self._counter}"
        self.pending[action_id] = {"action": action, "reason": reason, "status": "pending"}
        self.audit.append("action_proposed", {"id": action_id, "action": action, "reason": reason})
        return action_id

    def approve(self, action_id: str, approver: str) -> dict[str, Any]:
        item = self._get(action_id)
        item["status"] = "approved"
        item["approver"] = approver
        self.audit.append("action_approved", {"id": action_id, "approver": approver})
        return item

    def reject(self, action_id: str, approver: str) -> dict[str, Any]:
        item = self._get(action_id)
        item["status"] = "rejected"
        self.audit.append("action_rejected", {"id": action_id, "approver": approver})
        return item

    def execute(self, action_id: str, dry_run: bool = True) -> dict[str, Any]:
        item = self._get(action_id)
        if item["status"] != "approved":
            raise PermissionError(f"{action_id} is {item['status']}, not approved. Refusing to run.")
        result = {"id": action_id, "action": item["action"], "dry_run": dry_run,
                  "status": "would_execute" if dry_run else "executed"}
        self.audit.append("action_executed", result)
        item["status"] = "executed"
        return result

    def _get(self, action_id: str) -> dict[str, Any]:
        if action_id not in self.pending:
            raise KeyError(f"unknown action {action_id}")
        return self.pending[action_id]
