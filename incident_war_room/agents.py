"""True multi-agent framework + specialist incident agents.

Every specialist is an independent Agent with a role, declared capabilities,
its own inbox/outbox, and a run() that reads/writes a shared Blackboard.
The Orchestrator executes a workflow DAG in stages: agents in the same
stage run in parallel (thread pool), later stages wait for their inputs.
Each agent run produces a trace span (timing, attempts, status, messages),
supports retries/timeouts, and can optionally consult an LLM adapter per
agent with deterministic fallback when the model is absent or fails.
"""
from __future__ import annotations

import json
import queue
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Protocol

from .core import DeployAnalyzer, Finding, IncidentInput, LogAnalyzer, MetricsAnalyzer
from .groundedness import (build_ledger, check_claim, grade_hypotheses,
                           root_cause_report)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Message:
    sender: str
    recipient: str  # agent name or "broadcast"
    kind: str       # finding|context|request|proposal|verdict|status|audit
    payload: dict[str, Any] = field(default_factory=dict)
    ts: str = field(default_factory=_now)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "ts": self.ts, "from": self.sender, "to": self.recipient,
                "kind": self.kind, "payload": self.payload}


class Blackboard:
    """Shared incident state. Thread-safe; every write is versioned + logged."""

    def __init__(self, incident_id: str, service: str):
        self.incident_id, self.service = incident_id, service
        self._lock = threading.Lock()
        self._data: dict[str, Any] = {}
        self._versions: dict[str, int] = {}
        self.write_log: list[dict[str, Any]] = []
        self.messages: list[Message] = []

    def put(self, key: str, value: Any, author: str) -> int:
        with self._lock:
            self._data[key] = value
            self._versions[key] = self._versions.get(key, 0) + 1
            self.write_log.append({"ts": _now(), "key": key, "author": author,
                                   "version": self._versions[key]})
            return self._versions[key]

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._data.get(key, default)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data)

    def post(self, message: Message) -> None:
        with self._lock:
            self.messages.append(message)


class LLMAdapter(Protocol):
    """Optional per-agent model hook. Deterministic logic always runs first;
    the model may only enrich (e.g. narrate), never gate safety decisions."""
    def complete(self, role: str, prompt: str) -> str: ...


class NullLLM:
    def complete(self, role: str, prompt: str) -> str:
        raise RuntimeError("no model configured")


class HttpLLM:
    """OpenAI-compatible chat endpoint via stdlib HTTP. Key from env/config,
    never from the repo. Any failure falls back to deterministic output."""
    def __init__(self, base_url: str, model: str, api_key: str = "", timeout: float = 20.0):
        self.base_url, self.model, self.api_key, self.timeout = base_url.rstrip("/"), model, api_key, timeout

    def complete(self, role: str, prompt: str) -> str:
        import urllib.request
        body = json.dumps({"model": self.model, "messages": [
            {"role": "system", "content": f"You are the {role} agent in an incident war room. Be brief and evidence-based."},
            {"role": "user", "content": prompt}]}).encode()
        req = urllib.request.Request(f"{self.base_url}/chat/completions", data=body,
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read())
        return data["choices"][0]["message"]["content"]


@dataclass
class AgentResult:
    agent: str
    status: str  # ok|degraded|failed|timeout|skipped
    summary: str = ""
    findings: list[Finding] = field(default_factory=list)
    outputs: dict[str, Any] = field(default_factory=dict)
    attempts: int = 1
    duration_ms: float = 0.0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"agent": self.agent, "status": self.status, "summary": self.summary,
                "findings": [{**f.__dict__, "score": f.score} for f in self.findings],
                "outputs": self.outputs, "attempts": self.attempts,
                "duration_ms": round(self.duration_ms, 2), "error": self.error}


class Agent:
    """Base specialist. Subclasses declare role/capabilities and implement run()."""
    name = "agent"
    role = "specialist"
    capabilities: tuple[str, ...] = ()
    subscribes: tuple[str, ...] = ()  # message kinds it consumes from inbox

    def __init__(self, llm: LLMAdapter | None = None, timeout_s: float = 30.0, retries: int = 1):
        self.llm = llm or NullLLM()
        self.timeout_s, self.retries = timeout_s, max(0, retries)
        self.inbox: queue.Queue[Message] = queue.Queue()
        self.outbox: list[Message] = []
        self.health = {"runs": 0, "failures": 0, "last_status": "never_run", "last_run": ""}

    def send(self, board: Blackboard, recipient: str, kind: str, payload: dict[str, Any]) -> Message:
        msg = Message(sender=self.name, recipient=recipient, kind=kind, payload=payload)
        self.outbox.append(msg)
        board.post(msg)
        return msg

    def drain_inbox(self) -> list[Message]:
        msgs = []
        while True:
            try:
                msgs.append(self.inbox.get_nowait())
            except queue.Empty:
                return msgs

    def narrate(self, prompt: str, fallback: str) -> str:
        """Optional LLM enrichment with deterministic fallback."""
        try:
            text = self.llm.complete(self.role, prompt).strip()
            return text or fallback
        except Exception:
            return fallback

    def run(self, board: Blackboard) -> AgentResult:  # pragma: no cover - abstract
        raise NotImplementedError

    def execute(self, board: Blackboard) -> AgentResult:
        """Retry/timeout wrapper + health bookkeeping. Never raises."""
        started = time.monotonic()
        last_error = ""
        for attempt in range(1, self.retries + 2):
            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(self.run, board)
                    result = future.result(timeout=self.timeout_s)
                result.attempts = attempt
                result.duration_ms = (time.monotonic() - started) * 1000
                self.health.update(runs=self.health["runs"] + 1,
                                   last_status=result.status, last_run=_now())
                return result
            except FutureTimeout:
                last_error = f"timeout after {self.timeout_s}s"
                status = "timeout"
            except Exception as exc:  # agent failure degrades, never kills the room
                last_error = f"{type(exc).__name__}: {exc}"
                status = "failed"
                if attempt <= self.retries:
                    continue
            self.health.update(runs=self.health["runs"] + 1, failures=self.health["failures"] + 1,
                               last_status=status, last_run=_now())
            return AgentResult(agent=self.name, status=status, attempts=attempt,
                               duration_ms=(time.monotonic() - started) * 1000,
                               summary=f"{self.name} {status}: {last_error}", error=last_error)
        raise AssertionError("unreachable")


# ---------------------------------------------------------------- specialists

class ContextGraphAgent(Agent):
    name, role = "context", "context and knowledge-graph analyst"
    capabilities = ("blast_radius", "owners", "runbooks", "slo", "infra_context")

    def __init__(self, graph=None, **kw):
        super().__init__(**kw)
        self.graph = graph

    def run(self, board: Blackboard) -> AgentResult:
        ctx = self.graph.context_for(board.service) if self.graph else {"service": board.service, "known": False}
        board.put("context", ctx, self.name)
        blast = ctx.get("blast_radius", {})
        summary = (f"{board.service} owner={ctx.get('owner') or 'unknown'} tier={ctx.get('tier')} "
                   f"blast_score={blast.get('blast_score', 0)} impacted={blast.get('impacted_count', 0)} "
                   f"suspects={list(blast.get('suspect_dependencies', {}))}")
        self.send(board, "broadcast", "context", {"blast_score": blast.get("blast_score", 0),
                                                   "owners_to_page": ctx.get("owners_to_page", [])})
        return AgentResult(self.name, "ok", summary, outputs={"context": ctx})


class ConnectorAgent(Agent):
    """Gathers telemetry through connectors; dead connectors degrade."""
    name, role = "telemetry", "telemetry connector gatherer"
    capabilities = ("connector_fetch", "telemetry_normalization")

    def __init__(self, connectors=None, trigger=None, **kw):
        super().__init__(**kw)
        self.connectors, self.trigger = connectors or [], trigger

    def run(self, board: Blackboard) -> AgentResult:
        logs, metrics, deploys, traces, fetched, failed = [], {}, [], [], [], []
        ctx = board.get("context", {}) or {}
        deploys += list(ctx.get("recent_deploys", []))
        for conn in self.connectors:
            try:
                data = conn.fetch(board.service, self.trigger) or {}
            except Exception as exc:
                failed.append({"connector": conn.name, "error": str(exc)})
                continue
            logs += [str(x) for x in data.get("logs", [])]
            metrics.update({str(k): float(v) for k, v in data.get("metrics", {}).items()})
            deploys += list(data.get("deploys", []))
            traces += [t for t in data.get("traces", []) if isinstance(t, dict)]
            if data:
                fetched.append(conn.name)
        seen, unique_deploys = set(), []
        for d in deploys:
            key = (str(d.get("version")), str(d.get("minutes_before_incident")))
            if key not in seen:
                seen.add(key); unique_deploys.append(d)
        deploys = unique_deploys
        incident = IncidentInput(service=board.service, logs=logs, metrics=metrics, deploys=deploys, traces=traces)
        board.put("incident", incident, self.name)
        board.put("connector_health", {"fetched": fetched, "failed": failed}, self.name)
        for f in failed:
            self.send(board, "broadcast", "status", {"connector_failed": f})
        status = "degraded" if failed else "ok"
        return AgentResult(self.name, status,
                           f"{len(logs)} log lines, {len(metrics)} metrics, {len(deploys)} deploys, {len(traces)} spans "
                           f"from {fetched or 'no connectors'}; failed={[f['connector'] for f in failed]}",
                           outputs={"fetched": fetched, "failed": failed,
                                    "log_lines": len(logs), "spans": len(traces),
                                    "metric_keys": sorted(metrics)})


class _AnalyzerAgent(Agent):
    analyzer_cls = None
    board_key = ""

    def run(self, board: Blackboard) -> AgentResult:
        incident: IncidentInput = board.get("incident") or IncidentInput(service=board.service)
        findings = self.analyzer_cls().analyze(incident)
        board.put(self.board_key, findings, self.name)
        for f in findings:
            self.send(board, "correlation", "finding",
                      {"signal": f.signal, "score": f.score, "evidence": f.evidence})
        summary = "; ".join(f"{f.signal}({f.score})" for f in findings) or "no signal"
        return AgentResult(self.name, "ok", summary, findings=findings)


class LogsAgent(_AnalyzerAgent):
    name, role = "logs", "log analyst"
    capabilities = ("log_pattern_detection", "error_classification")
    analyzer_cls, board_key = LogAnalyzer, "log_findings"


class MetricsAgent(_AnalyzerAgent):
    name, role = "metrics", "metrics and saturation analyst"
    capabilities = ("threshold_detection", "saturation_analysis", "slo_burn")
    analyzer_cls, board_key = MetricsAnalyzer, "metric_findings"

    def run(self, board: Blackboard) -> AgentResult:
        result = super().run(board)
        incident: IncidentInput = board.get("incident") or IncidentInput(service=board.service)
        ctx = board.get("context", {}) or {}
        slo = ctx.get("slo", {}) or {}
        burn = {}
        if "error_rate" in incident.metrics and slo.get("availability"):
            budget = max(1e-9, 1 - float(slo["availability"]) / 100.0)
            burn["error_budget_burn_rate"] = round(incident.metrics["error_rate"] / budget, 2)
        if "p99_latency_ms" in incident.metrics and slo.get("p99_ms"):
            burn["p99_over_slo"] = round(incident.metrics["p99_latency_ms"] / float(slo["p99_ms"]), 2)
        board.put("slo_burn", burn, self.name)
        result.outputs["slo_burn"] = burn
        if burn:
            result.summary += f"; slo_burn={burn}"
        return result


class DeployChangeAgent(_AnalyzerAgent):
    name, role = "deploys", "deploy and change analyst"
    capabilities = ("change_correlation", "rollback_candidate")
    analyzer_cls, board_key = DeployAnalyzer, "deploy_findings"


class TracingAgent(Agent):
    """Distributed-tracing analyst: error traces, latency breakdown by
    service/operation, and the dependency call graph implied by spans."""
    name, role = "tracing", "distributed tracing analyst"
    capabilities = ("error_trace_detection", "latency_breakdown",
                    "dependency_call_graph")

    def run(self, board: Blackboard) -> AgentResult:
        incident: IncidentInput = board.get("incident") or IncidentInput(service=board.service)
        spans = [t for t in incident.traces if isinstance(t, dict)]
        findings: list[Finding] = []
        by_id = {str(t.get("span_id")): t for t in spans if t.get("span_id")}
        edges: dict[str, int] = {}
        latency_by_service: dict[str, float] = {}
        for span in spans:
            svc = str(span.get("service") or "unknown")
            latency_by_service[svc] = latency_by_service.get(svc, 0.0) + float(span.get("duration_ms") or 0)
            parent = by_id.get(str(span.get("parent_id") or ""))
            if parent and str(parent.get("service")) != svc:
                edge = f"{parent.get('service')}->{svc}"
                edges[edge] = edges.get(edge, 0) + 1
        total_ms = sum(latency_by_service.values()) or 1.0
        breakdown = {svc: round(ms / total_ms * 100, 1)
                     for svc, ms in sorted(latency_by_service.items(),
                                           key=lambda kv: -kv[1])}
        error_spans = [t for t in spans if t.get("error")]
        error_traces = {str(t.get("trace_id")) for t in error_spans if t.get("trace_id")}
        if spans and error_spans:
            rate = len(error_spans) / len(spans)
            culprits = sorted({str(t.get("service")) for t in error_spans})
            findings.append(Finding(
                analyzer=self.name, signal="trace_errors",
                evidence=f"{len(error_spans)}/{len(spans)} spans errored "
                         f"({rate:.0%}) in {len(error_traces)} traces; services={culprits}",
                severity=0.9, confidence=min(0.65 + rate, 0.97),
                hypothesis=f"Downstream failure likely: {', '.join(culprits)}"))
        if spans:
            slowest = max(spans, key=lambda t: float(t.get("duration_ms") or 0))
            slowest_ms = float(slowest.get("duration_ms") or 0)
            top_svc, top_pct = next(iter(breakdown.items()), ("unknown", 0.0))
            if slowest_ms >= 1000 or top_pct >= 60:
                findings.append(Finding(
                    analyzer=self.name, signal="trace_latency_hotspot",
                    evidence=f"slowest span {slowest.get('service')}/{slowest.get('name')} "
                             f"{slowest_ms:.0f}ms; latency share {top_svc}={top_pct}%",
                    severity=0.8, confidence=0.85,
                    hypothesis=f"Latency hotspot in {top_svc}"))
        summary_data = {"spans": len(spans), "error_spans": len(error_spans),
                        "error_traces": len(error_traces),
                        "latency_breakdown_pct": breakdown,
                        "dependency_edges": edges}
        board.put("trace_findings", findings, self.name)
        board.put("tracing", summary_data, self.name)
        for f in findings:
            self.send(board, "correlation", "finding",
                      {"signal": f.signal, "score": f.score, "evidence": f.evidence})
        summary = (f"{len(spans)} spans, {len(error_spans)} error spans, "
                   f"latency={breakdown}, edges={edges}") if spans else "no traces"
        return AgentResult(self.name, "ok", summary, findings=findings,
                           outputs=summary_data)


class CorrelationAgent(Agent):
    """Cross-signal correlation: corroboration across agents, suspect
    dependency matching, and timeline alignment. Not a re-rank: it creates
    new correlated findings no single specialist could see."""
    name, role = "correlation", "cross-signal correlation analyst"
    capabilities = ("corroboration", "dependency_matching", "timeline_alignment")
    subscribes = ("finding", "context")

    # signal themes that corroborate each other across specialists
    THEMES = {
        "downstream_failure": {"connection_refused", "timeout", "server_error", "error_rate",
                               "connection_pool_exhausted", "db_pool_percent",
                               "certificate_expired", "tls_error_rate", "auth", "az_failure",
                               "trace_errors", "trace_latency_hotspot"},
        "resource_exhaustion": {"oom", "crash", "cpu_percent", "memory_percent", "queue_depth",
                                "queue_backlog", "consumer_lag", "disk_full", "disk_percent",
                                "throttling", "traffic_spike_ratio"},
        "bad_change": {"recent_deploy", "config_change", "error_rate", "p99_latency_ms", "trace_latency_hotspot"},
    }

    def run(self, board: Blackboard) -> AgentResult:
        inbox = self.drain_inbox()
        findings: list[Finding] = []
        for key in ("log_findings", "metric_findings", "deploy_findings", "trace_findings"):
            findings += board.get(key, []) or []
        ctx = board.get("context", {}) or {}
        incident: IncidentInput = board.get("incident") or IncidentInput(service=board.service)
        correlated: list[Finding] = []
        signals = {f.signal for f in findings}
        agents_hit = {f.analyzer for f in findings}
        for theme, members in self.THEMES.items():
            hit = signals & members
            sources = {f.analyzer for f in findings if f.signal in members}
            if len(hit) >= 2 and len(sources) >= 2:
                correlated.append(Finding(
                    analyzer=self.name, signal=f"correlated_{theme}",
                    evidence=f"{sorted(hit)} corroborated by {sorted(sources)}",
                    severity=0.9, confidence=min(0.7 + 0.08 * len(hit), 0.97),
                    hypothesis=f"Correlated theme: {theme.replace('_', ' ')}"))
        suspects = list((ctx.get("blast_radius", {}) or {}).get("suspect_dependencies", {}))
        log_text = "\n".join(incident.logs).lower()
        trace_services = {str(t.get("service", "")).lower() for t in incident.traces}
        named = [s for s in suspects if s.lower() in log_text or s.lower() in trace_services]
        if named:
            correlated.append(Finding(
                analyzer=self.name, signal="suspect_dependency_named_in_logs",
                evidence=f"logs name suspect dependencies {named}",
                severity=0.88, confidence=0.85,
                hypothesis=f"Dependency failure likely: {', '.join(named)}"))
        board.put("correlated_findings", correlated, self.name)
        board.put("correlation", {"themes": [f.signal for f in correlated],
                                  "agents_with_signal": sorted(agents_hit),
                                  "suspects_named_in_logs": named,
                                  "inbox_messages": len(inbox)}, self.name)
        for f in correlated:
            self.send(board, "reasoning", "finding", {"signal": f.signal, "score": f.score})
        return AgentResult(self.name, "ok",
                           "; ".join(f.signal for f in correlated) or "no cross-signal correlation",
                           findings=correlated,
                           outputs={"suspects_named_in_logs": named})


class ReasoningCommanderAgent(Agent):
    """Commander: ranks all evidence, picks suggested action, explains why."""
    name, role = "reasoning", "incident commander and reasoning lead"
    capabilities = ("evidence_ranking", "hypothesis_selection", "action_recommendation")
    subscribes = ("finding",)

    def run(self, board: Blackboard) -> AgentResult:
        self.drain_inbox()
        findings: list[Finding] = []
        for key in ("log_findings", "metric_findings", "deploy_findings", "trace_findings", "correlated_findings"):
            findings += board.get(key, []) or []
        findings.sort(key=lambda f: f.score, reverse=True)
        incident: IncidentInput = board.get("incident") or IncidentInput(service=board.service)
        ledger = build_ledger(findings, incident)
        graded = grade_hypotheses(findings, ledger, incident,
                                  board.get("connector_health", {}) or {})
        report = root_cause_report(graded)
        # Low-grounded root cause must never drive a risky action.
        action = "investigate" if report["abstain"] and findings else self._suggest(findings)
        fallback = report["statement"]
        summary = self.narrate(
            "State the most likely root cause in 2 sentences. Every causal claim "
            "MUST cite evidence ids like [EV-001] from this ledger; uncited claims "
            "are rejected: " + json.dumps(ledger.to_list()[:8]), fallback)
        if not check_claim(summary, ledger).accepted:
            summary = fallback  # uncited LLM claim rejected, grounded text wins
        verdict = {"ranked_findings": findings, "suggested_action": action, "summary": summary,
                   "agents_with_signal": sorted({f.analyzer for f in findings}),
                   "root_cause": report, "graded_hypotheses": graded,
                   "evidence_ledger": ledger.to_list()}
        board.put("verdict", verdict, self.name)
        board.put("evidence_ledger", ledger, self.name)
        board.put("root_cause", report, self.name)
        self.send(board, "claim_checker", "verdict", {"suggested_action": action})
        self.send(board, "containment", "verdict", {"suggested_action": action})
        self.send(board, "comms", "verdict", {"suggested_action": action, "summary": summary})
        return AgentResult(self.name, "ok", summary, findings=findings,
                           outputs={"suggested_action": action,
                                    "groundedness_pct": report["groundedness_pct"],
                                    "groundedness_grade": report["groundedness_grade"],
                                    "confidence_pct": report["confidence_pct"],
                                    "abstain": report["abstain"]})

    @staticmethod
    def _suggest(findings: list[Finding]) -> str:
        if not findings:
            return "watch"
        if any(f.signal == "recent_deploy" for f in findings):
            return "propose_rollback"
        if any(f.signal in ("oom", "crash", "cpu_percent", "memory_percent",
                            "queue_depth", "queue_backlog", "consumer_lag",
                            "correlated_resource_exhaustion") for f in findings):
            return "propose_restart_or_scale"
        return "investigate"


class ClaimCheckerAgent(Agent):
    """Verifies every AI claim against the evidence ledger.

    Rejects uncited causal claims and citations that do not exist, and
    enforces abstention: a low-grounded root cause is reported as unknown
    and cannot drive containment beyond investigation.
    """
    name, role = "claim_checker", "groundedness and claim verification analyst"
    capabilities = ("claim_checking", "groundedness_grading", "abstention_enforcement")
    subscribes = ("verdict",)

    def run(self, board: Blackboard) -> AgentResult:
        self.drain_inbox()
        verdict = board.get("verdict", {}) or {}
        ledger = board.get("evidence_ledger")
        report = verdict.get("root_cause", {}) or {}
        checks = {}
        if ledger is not None:
            checks["summary"] = check_claim(verdict.get("summary", ""), ledger).to_dict()
            checks["root_cause_statement"] = check_claim(
                report.get("statement", ""), ledger).to_dict()
        rejected = [k for k, v in checks.items() if not v["accepted"]]
        if rejected:  # replace rejected text with the grounded statement
            verdict = dict(verdict, summary=report.get("statement", verdict.get("summary", "")))
            board.put("verdict", verdict, self.name)
        if report.get("abstain") and verdict.get("suggested_action") not in (
                "investigate", "watch"):
            verdict = dict(verdict, suggested_action="investigate")
            board.put("verdict", verdict, self.name)
        result = {"checks": checks, "rejected": rejected,
                  "groundedness_pct": report.get("groundedness_pct", 0.0),
                  "groundedness_grade": report.get("groundedness_grade", "F"),
                  "confidence_pct": report.get("confidence_pct", 0.0),
                  "abstain": bool(report.get("abstain", True)),
                  "status": report.get("status", "unknown")}
        board.put("claim_check", result, self.name)
        return AgentResult(self.name, "degraded" if rejected else "ok",
                           f"groundedness={result['groundedness_pct']}% "
                           f"({result['groundedness_grade']}) "
                           f"confidence={result['confidence_pct']}% "
                           f"abstain={result['abstain']} rejected={rejected}",
                           outputs=result)


class ContainmentAgent(Agent):
    """Proposes containment options with risk/blast notes. Executes nothing:
    every option goes through the human approval gate."""
    name, role = "containment", "containment planner"
    capabilities = ("rollback_plan", "scale_plan", "feature_flag_plan", "traffic_shift_plan")
    subscribes = ("verdict",)

    OPTIONS = {
        "propose_rollback": [
            {"action": "rollback_deploy", "risk": "medium", "reversible": True,
             "note": "Roll back the suspect deploy; verify error rate after."},
            {"action": "disable_feature_flag", "risk": "low", "reversible": True,
             "note": "If the change is flag-gated, disable the flag first."},
        ],
        "propose_restart_or_scale": [
            {"action": "scale_out", "risk": "low", "reversible": True,
             "note": "Add replicas to relieve saturation."},
            {"action": "rolling_restart", "risk": "medium", "reversible": True,
             "note": "Restart pods/instances in waves; watch error rate."},
        ],
        "investigate": [
            {"action": "shift_traffic", "risk": "medium", "reversible": True,
             "note": "Shift a traffic slice away from the suspect dependency/zone."},
            {"action": "open_bridge_and_page_owners", "risk": "low", "reversible": True,
             "note": "Page owners from the knowledge graph and open an incident bridge."},
        ],
        "watch": [
            {"action": "watch", "risk": "none", "reversible": True,
             "note": "No containment; keep monitoring."},
        ],
    }

    def run(self, board: Blackboard) -> AgentResult:
        self.drain_inbox()
        verdict = board.get("verdict", {}) or {}
        action = verdict.get("suggested_action", "watch")
        ctx = board.get("context", {}) or {}
        options = [dict(o) for o in self.OPTIONS.get(action, self.OPTIONS["watch"])]
        for opt in options:
            opt["blast_score"] = (ctx.get("blast_radius", {}) or {}).get("blast_score", 0)
            opt["requires_approval"] = opt["action"] != "watch"
        plan = {"primary_action": action, "options": options,
                "owners_to_page": ctx.get("owners_to_page", [])}
        board.put("containment_plan", plan, self.name)
        self.send(board, "verification", "proposal", {"primary_action": action,
                                                      "options": [o["action"] for o in options]})
        return AgentResult(self.name, "ok",
                           f"{action}: options={[o['action'] for o in options]} (all gated)",
                           outputs=plan)


class VerificationAgent(Agent):
    """Defines recovery criteria and evaluates current telemetry against them."""
    name, role = "verification", "recovery verification analyst"
    capabilities = ("recovery_criteria", "post_action_checks")
    subscribes = ("proposal",)

    CRITERIA = [("error_rate", "<", 0.01), ("p99_latency_ms", "<", 1000),
                ("cpu_percent", "<", 80), ("memory_percent", "<", 85)]

    def run(self, board: Blackboard) -> AgentResult:
        self.drain_inbox()
        incident: IncidentInput = board.get("incident") or IncidentInput(service=board.service)
        checks = []
        for key, op, threshold in self.CRITERIA:
            value = incident.metrics.get(key)
            checks.append({"metric": key, "criteria": f"{key} {op} {threshold}",
                           "current": value,
                           "passing": None if value is None else value < threshold})
        evaluated = [c for c in checks if c["passing"] is not None]
        recovered = bool(evaluated) and all(c["passing"] for c in evaluated)
        verdict = {"checks": checks, "recovered": recovered,
                   "instruction": "After any approved action, re-run the war room; "
                                  "incident closes only when every evaluated check passes."}
        board.put("verification", verdict, self.name)
        return AgentResult(self.name, "ok",
                           f"recovered={recovered}; failing={[c['metric'] for c in evaluated if not c['passing']]}",
                           outputs=verdict)


class CommsAgent(Agent):
    """Drafts stakeholder status updates. Draft only; a human sends."""
    name, role = "comms", "incident communications lead"
    capabilities = ("status_update_draft", "stakeholder_summary")
    subscribes = ("verdict",)

    def run(self, board: Blackboard) -> AgentResult:
        self.drain_inbox()
        verdict = board.get("verdict", {}) or {}
        ctx = board.get("context", {}) or {}
        plan = board.get("containment_plan", {}) or {}
        rc = verdict.get("root_cause", {}) or {}
        fallback = (
            f"[{board.service}] Incident update: {verdict.get('summary', 'investigating')} "
            f"Groundedness {rc.get('groundedness_pct', 0)}% (grade {rc.get('groundedness_grade', 'F')}), "
            f"confidence {rc.get('confidence_pct', 0)}%. "
            f"Impacted services: {len((ctx.get('blast_radius', {}) or {}).get('impacted', {}))}. "
            f"Proposed containment: {plan.get('primary_action', 'investigate')} (awaiting human approval). "
            f"Owner: {ctx.get('owner') or 'unassigned'}. Next update in 30 minutes.")
        draft = self.narrate(f"Write a 3-sentence incident status update from: {fallback}", fallback)
        board.put("comms_draft", draft, self.name)
        return AgentResult(self.name, "ok", draft, outputs={"draft": draft, "send_requires_human": True})


class AuditAgent(Agent):
    """Seals the run into the hash-chained audit log and verifies the chain."""
    name, role = "audit", "audit and compliance recorder"
    capabilities = ("hash_chained_audit", "chain_verification")

    def __init__(self, audit=None, **kw):
        super().__init__(**kw)
        self.audit = audit

    def run(self, board: Blackboard) -> AgentResult:
        verdict = board.get("verdict", {}) or {}
        valid = True
        if self.audit is not None:
            self.audit.append("multi_agent_run", {
                "incident_id": board.incident_id, "service": board.service,
                "suggested_action": verdict.get("suggested_action"),
                "groundedness_pct": (verdict.get("root_cause", {}) or {}).get("groundedness_pct"),
                "abstain": (verdict.get("root_cause", {}) or {}).get("abstain"),
                "findings": len(verdict.get("ranked_findings", [])),
                "messages": len(board.messages), "writes": len(board.write_log)})
            valid = self.audit.verify()
        board.put("audit_valid", valid, self.name)
        return AgentResult(self.name, "ok" if valid else "degraded",
                           f"audit chain valid={valid}", outputs={"audit_valid": valid})


def default_agents(graph=None, connectors=None, trigger=None, audit=None,
                   llm: LLMAdapter | None = None) -> list[Agent]:
    """The full specialist roster, in workflow order."""
    return [
        ContextGraphAgent(graph=graph, llm=llm),
        ConnectorAgent(connectors=connectors, trigger=trigger, llm=llm),
        LogsAgent(llm=llm), MetricsAgent(llm=llm), DeployChangeAgent(llm=llm),
        TracingAgent(llm=llm),
        CorrelationAgent(llm=llm), ReasoningCommanderAgent(llm=llm),
        ClaimCheckerAgent(llm=llm),
        ContainmentAgent(llm=llm), VerificationAgent(llm=llm),
        CommsAgent(llm=llm), AuditAgent(audit=audit, llm=llm),
    ]


# Workflow DAG: stage -> agents that run in parallel within the stage.
DEFAULT_WORKFLOW: list[list[str]] = [
    ["context", "telemetry"],          # gather in parallel
    ["logs", "metrics", "deploys", "tracing"],  # specialists in parallel
    ["correlation"],                   # cross-signal
    ["reasoning"],                     # commander verdict
    ["claim_checker"],                 # groundedness gate before containment
    ["containment", "verification", "comms"],  # plan + verify + draft in parallel
    ["audit"],                         # seal
]


class Orchestrator:
    """Executes the agent DAG over a shared blackboard with message routing."""

    def __init__(self, agents: list[Agent], workflow: list[list[str]] | None = None):
        self.agents = {a.name: a for a in agents}
        self.workflow = [list(s) for s in (workflow or DEFAULT_WORKFLOW)]
        missing = [n for stage in self.workflow for n in stage if n not in self.agents]
        if missing:
            raise ValueError(f"workflow references unknown agents: {missing}")
        # agents not named in the workflow run as a final parallel stage
        extra = [n for n in self.agents if all(n not in s for s in self.workflow)]
        if extra:
            self.workflow = self.workflow + [extra]

    def register(self, agent: Agent, stage: int | None = None) -> "Orchestrator":
        self.agents[agent.name] = agent
        if stage is None:
            self.workflow.append([agent.name])
        else:
            self.workflow.insert(stage, [agent.name])
        return self

    def _route(self, board: Blackboard, delivered: int) -> int:
        """Deliver new blackboard messages into subscriber inboxes."""
        while delivered < len(board.messages):
            msg = board.messages[delivered]
            delivered += 1
            for agent in self.agents.values():
                if agent.name == msg.sender:
                    continue
                if msg.recipient in (agent.name, "broadcast") and (
                        not agent.subscribes or msg.kind in agent.subscribes
                        or msg.recipient == agent.name):
                    agent.inbox.put(msg)
        return delivered

    def run(self, incident_id: str, service: str) -> dict[str, Any]:
        board = Blackboard(incident_id, service)
        spans: list[dict[str, Any]] = []
        results: dict[str, AgentResult] = {}
        delivered = 0
        started = time.monotonic()
        for stage_idx, stage in enumerate(self.workflow):
            delivered = self._route(board, delivered)
            with ThreadPoolExecutor(max_workers=max(1, len(stage))) as pool:
                futures = {name: pool.submit(self.agents[name].execute, board) for name in stage}
                for name, future in futures.items():
                    result = future.result()
                    results[name] = result
                    spans.append({"stage": stage_idx, "agent": name,
                                  "role": self.agents[name].role,
                                  "capabilities": list(self.agents[name].capabilities),
                                  "status": result.status, "attempts": result.attempts,
                                  "duration_ms": round(result.duration_ms, 2),
                                  "summary": result.summary})
            delivered = self._route(board, delivered)
        verdict = board.get("verdict", {}) or {}
        findings = verdict.get("ranked_findings", [])
        return {
            "incident_id": incident_id, "service": service,
            "agents_run": [s["agent"] for s in spans],
            "agent_trace": spans,
            "agent_health": {n: a.health for n, a in self.agents.items()},
            "messages": [m.to_dict() for m in board.messages],
            "blackboard_writes": board.write_log,
            "context": board.get("context", {}),
            "connector_health": board.get("connector_health", {}),
            "slo_burn": board.get("slo_burn", {}),
            "correlation": board.get("correlation", {}),
            "tracing": board.get("tracing", {}),
            "findings": [{**f.__dict__, "score": f.score} for f in findings],
            "summary": verdict.get("summary", ""),
            "suggested_action": verdict.get("suggested_action", "watch"),
            "containment_plan": board.get("containment_plan", {}),
            "verification": board.get("verification", {}),
            "comms_draft": board.get("comms_draft", ""),
            "root_cause": board.get("root_cause", {}),
            "claim_check": board.get("claim_check", {}),
            "evidence_ledger": (board.get("evidence_ledger").to_list()
                                if board.get("evidence_ledger") else []),
            "audit_valid": board.get("audit_valid", True),
            "duration_ms": round((time.monotonic() - started) * 1000, 2),
            "_board": board, "_results": results,
        }
