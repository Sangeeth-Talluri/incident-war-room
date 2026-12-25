from __future__ import annotations
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .connectors import Connector, Trigger
from .core import ActionGate, AuditLog, Commander, IncidentInput
from .graph import KnowledgeGraph

def gather_context(trigger: Trigger, graph: KnowledgeGraph | None,
                   connectors: list[Connector]) -> tuple[IncidentInput, dict[str, Any], list[dict]]:
    timeline = [{"ts": datetime.now(timezone.utc).isoformat(), "event": "trigger_received",
                 "detail": f"{trigger.source}:{trigger.incident_id} {trigger.title}"}]
    graph_ctx = graph.context_for(trigger.service) if graph else {}
    if graph_ctx:
        timeline.append({"ts": datetime.now(timezone.utc).isoformat(), "event": "graph_context",
                         "detail": f"blast_score={graph_ctx['blast_radius']['blast_score']} impacted={graph_ctx['blast_radius']['impacted_count']}"})
    logs, metrics, deploys = [], {}, list(graph_ctx.get("recent_deploys", []))
    for conn in connectors:
        try:
            data = conn.fetch(trigger.service, trigger) or {}
        except Exception as exc:  # a dead connector must not kill the war room
            timeline.append({"ts": datetime.now(timezone.utc).isoformat(), "event": "connector_failed",
                             "detail": f"{conn.name}: {exc}"})
            continue
        logs += [str(x) for x in data.get("logs", [])]
        metrics.update({str(k): float(v) for k, v in data.get("metrics", {}).items()})
        deploys += list(data.get("deploys", []))
        if data:
            timeline.append({"ts": datetime.now(timezone.utc).isoformat(), "event": "connector_fetched",
                             "detail": conn.name})
    return IncidentInput(service=trigger.service, logs=logs, metrics=metrics, deploys=deploys), graph_ctx, timeline

def run_pipeline(trigger: Trigger, graph: KnowledgeGraph | None = None,
                 connectors: list[Connector] | None = None, analyzers=None,
                 audit_path: str | Path = "audit.jsonl",
                 approve_by: str | None = None) -> dict[str, Any]:
    """trigger -> context -> parallel specialists -> commander -> gate -> dry-run -> audit."""
    incident, graph_ctx, timeline = gather_context(trigger, graph, connectors or [])
    report = Commander(analyzers=analyzers).run(incident)
    audit = AuditLog(audit_path)
    audit.append("incident_pipeline", {"trigger": asdict(trigger) | {"raw": {}},
                                       "findings": len(report["findings"]),
                                       "suggested_action": report["suggested_action"]})
    gated = None
    if report["suggested_action"].startswith("propose_"):
        gate = ActionGate(audit)
        action_id = gate.propose(report["suggested_action"], report["summary"])
        gated = {"id": action_id, "status": "pending_human_approval"}
        timeline.append({"ts": datetime.now(timezone.utc).isoformat(), "event": "action_proposed",
                         "detail": action_id})
        if approve_by:
            gate.approve(action_id, approve_by)
            gated["execution"] = gate.execute(action_id, dry_run=True)
            gated["status"] = "approved_dry_run"
            timeline.append({"ts": datetime.now(timezone.utc).isoformat(), "event": "action_approved_dry_run",
                             "detail": approve_by})
    return {"trigger": {k: v for k, v in asdict(trigger).items() if k != "raw"},
            "context": graph_ctx, "timeline": timeline, "report": report,
            "gated_action": gated, "audit_valid": audit.verify()}
