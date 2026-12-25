"""Multi-agent incident pipeline.

trigger -> [context || telemetry] -> [logs || metrics || deploys]
        -> correlation -> reasoning/commander -> claim_checker
        -> [containment || verification || comms] -> audit
        -> human approval gate (dry-run default)
"""
from __future__ import annotations

import os
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agents import Agent, AgentResult, Blackboard, ConnectorAgent, ContextGraphAgent, HttpLLM, Orchestrator, default_agents
from .connectors import Connector, Trigger
from .core import ActionGate, AuditLog, IncidentInput
from .graph import KnowledgeGraph


def _llm_from_config(config):
    llm_cfg = (config or {}).get("llm", {}) or {}
    if llm_cfg.get("enabled") and llm_cfg.get("base_url"):
        key = os.environ.get(llm_cfg.get("api_key_env", ""), "") if llm_cfg.get("api_key_env") else ""
        return HttpLLM(llm_cfg["base_url"], llm_cfg.get("model", ""), api_key=key)
    return None


def _custom_agent(analyzer):
    class _Custom(Agent):
        name = analyzer.name
        role = f"custom specialist ({analyzer.name})"
        capabilities = ("custom_analysis",)
        _analyzer = analyzer

        def run(self, board):
            incident = board.get("incident") or IncidentInput(service=board.service)
            findings = self._analyzer.analyze(incident)
            board.put(f"{self.name}_findings", findings, self.name)
            existing = board.get("deploy_findings", []) or []
            board.put("deploy_findings", existing + findings, self.name)
            return AgentResult(self.name, "ok",
                               "; ".join(f.signal for f in findings) or "no signal",
                               findings=findings)
    return _Custom()


def run_pipeline(trigger, graph=None, connectors=None, analyzers=None,
                 audit_path="audit.jsonl", approve_by=None, config=None,
                 extra_agents=None):
    audit = AuditLog(audit_path)
    agents = default_agents(graph=graph, connectors=connectors or [], trigger=trigger,
                            audit=audit, llm=_llm_from_config(config))
    orchestrator = Orchestrator(agents)
    for agent in extra_agents or []:
        orchestrator.register(agent)
    if analyzers:
        for analyzer in analyzers:
            if analyzer.name not in ("logs", "metrics", "deploys"):
                orchestrator.register(_custom_agent(analyzer), stage=2)

    result = orchestrator.run(trigger.incident_id, trigger.service)
    result.pop("_board", None)
    result.pop("_results", None)

    timeline = [{"ts": datetime.now(timezone.utc).isoformat(), "event": "trigger_received",
                 "detail": f"{trigger.source}:{trigger.incident_id} {trigger.title}"}]
    for span in result["agent_trace"]:
        timeline.append({"ts": datetime.now(timezone.utc).isoformat(),
                         "event": f"agent_{span['agent']}",
                         "detail": f"stage={span['stage']} status={span['status']} {span['summary']}"})
    for failed in result["connector_health"].get("failed", []):
        timeline.append({"ts": datetime.now(timezone.utc).isoformat(),
                         "event": "connector_failed",
                         "detail": f"{failed['connector']}: {failed['error']}"})

    core_agents = ("context", "telemetry", "correlation", "reasoning",
                   "claim_checker", "containment", "verification", "comms", "audit")
    report = {
        "service": trigger.service,
        "analyzers_run": [a for a in result["agents_run"] if a not in core_agents],
        "analyzers_with_signal": sorted({f["analyzer"] for f in result["findings"]}),
        "findings": result["findings"],
        "summary": result["summary"],
        "suggested_action": result["suggested_action"],
        "root_cause": result.get("root_cause", {}),
        "claim_check": result.get("claim_check", {}),
        "evidence_ledger": result.get("evidence_ledger", []),
    }

    gated = None
    if result["suggested_action"].startswith("propose_"):
        gate = ActionGate(audit)
        action_id = gate.propose(result["suggested_action"], result["summary"])
        gated = {"id": action_id, "status": "pending_human_approval",
                 "containment_options": result["containment_plan"].get("options", [])}
        timeline.append({"ts": datetime.now(timezone.utc).isoformat(),
                         "event": "action_proposed", "detail": action_id})
        if approve_by:
            gate.approve(action_id, approve_by)
            gated["execution"] = gate.execute(action_id, dry_run=True)
            gated["status"] = "approved_dry_run"
            timeline.append({"ts": datetime.now(timezone.utc).isoformat(),
                             "event": "action_approved_dry_run", "detail": approve_by})

    return {"trigger": {k: v for k, v in asdict(trigger).items() if k != "raw"},
            "context": result["context"], "timeline": timeline, "report": report,
            "agents": {"run": result["agents_run"], "trace": result["agent_trace"],
                       "health": result["agent_health"], "messages": result["messages"],
                       "blackboard_writes": result["blackboard_writes"]},
            "correlation": result["correlation"], "tracing": result.get("tracing", {}),
            "slo_burn": result["slo_burn"],
            "containment_plan": result["containment_plan"],
            "verification": result["verification"], "comms_draft": result["comms_draft"],
            "connector_health": result["connector_health"],
            "duration_ms": result["duration_ms"],
            "gated_action": gated, "audit_valid": audit.verify()}


def gather_context(trigger, graph, connectors):
    """Backward-compatible helper (v0.2 API)."""
    board = Blackboard(trigger.incident_id, trigger.service)
    ContextGraphAgent(graph=graph).execute(board)
    ConnectorAgent(connectors=connectors, trigger=trigger).execute(board)
    incident = board.get("incident") or IncidentInput(service=trigger.service)
    timeline = [{"ts": datetime.now(timezone.utc).isoformat(), "event": "trigger_received",
                 "detail": f"{trigger.source}:{trigger.incident_id} {trigger.title}"}]
    for failed in (board.get("connector_health", {}) or {}).get("failed", []):
        timeline.append({"ts": datetime.now(timezone.utc).isoformat(),
                         "event": "connector_failed",
                         "detail": f"{failed['connector']}: {failed['error']}"})
    return incident, board.get("context", {}), timeline
