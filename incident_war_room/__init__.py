"""Incident War Room: multi-agent incident platform with a human gate.

11 specialist agents (context, telemetry, logs, metrics, deploys,
correlation, reasoning/commander, containment, verification, comms, audit)
orchestrated as a DAG over a shared blackboard, cloud-agnostic adapters
(AWS/GCP/Azure/Oracle/Kubernetes/generic), deterministic core with optional
per-agent LLM enrichment, hash-chained audit, approval-gated actions.
"""
from .adapters import ADAPTER_CATALOG, HttpAdapter, build_adapter, build_adapters, normalize
from .agents import (Agent, AgentResult, AuditAgent, Blackboard, CommsAgent,
                     ConnectorAgent, ContainmentAgent, ContextGraphAgent,
                     CorrelationAgent, DEFAULT_WORKFLOW, DeployChangeAgent,
                     HttpLLM, LogsAgent, Message, MetricsAgent, Orchestrator,
                     ReasoningCommanderAgent, VerificationAgent, default_agents)
from .config import can, load_config, parse_yaml_subset, role_for_token
from .connectors import FileConnector, MockConnector, Trigger
from .core import ActionGate, AuditLog, Commander, Finding, IncidentInput
from .graph import Edge, KnowledgeGraph, Node
from .pipeline import run_pipeline
from .sdk import WarRoom, agent, analyzer

__version__ = "1.0.0"
__all__ = ["ADAPTER_CATALOG", "ActionGate", "Agent", "AgentResult", "AuditAgent",
           "AuditLog", "Blackboard", "Commander", "CommsAgent", "ConnectorAgent",
           "ContainmentAgent", "ContextGraphAgent", "CorrelationAgent",
           "DEFAULT_WORKFLOW", "DeployChangeAgent", "Edge", "FileConnector",
           "Finding", "HttpAdapter", "HttpLLM", "IncidentInput", "KnowledgeGraph",
           "LogsAgent", "Message", "MetricsAgent", "MockConnector", "Node",
           "Orchestrator", "ReasoningCommanderAgent", "Trigger", "VerificationAgent",
           "WarRoom", "agent", "analyzer", "build_adapter", "build_adapters", "can",
           "default_agents", "load_config", "normalize", "parse_yaml_subset",
           "role_for_token", "run_pipeline", "__version__"]
