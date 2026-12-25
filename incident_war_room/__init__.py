"""Incident War Room: multi-agent incident platform with a human gate.

13 specialist agents (context, telemetry, logs, metrics, deploys, tracing,
correlation, reasoning/commander, claim checker, containment, verification,
comms, audit) with groundedness-graded root cause
orchestrated as a DAG over a shared blackboard, programmable configurable
integrators with per-cloud presets (AWS/GCP/Azure/Oracle/Kubernetes/on-prem), deterministic core with optional
per-agent LLM enrichment, hash-chained audit, approval-gated actions, scenario API + alarm
simulator for real-world failure testing.
"""
from .adapters import ADAPTER_CATALOG, HttpAdapter, build_adapter, build_adapters, normalize
from .agents import (Agent, AgentResult, AuditAgent, Blackboard, CommsAgent,
                     ClaimCheckerAgent, ConnectorAgent, ContainmentAgent, ContextGraphAgent,
                     CorrelationAgent, DEFAULT_WORKFLOW, DeployChangeAgent, TracingAgent,
                     HttpLLM, LogsAgent, Message, MetricsAgent, Orchestrator,
                     ReasoningCommanderAgent, VerificationAgent, default_agents)
from .config import can, load_config, parse_yaml_subset, role_for_token
from .connectors import FileConnector, MockConnector, Trigger
from .core import ActionGate, AuditLog, Commander, Finding, IncidentInput
from .graph import Edge, KnowledgeGraph, Node
from .native import NATIVE_INTEGRATORS, NativeClientError, build_native
from .integrators import (INTEGRATOR_CATALOG, PRESETS, build_integrator,
                          build_integrators, example_config, integrator,
                          register_integrator, resolve_selection,
                          test_integrator, test_integrators, validate_config)
from .groundedness import (ABSTAIN_THRESHOLD, EvidenceLedger, build_ledger,
                           check_claim, grade_hypotheses, root_cause_report)
from .pipeline import run_pipeline
from .scenarios import (ALARM_SOURCES, BUILTIN_SCENARIOS, Scenario,
                        ScenarioRegistry, alarm_payload, evaluate,
                        run_alarm_test, run_scenario)
from .sdk import WarRoom, agent, analyzer

__version__ = "1.4.0"
__all__ = ["ABSTAIN_THRESHOLD", "ADAPTER_CATALOG", "ActionGate", "Agent", "AgentResult", "AuditAgent",
           "AuditLog", "Blackboard", "ClaimCheckerAgent", "Commander", "CommsAgent", "ConnectorAgent",
           "ContainmentAgent", "ContextGraphAgent", "CorrelationAgent", "EvidenceLedger",
           "DEFAULT_WORKFLOW", "DeployChangeAgent", "Edge", "FileConnector",
           "Finding", "HttpAdapter", "HttpLLM", "IncidentInput", "KnowledgeGraph",
           "LogsAgent", "Message", "MetricsAgent", "MockConnector", "Node",
           "Orchestrator", "ReasoningCommanderAgent", "Trigger", "VerificationAgent",
           "ALARM_SOURCES", "BUILTIN_SCENARIOS", "Scenario", "ScenarioRegistry",
           "WarRoom", "agent", "alarm_payload", "analyzer", "evaluate",
           "run_alarm_test", "run_scenario", "build_adapter", "build_adapters", "build_ledger", "can",
           "INTEGRATOR_CATALOG", "PRESETS", "TracingAgent", "build_integrator",
           "build_integrators", "example_config", "integrator", "register_integrator",
           "resolve_selection", "test_integrator", "test_integrators", "validate_config",
           "check_claim", "grade_hypotheses", "root_cause_report",
           "NATIVE_INTEGRATORS", "NativeClientError", "build_native",
           "default_agents", "load_config", "normalize", "parse_yaml_subset",
           "role_for_token", "run_pipeline", "__version__"]
