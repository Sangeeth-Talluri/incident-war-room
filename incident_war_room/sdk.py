"""SDK: register custom agents, analyzers, and connectors.

    from incident_war_room import WarRoom, Agent, AgentResult, agent

    @agent("queue", role="queue analyst", capabilities=("backlog",))
    def queue_agent(board):
        incident = board.get("incident")
        ...
        return AgentResult("queue", "ok", "summary")

    room = WarRoom(graph=..., config=load_config("war-room.yaml"))
    room.add_agent(queue_agent)
    room.add_connector(my_adapter)
    result = room.handle({"service": "checkout-api", "title": "5xx spike"})
"""
from __future__ import annotations

from typing import Any, Callable, Protocol

from .adapters import build_adapter
from .integrators import build_integrator, register_integrator
from .agents import Agent, AgentResult, Blackboard
from .connectors import Connector, Trigger, parse_generic
from .core import Finding, IncidentInput
from .graph import KnowledgeGraph
from .pipeline import run_pipeline


class Analyzer(Protocol):
    name: str
    def analyze(self, incident: IncidentInput) -> list[Finding]: ...


class ContextProvider(Protocol):
    name: str
    kind: str
    def fetch(self, service: str, trigger: Trigger) -> dict[str, Any]: ...


class WarRoom:
    def __init__(self, graph: KnowledgeGraph | None = None, audit_path: str = "audit.jsonl",
                 config: dict[str, Any] | None = None):
        self.graph, self.audit_path, self.config = graph, audit_path, config
        self.connectors: list[Connector] = []
        self.analyzers: list[Analyzer] | None = None
        self.custom_agents: list[Agent] = []

    def add_connector(self, connector: Connector) -> "WarRoom":
        self.connectors.append(connector)
        return self

    def add_adapter(self, name: str, spec: dict[str, Any] | None = None) -> "WarRoom":
        """Add a cloud adapter by catalog name (aws-*, gcp-*, azure-*, oci-*,
        kubernetes, prometheus, loki, datadog, generic-http)."""
        self.connectors.append(build_adapter(name, spec))
        return self

    def add_integrator(self, name_or_connector, spec: dict[str, Any] | None = None) -> "WarRoom":
        """Add an integrator by catalog/preset name (aws-*, gcp-*, azure-*,
        oci-*, kubernetes, opentelemetry, prometheus, ...) or a custom
        connector object with fetch(service, trigger)."""
        if isinstance(name_or_connector, str):
            self.connectors.append(build_integrator(name_or_connector, spec))
        else:
            self.connectors.append(name_or_connector)
        return self

    def add_analyzer(self, analyzer: Analyzer) -> "WarRoom":
        from .core import DeployAnalyzer, LogAnalyzer, MetricsAnalyzer
        if self.analyzers is None:
            self.analyzers = [LogAnalyzer(), MetricsAnalyzer(), DeployAnalyzer()]
        self.analyzers.append(analyzer)
        return self

    def add_agent(self, custom_agent: Agent) -> "WarRoom":
        """Register a full specialist agent (own role/inbox/blackboard access)."""
        self.custom_agents.append(custom_agent)
        return self

    def handle(self, trigger: Trigger | dict[str, Any], approve_by: str | None = None) -> dict[str, Any]:
        if isinstance(trigger, dict):
            trigger = parse_generic(trigger)
        return run_pipeline(trigger, graph=self.graph, connectors=self.connectors,
                            analyzers=self.analyzers, audit_path=self.audit_path,
                            approve_by=approve_by, config=self.config,
                            extra_agents=self.custom_agents)


def analyzer(name: str) -> Callable:
    """Decorator: function(incident) -> list[Finding] becomes an Analyzer."""
    def wrap(fn):
        class _A:
            pass
        _A.name = name
        _A.analyze = staticmethod(fn)
        return _A()
    return wrap


def agent(name: str, role: str = "custom specialist",
          capabilities: tuple[str, ...] = ()) -> Callable:
    """Decorator: function(board) -> AgentResult becomes a full Agent."""
    def wrap(fn):
        class _CustomAgent(Agent):
            pass
        _CustomAgent.name = name
        _CustomAgent.role = role
        _CustomAgent.capabilities = capabilities
        _CustomAgent.run = lambda self, board: fn(board)
        return _CustomAgent()
    return wrap
