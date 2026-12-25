from __future__ import annotations
from typing import Any, Callable, Protocol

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
    """SDK entry point.

    >>> room = WarRoom(graph=KnowledgeGraph.from_dict({...}))
    >>> room.add_connector(my_prometheus_connector)
    >>> room.add_analyzer(my_specialist)
    >>> result = room.handle({"service": "checkout-api", "title": "5xx spike"})
    """
    def __init__(self, graph: KnowledgeGraph | None = None, audit_path: str = "audit.jsonl"):
        self.graph, self.audit_path = graph, audit_path
        self.connectors: list[Connector] = []
        self.analyzers: list[Analyzer] | None = None

    def add_connector(self, connector: Connector) -> "WarRoom":
        self.connectors.append(connector); return self

    def add_analyzer(self, analyzer: Analyzer) -> "WarRoom":
        from .core import DeployAnalyzer, LogAnalyzer, MetricsAnalyzer
        if self.analyzers is None:
            self.analyzers = [LogAnalyzer(), MetricsAnalyzer(), DeployAnalyzer()]
        self.analyzers.append(analyzer); return self

    def handle(self, trigger: Trigger | dict[str, Any], approve_by: str | None = None) -> dict[str, Any]:
        if isinstance(trigger, dict):
            trigger = parse_generic(trigger)
        return run_pipeline(trigger, graph=self.graph, connectors=self.connectors,
                            analyzers=self.analyzers, audit_path=self.audit_path,
                            approve_by=approve_by)

def analyzer(name: str) -> Callable:
    """Decorator: turn a function(incident) -> list[Finding] into an Analyzer."""
    def wrap(fn):
        class _A:
            pass
        _A.name = name
        _A.analyze = staticmethod(fn)
        return _A()
    return wrap
