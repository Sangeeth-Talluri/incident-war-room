"""Incident War Room: context-graph driven incident analysis with a human gate."""
from .connectors import FileConnector, MockConnector, Trigger
from .core import ActionGate, AuditLog, Commander, Finding, IncidentInput
from .graph import Edge, KnowledgeGraph, Node
from .pipeline import run_pipeline
from .sdk import WarRoom, analyzer

__version__ = "0.2.0"
__all__ = ["ActionGate", "AuditLog", "Commander", "Edge", "FileConnector", "Finding",
           "IncidentInput", "KnowledgeGraph", "MockConnector", "Node", "Trigger",
           "WarRoom", "analyzer", "run_pipeline", "__version__"]
