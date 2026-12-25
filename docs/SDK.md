# SDK

```python
from incident_war_room import WarRoom, KnowledgeGraph, AgentResult, agent, load_config

room = WarRoom(graph=KnowledgeGraph.from_dict(graph_dict),
               config=load_config("examples/war-room.yaml"))

# Cloud adapters by catalog name (aws-*, gcp-*, azure-*, oci-*, kubernetes,
# prometheus, loki, datadog, generic-http); mode mock|file|http
room.add_adapter("prometheus", {"mode": "http",
                                "url": "https://prom.example.com/war-room/{service}",
                                "auth_env": "PROM_TOKEN"})

# A full custom specialist agent: own role, inbox, blackboard access
@agent("queue", role="queue analyst", capabilities=("backlog",))
def queue_agent(board):
    incident = board.get("incident")
    depth = incident.metrics.get("queue_depth", 0) if incident else 0
    board.put("queue_depth_seen", depth, "queue")
    return AgentResult("queue", "ok", f"queue_depth={depth}")

room.add_agent(queue_agent)
result = room.handle({"service": "checkout-api", "title": "5xx spike"})
# result: agents.trace, agents.messages, correlation, containment_plan,
# verification, comms_draft, gated_action, audit_valid
```

Custom analyzers (`@analyzer`) still work and join the stage-1 specialists.
Subclass `Agent` directly for stateful specialists with custom timeout/retries
and an optional per-agent LLM adapter.
