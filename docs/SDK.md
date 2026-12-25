# SDK

```python
from incident_war_room import WarRoom, KnowledgeGraph, MockConnector, analyzer, Finding

room = WarRoom(graph=KnowledgeGraph.from_dict(graph_dict))
room.add_connector(my_prometheus_connector)   # fetch(service, trigger) -> dict

@analyzer("queue-depth")
def queue_specialist(incident):
    if incident.metrics.get("queue_depth", 0) > 5000:
        return [Finding("queue-depth", "backlog", "queue_depth high", 0.8, 0.9,
                        "Consumers cannot keep up")]
    return []

room.add_analyzer(queue_specialist)
result = room.handle({"service": "checkout-api", "title": "5xx spike"})
# result: trigger, graph context + blast radius, timeline, ranked findings,
# gated action (pending human approval), audit verification
```
