from __future__ import annotations
from collections import deque
from dataclasses import dataclass, field
from typing import Any

@dataclass
class Node:
    id: str
    kind: str = "service"  # service|infra|database|queue|external|team
    owner: str = ""
    tier: int = 3
    runbooks: list[str] = field(default_factory=list)
    slo: dict[str, Any] = field(default_factory=dict)
    infra: dict[str, Any] = field(default_factory=dict)
    recent_deploys: list[dict[str, Any]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

@dataclass
class Edge:
    source: str
    target: str
    kind: str = "depends_on"  # depends_on|calls|reads|writes|publishes|hosted_on
    critical: bool = True

class KnowledgeGraph:
    """Service/infra knowledge graph: who depends on whom, owners, runbooks, SLOs."""
    def __init__(self, nodes=None, edges=None):
        self.nodes: dict[str, Node] = {n.id: n for n in (nodes or [])}
        self.edges: list[Edge] = list(edges or [])

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KnowledgeGraph":
        nodes = [Node(**{k: v for k, v in n.items() if k in Node.__dataclass_fields__}) for n in data.get("nodes", [])]
        edges = [Edge(**{k: v for k, v in e.items() if k in Edge.__dataclass_fields__}) for e in data.get("edges", [])]
        return cls(nodes, edges)

    def add_node(self, node: Node): self.nodes[node.id] = node
    def add_edge(self, edge: Edge): self.edges.append(edge)

    def dependencies(self, service: str) -> list[str]:
        return [e.target for e in self.edges if e.source == service]

    def dependents(self, service: str) -> list[str]:
        return [e.source for e in self.edges if e.target == service]

    def blast_radius(self, service: str, max_depth: int = 3) -> dict[str, Any]:
        """Transitive dependents (who breaks if this breaks) + dependencies (suspects)."""
        def walk(start, nxt):
            seen, q = {}, deque([(start, 0)])
            while q:
                cur, d = q.popleft()
                if d >= max_depth: continue
                for nb in nxt(cur):
                    if nb not in seen and nb != start:
                        seen[nb] = d + 1
                        q.append((nb, d + 1))
            return seen
        impacted = walk(service, self.dependents)
        suspects = walk(service, self.dependencies)
        tier_weight = {1: 3, 2: 2, 3: 1}
        score = sum(tier_weight.get(self.nodes[n].tier, 1) / d for n, d in impacted.items() if n in self.nodes)
        return {"service": service, "impacted": impacted, "suspect_dependencies": suspects,
                "blast_score": round(score, 2), "impacted_count": len(impacted)}

    def context_for(self, service: str) -> dict[str, Any]:
        node = self.nodes.get(service)
        blast = self.blast_radius(service)
        def brief(nid):
            n = self.nodes.get(nid)
            return {"id": nid, "kind": n.kind, "owner": n.owner, "tier": n.tier} if n else {"id": nid}
        return {
            "service": service, "known": node is not None,
            "owner": node.owner if node else "", "tier": node.tier if node else None,
            "runbooks": node.runbooks if node else [], "slo": node.slo if node else {},
            "infra": node.infra if node else {}, "recent_deploys": node.recent_deploys if node else [],
            "dependencies": [brief(x) for x in self.dependencies(service)],
            "dependents": [brief(x) for x in self.dependents(service)],
            "blast_radius": blast,
            "owners_to_page": sorted({self.nodes[x].owner for x in blast["impacted"] if x in self.nodes and self.nodes[x].owner}),
        }
