# Agent roster

Each specialist is an independent agent: own role, declared capabilities,
inbox/outbox messages, blackboard reads/writes, trace span, health record,
retry/timeout policy, optional per-agent LLM enrichment with deterministic
fallback. The orchestrator runs a DAG; agents in one stage run in parallel.

| Stage | Agent | Role | Produces |
|---|---|---|---|
| 0 | context | Knowledge-graph analyst | Blast radius, suspects, owners, runbooks, SLO, infra |
| 0 | telemetry | Connector gatherer | Normalized logs/metrics/deploys, connector health |
| 1 | logs | Log analyst | Error-pattern findings |
| 1 | metrics | Metrics analyst | Threshold + saturation findings, SLO burn |
| 1 | deploys | Change analyst | Recent deploy / config-change findings |
| 2 | correlation | Cross-signal analyst | Corroborated themes, suspect named in logs |
| 3 | reasoning | Commander | Ranked hypotheses, groundedness/confidence grades, suggested action |
| 4 | claim_checker | Groundedness verifier | Claim checks vs evidence ledger, abstention enforcement |
| 5 | containment | Containment planner | Rollback / flag / scale / restart / traffic options, all gated |
| 5 | verification | Recovery analyst | Recovery criteria + current pass/fail |
| 5 | comms | Communications lead | Stakeholder status draft (human sends) |
| 6 | audit | Audit recorder | Hash-chained seal + chain verification |

Custom agents register through the SDK (`@agent` decorator or `Agent`
subclass) and join the DAG as an extra stage; custom analyzers join stage 1
specialists. A failing or timing-out agent degrades the run and is recorded
in the trace; it never kills the war room.
