# Architecture

```
PagerDuty / Opsgenie / Grafana / Alertmanager / Slack / Teams / generic webhook
        |
   Trigger parser -> Orchestrator (DAG over shared blackboard)
        |
   stage 0:  [context agent || telemetry agent]
                 knowledge graph        cloud adapters (AWS/GCP/Azure/
                 blast radius           Oracle/K8s/Prometheus/Loki/...)
   stage 1:  [logs agent || metrics agent || deploys agent]
   stage 2:  correlation agent   (cross-signal themes, suspect matching)
   stage 3:  reasoning agent     (commander: ranked hypotheses, action)
   stage 4:  [containment || verification || comms agents]
   stage 5:  audit agent         (hash-chained seal)
        |
   Human approval gate -> dry-run action -> audit verification
```

Every agent: role + capabilities, inbox/outbox messages routed by the
orchestrator, versioned blackboard writes, trace span with timing/attempts/
status, health record, retries + timeout, optional LLM narration with
deterministic fallback. A dead connector or failing agent degrades the run
and is recorded; it never kills the war room.
