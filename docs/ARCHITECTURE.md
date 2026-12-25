# Architecture

```
PagerDuty / Opsgenie / Grafana / Alertmanager / Slack / Teams / generic webhook
        |
   Trigger parser  ->  Context gathering
                          |- Knowledge graph (services, deps, infra, owners,
                          |   runbooks, SLOs, recent deploys, blast radius)
                          |- Connectors (metrics, logs, deploys, traces)
        |
   Parallel specialists (logs | metrics | deploys | your analyzers)
        |
   Commander (evidence ranking, severity x confidence)
        |
   Human approval gate -> dry-run action -> hash-chained audit log
```

Design rules:
- Deterministic core, no model required. An LLM summarizer is an optional adapter.
- A dead connector never kills the war room; it is recorded on the timeline.
- Nothing executes on production by itself. Approval + dry-run by default.
- Every step is auditable and tamper-evident.
