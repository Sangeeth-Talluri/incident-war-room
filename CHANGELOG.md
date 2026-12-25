# Changelog

## 1.0.0
- True multi-agent system: 11 specialist agents (context, telemetry, logs,
  metrics, deploys, correlation, reasoning/commander, containment,
  verification, comms, audit), each with role, capabilities, inbox/outbox,
  blackboard access, trace span, health, retries/timeouts.
- Orchestrator DAG with parallel stages and inter-agent message routing.
- Correlation agent creates cross-signal findings; containment proposes
  rollback/flag/scale/restart/traffic options (all approval-gated);
  verification defines recovery criteria; comms drafts status updates.
- Cloud-agnostic adapters: AWS, GCP, Azure, Oracle, Kubernetes, Prometheus,
  Loki, Grafana, Datadog, generic HTTP; mock/file/http modes, response
  normalization, credentials from environment only.
- Production server: /health /ready /metrics, idempotency keys, rate
  limiting, body caps, RBAC bearer tokens, structured logging.
- Config via YAML/JSON + env overrides; optional per-agent LLM enrichment
  with deterministic fallback.
- Docker, docker-compose, Kubernetes manifests, Helm chart.
- SDK: add_agent / @agent for custom specialists, add_adapter by catalog name.
- CLI: agents, adapters commands; demo prints full agent trace.

## 0.2.0
- Knowledge graph, trigger parsers, connector framework, pipeline, SDK, server.

## 0.1.0
- Parallel log/metrics/deploy analyzers, commander ranking, human gate, audit.
