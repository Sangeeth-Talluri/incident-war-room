# Changelog

## 1.2.0
- Scenario API + alarm simulator for real-world failure testing:
  11 built-in scenarios (bad deploy, DB connection pool exhaustion,
  downstream outage, config change, traffic spike, memory leak/OOM,
  certificate expiry, queue backlog, AZ failure, noisy neighbor,
  thin-evidence abstention), each with telemetry, knowledge graph, and
  expected graded root cause (family, groundedness band, abstention,
  suggested action).
- HTTP API: GET/POST /api/scenarios, GET /api/scenarios/{id},
  POST /api/scenarios/{id}/run, POST /api/alarms/test,
  POST /api/alarms/replay (+ /api/webhooks/replay), GET /api/alarms/history;
  scenario pass/fail Prometheus counters.
- Alarm payload generation for PagerDuty/generic/Slack/Teams; raw webhook
  replay with inline telemetry/graph/expected grading.
- CLI: scenarios list/run/run-all (CI pass/fail gate), alarm test/replay.
- New log/metric signals: certificate expiry, connection pool exhaustion,
  queue backlog/consumer lag, throttling, disk exhaustion, AZ/node failure,
  traffic spike ratio; matching groundedness families and correlation themes.
- Commander proposes restart/scale on any resource-exhaustion signal, not
  only when ranked first; 5xx log pattern no longer matches x509.
- Docs: docs/SCENARIOS.md.

## 1.1.0
- Groundedness grading: evidence ledger (EV- ids, source, timestamp,
  excerpt, sha256, freshness) for every finding.
- Per-hypothesis and overall root-cause groundedness % + grade (A-F),
  scored on coverage, corroboration, temporal alignment, causal chain,
  freshness, completeness, minus contradiction penalty; confidence graded
  separately.
- Abstention below 55% groundedness: root cause reported unknown,
  containment limited to investigation, next probe named.
- New claim_checker agent (12th specialist) rejects uncited causal claims
  and unknown citations, including LLM enrichment; commander output cites
  evidence ids with evidence for/against and raise/lower hints.
- Docs: docs/GROUNDEDNESS.md.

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
