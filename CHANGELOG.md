# Changelog

## Unreleased
- Public-ready repo: logo (`assets/logo.svg`), social preview
  (`assets/social-preview.png`, 1280x640), architecture diagram,
  demo terminal image, rewritten README (hero, 13-agent table,
  groundedness, quickstart, integrators, scenarios, SDK, roadmap),
  CONTRIBUTING and issue templates. No code changes.

## 1.4.0
- Native read-only cloud clients (`native.py`, `mode: native`), stdlib only:
  AWS SigV4 (CloudWatch Logs FilterLogEvents, CloudWatch Metrics
  GetMetricData, X-Ray GetTraceSummaries, ECS DescribeServices, EKS
  DescribeCluster; env + shared credentials file), GCP OAuth2
  (service-account RS256 JWT exchange, access-token env, metadata server;
  Cloud Logging, Cloud Monitoring, Cloud Trace, GKE), Azure (managed
  identity / client credentials; Monitor metrics, Log Analytics,
  Application Insights, AKS), Oracle OCI RSA-SHA256 request signing
  (Logging search, Monitoring, APM traces, OKE), Kubernetes API
  (in-cluster serviceaccount / kubeconfig / env token; pods, pod logs,
  metrics API, Warning events).
- Native HTTP query APIs: Prometheus, Loki, Tempo, Jaeger, Grafana,
  Datadog, New Relic (NerdGraph NRQL), Splunk search jobs.
- RSA PKCS#1 v1.5 signing implemented over parsed PEM/DER keys with stdlib
  math (OpenSSL-verified); no third-party crypto required. Optional vendor
  SDK extras documented in pyproject.
- Pagination, 429/5xx retry with backoff, normalized provider errors
  (no credentials in errors), response normalization to
  {logs, metrics, deploys, traces} for every client.
- `opentelemetry` and `generic-http` remain http/file proxy modes by design
  (collector has no query API). Example configs now default to native mode.
- Tests: mocked HTTP transport verifying URL/headers/signature shape/body/
  pagination/retry/parsing for every client (tests/test_native.py).
  Mock-verified, not live-verified without user cloud credentials.
- Docs: docs/NATIVE-CLIENTS.md (auth setup + least privilege per cloud).

## 1.3.0
- Programmable, configurable integrators (`integrators.py`): declarative
  YAML/JSON pick-and-choose by name, per-cloud presets
  (aws/gcp/azure/oracle/kubernetes/onprem/generic), enable/disable,
  endpoint + auth env-var name + query template per integrator, legacy
  `adapters:` config merged automatically.
- Out-of-box catalog (30 integrators): AWS CloudWatch Logs/Metrics, X-Ray,
  ECS, EKS; GCP Cloud Logging, Cloud Monitoring, Cloud Trace, GKE; Azure
  Monitor Logs/Metrics, Log Analytics, Application Insights, AKS; OCI
  Logging, Monitoring, APM, OKE; Kubernetes API/events; OpenTelemetry,
  Prometheus, Loki, Tempo, Jaeger, Grafana, Datadog, New Relic, Splunk,
  generic HTTP. Each with least-privilege read-only IAM guidance.
- New tracing agent (13th specialist): error traces, latency breakdown by
  service, dependency call graph from spans; trace findings feed
  correlation + groundedness. OTLP resourceSpans normalized.
- Config schema validation (unknown integrator/preset/placeholder, secret
  values rejected, mode requirements), per-integrator health check,
  starter-config generator per cloud.
- CLI: `integrators list/presets/validate/test/example`.
- SDK: `WarRoom.add_integrator`, `@register_integrator` custom integrators
  with config schema validation.
- Examples: `examples/integrators-{aws,gcp,azure,oracle,kubernetes,onprem}.yaml`;
  sample telemetry now includes traces. Docs: docs/INTEGRATORS.md.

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
