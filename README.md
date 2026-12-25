# Incident War Room

A **multi-agent incident platform** for SRE teams. Not one agent with
functions: thirteen specialist agents, each with its own role, capabilities,
inbox/outbox, and trace span, orchestrated as a DAG over a shared blackboard.

```
stage 0:  [context || telemetry]     knowledge graph + integrators
stage 1:  [logs || metrics || deploys || tracing]  specialists in parallel
stage 2:  correlation                cross-signal themes, suspect matching
stage 3:  reasoning (commander)      ranked hypotheses, groundedness grades
stage 4:  claim_checker              uncited claims rejected, abstention gate
stage 5:  [containment || verification || comms]
stage 6:  audit                      hash-chained seal
        -> human approval gate -> dry-run -> audit verification
```

Runs in **any environment**: AWS, GCP, Azure, Oracle Cloud, Kubernetes
anywhere, on-prem, or a laptop. Programmable, configurable integrators:
pick a per-cloud preset or choose products one by one in YAML/JSON —
CloudWatch/X-Ray, Cloud Logging/Monitoring/Trace, Azure Monitor/Log
Analytics/App Insights, OCI Logging/Monitoring/APM, Kubernetes,
OpenTelemetry, Prometheus/Loki/Tempo/Jaeger, Grafana, Datadog, New Relic,
Splunk — normalized into one telemetry shape. `mode: native` calls each provider's
own API directly (AWS SigV4, GCP OAuth2, Azure managed identity, OCI
request signing, Kubernetes API) — see [docs/NATIVE-CLIENTS.md](docs/NATIVE-CLIENTS.md).
Deterministic core, stdlib only, no model
required; optional per-agent LLM enrichment with deterministic fallback.
Risky actions always wait behind a human approval gate.

## Quick start

```bash
# Full demo: PagerDuty payload -> 13 agents -> trace -> gated rollback
python3 -m incident_war_room.cli demo

# Agent roster / integrator catalog + per-cloud presets
python3 -m incident_war_room.cli agents
python3 -m incident_war_room.cli integrators list
python3 -m incident_war_room.cli integrators presets
python3 -m incident_war_room.cli integrators example aws --output war-room-aws.yaml
python3 -m incident_war_room.cli integrators validate --config examples/integrators-gcp.yaml
python3 -m incident_war_room.cli integrators test --preset kubernetes

# Scenario API + alarm simulator: test real-world failures before prod does
python3 -m incident_war_room.cli scenarios list
python3 -m incident_war_room.cli scenarios run-all   # 11 scenarios, pass/fail gate
python3 -m incident_war_room.cli alarm test --scenario certificate-expiry --source slack

# Blast radius: who breaks if payments-db breaks?
python3 -m incident_war_room.cli blast payments-db

# Production webhook server (health/ready/metrics, idempotency, RBAC)
python3 -m incident_war_room.cli serve --port 8080 --config examples/war-room.yaml
curl -X POST localhost:8080/webhook/pagerduty -d @examples/pagerduty-webhook.json

# Docker / Kubernetes
docker compose up -d
kubectl apply -f deploy/k8s/deployment.yaml

python3 -m unittest discover -s tests -v
```

## What you get back

Per-agent trace (stage, status, timing, summary), inter-agent messages,
blackboard write log, graph context with blast radius, correlated findings
no single specialist could see, ranked hypotheses, containment options
(rollback / feature flag / scale / restart / traffic shift — all gated),
recovery verification criteria, a comms status draft, and audit verification.

## Pieces

- **Agents** (`agents.py`) — framework (role, capabilities, inbox/outbox,
  blackboard, DAG orchestrator, parallel stages, retries/timeouts, health,
  trace spans, optional LLM per agent) + 13 specialists (incl. tracing). See
  [docs/AGENTS.md](docs/AGENTS.md).
- **Groundedness** (`groundedness.py`) — evidence ledger, groundedness %
  vs confidence % per root cause, claim checker, abstention below 55%.
  See [docs/GROUNDEDNESS.md](docs/GROUNDEDNESS.md).
- **Integrators** (`integrators.py`) — declarative pick-and-choose config,
  per-cloud presets (aws/gcp/azure/oracle/kubernetes/onprem), out-of-box
  catalog for each cloud's observability products + OpenTelemetry/
  Prometheus/Loki/Tempo/Jaeger/Grafana/Datadog/New Relic/Splunk, schema
  validation, health checks, config generator, `@register_integrator`
  programmable SDK, read-only IAM guidance. See
  [docs/INTEGRATORS.md](docs/INTEGRATORS.md).
- **Native clients** (`native.py`) — real read-only API clients per cloud
  and observability product, pagination/retry/error normalization,
  credentials from env/workload identity only. Mock-verified in tests;
  live verification needs your cloud credentials.
- **Knowledge graph** (`graph.py`) — services, dependencies, infra, owners,
  runbooks, SLOs, deploys, transitive blast radius.
- **Scenarios + alarm simulator** (`scenarios.py`) — 11 built-in real-world
  failures (bad deploy, DB pool exhaustion, downstream outage, config change,
  traffic spike, OOM, certificate expiry, queue backlog, AZ failure, noisy
  neighbor, thin-evidence abstention), each with telemetry, graph, and
  expected graded root cause; PagerDuty/generic/Slack/Teams alarm payload
  generation, webhook replay, custom scenario registration.
  See [docs/SCENARIOS.md](docs/SCENARIOS.md).
- **Server** (`server.py`) — `/health` `/ready` `/metrics` `/webhook/*`,
  `/api/scenarios` + `/api/alarms/test|replay|history`, idempotency,
  rate limiting, RBAC tokens, structured logs.
- **SDK** (`sdk.py`) — `WarRoom`, `add_agent`, `add_integrator`, `add_analyzer`,
  `@agent`, `@analyzer`. See [docs/SDK.md](docs/SDK.md).
- **Deploy** — Dockerfile, docker-compose, `deploy/k8s`, Helm chart.
  See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and
  [docs/SECURITY.md](docs/SECURITY.md).

## Why

AI incident platforms promise an autonomous on-call engineer. During an
incident, trust beats magic: specialist agents show their evidence, the
correlation agent proves corroboration, every root cause is graded for
groundedness and abstains when evidence is thin, containment waits for a human,
and every step is in a hash-chained audit log you own. Open graph, open
code, MIT, no lock-in, works offline and in CI.

## License

MIT
