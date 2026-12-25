<div align="center">

<img src="assets/logo.svg" alt="Incident War Room logo" width="140" height="140">

# Incident War Room

### 13 specialist agents. One grounded root cause. Human approval always.

**A multi-agent incident platform for SRE teams — evidence-graded, cloud-agnostic, MIT self-hosted.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-84%20passing-brightgreen.svg)](#development)
[![Scenarios](https://img.shields.io/badge/scenarios-11%2F11%20passing-brightgreen.svg)](#test-it-before-production-does)
[![Stdlib only](https://img.shields.io/badge/runtime-stdlib%20only-orange.svg)](#why-trust-beats-magic)
[![Agents](https://img.shields.io/badge/agents-13-red.svg)](#the-13-agents)

[Quickstart](#quickstart-60-seconds) · [Demo](#see-it-run) · [Agents](#the-13-agents) · [Groundedness](#groundedness-not-vibes) · [Integrators](#any-cloud-any-cluster) · [Scenarios](#test-it-before-production-does) · [SDK](#sdk) · [Docs](#documentation)

<img src="assets/social-preview.png" alt="Incident War Room — 13 specialist agents, one grounded root cause, human approval always" width="100%">

</div>

---

## Why trust beats magic

AI incident tools promise an autonomous on-call engineer. At 3 a.m., you don't need magic. You need to know **what broke, how sure we are, what evidence says so, and what happens next** — before anything touches production.

Incident War Room is built the other way:

- **Not one agent with functions.** Thirteen specialists, each with its own role, capabilities, inbox/outbox, and trace span, orchestrated as a DAG over a shared blackboard.
- **Every claim cites evidence.** Findings get `EV-001`-style IDs with source, timestamp, excerpt, and hash. Uncited causal claims are rejected by a claim-checker agent — including LLM output.
- **Groundedness is not confidence.** A root cause can be 99% confident and 30% grounded. That claim cannot drive a rollback. Below 55% groundedness, the system **abstains**: root cause *unknown*, next probe named.
- **Humans approve containment.** Rollback, feature-flag, scale, restart, traffic shift — all gated, dry-run by default. Always.
- **Audit you own.** Hash-chained log, verifiable offline. Tampering breaks the chain.
- **Any environment.** AWS, GCP, Azure, Oracle Cloud, Kubernetes anywhere, on-prem, or a laptop. Native read-only clients, credentials from env/workload identity only — never in the repo.
- **Deterministic core, stdlib only, no model required.** Optional per-agent LLM enrichment with deterministic fallback. Runs offline and in CI.

## See it run

<div align="center">
<img src="assets/demo-terminal.png" alt="Demo: PagerDuty alert through 13 agents to a grounded root cause and gated rollback" width="92%">
</div>

```text
ROOT CAUSE  Recent deploy/change caused the incident [EV-002] [EV-005] [EV-010]
  groundedness 93.3%  grade A      confidence 85.7%
  supported hypothesis — not proven fact until verification passes

CONTAINMENT  propose_rollback  ->  WAITING FOR HUMAN APPROVAL
```

## Quickstart (60 seconds)

No install, no model, no cloud account. Python 3.11+.

```bash
git clone https://github.com/Sangeeth-Talluri/incident-war-room
cd incident-war-room

# Full demo: PagerDuty payload -> 13 agents -> trace -> gated rollback
python3 -m incident_war_room.cli demo

# Prove it on 11 real-world failures (CI pass/fail gate)
python3 -m incident_war_room.cli scenarios run-all

# Who breaks if payments-db breaks?
python3 -m incident_war_room.cli blast payments-db
```

Then wire your stack:

```bash
# Pick your cloud, generate a config, validate it, test connections
python3 -m incident_war_room.cli integrators presets
python3 -m incident_war_room.cli integrators example aws --output war-room.yaml
python3 -m incident_war_room.cli integrators validate --config war-room.yaml
python3 -m incident_war_room.cli integrators test --config war-room.yaml

# Production webhook server: /health /ready /metrics, idempotency, RBAC
python3 -m incident_war_room.cli serve --port 8080 --config war-room.yaml
curl -X POST localhost:8080/webhook/pagerduty -d @examples/pagerduty-webhook.json

# Or Docker / Kubernetes
docker compose up -d
kubectl apply -f deploy/k8s/deployment.yaml
```

## The 13 agents

| Stage | Agent | Job |
|---|---|---|
| 0 | **context** | Knowledge graph: owners, runbooks, SLOs, blast radius, who to page |
| 0 | **telemetry** | Gathers logs/metrics/deploys/traces from integrators; a dead connector degrades, never kills the room |
| 1 | **logs** | Error themes, suspect dependencies named in logs |
| 1 | **metrics** | Error rate, latency, SLO burn |
| 1 | **deploys** | Recent changes and config changes near incident start |
| 1 | **tracing** | Error-trace rate, latency by service, dependency call graph from spans |
| 2 | **correlation** | Cross-signal findings no single specialist could see |
| 3 | **reasoning** | Commander: ranked hypotheses, graded root cause |
| 4 | **claim_checker** | Rejects uncited claims; enforces the abstention gate |
| 5 | **containment** | Rollback / flag / scale / restart / traffic options — all gated |
| 5 | **verification** | Recovery criteria: what "fixed" must look like |
| 5 | **comms** | Status-update draft with grades attached |
| 6 | **audit** | Hash-chained seal over the whole run |

Parallel where independent, sequential where dependent. Retries, timeouts, health records, and a trace span per agent. A failing agent degrades the answer — it never takes the war room down with it.

<div align="center">
<img src="assets/architecture.svg" alt="Architecture: trigger to context, specialists, correlation, reasoning, claim checker, human gate, verification and audit" width="100%">
</div>

```mermaid
flowchart LR
    T[Trigger<br/>PagerDuty / Slack / webhook] --> C[Context + Telemetry]
    C --> S[Logs / Metrics / Deploys / Tracing]
    S --> K[Correlation]
    K --> R[Reasoning<br/>graded root cause]
    R --> G[Claim checker<br/>abstain below 55%]
    G --> H{Human gate}
    H -->|approved| A[Containment<br/>dry-run default]
    H -->|rejected| I[Investigate<br/>next probe]
    A --> V[Verification / Comms / Audit]
```

## Groundedness, not vibes

Every root cause ships with two separate grades:

```text
Most likely root cause: Recent deploy/change caused the incident
[EV-002] [EV-005] [EV-010]
groundedness 93.3% (grade A) - confidence 85.7%
Evidence for: deploy 9 min before incident, config change, error theme corroborated
Evidence against: none recorded
Would raise the grade: trace error onset aligned to deploy version
Next probe: compare error rate by version
```

- **Evidence ledger** — ID, source agent/connector, timestamp, excerpt, SHA-256 hash, freshness (fresh / aging / stale).
- **Score components** — coverage, independent corroboration, temporal alignment, causal-chain completeness, freshness, minus contradiction and missing/stale penalties.
- **Abstention below 55%** — root cause reported as *unknown*, leading hypothesis labelled unproven, containment limited to investigation.
- **Claim checker** — causal claims must cite ledger IDs. LLM enrichment that can't cite is replaced with the grounded statement.

Full model: [docs/GROUNDEDNESS.md](docs/GROUNDEDNESS.md)

## Any cloud, any cluster

Programmable, configurable integrators: pick a per-cloud preset or choose products one by one in YAML. `mode: native` calls each provider's own API directly — AWS SigV4, GCP OAuth2, Azure managed identity, OCI request signing, Kubernetes API — stdlib only, read-only, least-privilege guidance per cloud.

| Environment | Out of the box |
|---|---|
| **AWS** | CloudWatch Logs/Metrics, X-Ray, ECS, EKS |
| **GCP** | Cloud Logging, Cloud Monitoring, Cloud Trace, GKE |
| **Azure** | Monitor Logs/Metrics, Log Analytics, Application Insights, AKS |
| **Oracle** | OCI Logging, Monitoring, APM, OKE |
| **Kubernetes** | API, pods, pod logs, metrics, Warning events |
| **Observability** | OpenTelemetry, Prometheus, Loki, Tempo, Jaeger, Grafana, Datadog, New Relic, Splunk |
| **Triggers** | PagerDuty, generic webhook, Slack, Teams — generic shape also covers Opsgenie, Grafana Alerting, Alertmanager, Datadog monitors |

```yaml
integrators:
  preset: gcp                 # aws | gcp | azure | oracle | kubernetes | onprem | generic
  disable: [gcp-gke-events]
  enable: [prometheus]
  items:
    gcp-cloud-logging:
      mode: native            # native | mock | file | http
      auth_env: WAR_ROOM_GCP_TOKEN   # env var NAME, never a secret value
      query: 'resource.labels.service_name="{service}" severity>=ERROR'
```

Secret values in config are rejected by validation. Copy-paste starter configs: [examples/](examples/) - Catalog and IAM: [docs/INTEGRATORS.md](docs/INTEGRATORS.md) - Native auth: [docs/NATIVE-CLIENTS.md](docs/NATIVE-CLIENTS.md)

> **Honest status:** native clients are mock-verified in tests (URL, headers, signature shape, body, pagination, retry, parsing for every client). Live verification needs your cloud credentials: `war-room integrators test --config your.yaml`.

## Test it before production does

A scenario API and alarm simulator ship in the product, so you can prove behavior before an incident proves it for you.

**11 built-in real-world failures** — bad deploy, DB connection-pool exhaustion, downstream outage, config change, traffic spike, memory leak/OOM, certificate expiry, queue backlog, AZ failure, noisy neighbor, and thin-evidence (must abstain). Each carries telemetry, a knowledge graph, and an expected graded root cause. All 11 pass; thin evidence correctly abstains.

```bash
python3 -m incident_war_room.cli scenarios list
python3 -m incident_war_room.cli scenarios run-all          # exit code = CI gate
python3 -m incident_war_room.cli alarm test --scenario certificate-expiry --source slack
python3 -m incident_war_room.cli alarm replay --source pagerduty \
  --file examples/pagerduty-webhook.json --telemetry examples/telemetry.json
```

API: `GET/POST /api/scenarios`, `POST /api/scenarios/{id}/run`, `POST /api/alarms/test`, `POST /api/alarms/replay`, `GET /api/alarms/history`, plus Prometheus counters. Details: [docs/SCENARIOS.md](docs/SCENARIOS.md)

## SDK

Register your own specialists and integrators; the orchestrator, groundedness, gate, and audit come with them.

```python
from incident_war_room import WarRoom, KnowledgeGraph, AgentResult, agent, load_config

room = WarRoom(graph=KnowledgeGraph.from_dict(graph_dict),
               config=load_config("examples/war-room.yaml"))
room.add_integrator("prometheus", {"mode": "http",
                                   "url": "https://prom.example.com/war-room/{service}",
                                   "auth_env": "PROM_TOKEN"})

@agent("queue", role="queue analyst", capabilities=("backlog",))
def queue_agent(board):
    incident = board.get("incident")
    depth = incident.metrics.get("queue_depth", 0) if incident else 0
    board.put("queue_depth_seen", depth, "queue")
    return AgentResult("queue", "ok", f"queue_depth={depth}")

room.add_agent(queue_agent)
result = room.handle({"service": "checkout-api", "title": "5xx spike"})
# result: agent trace, correlation, containment plan, verification,
# comms draft, gated action, audit_valid
```

Full SDK: [docs/SDK.md](docs/SDK.md) - Agents: [docs/AGENTS.md](docs/AGENTS.md)

## Production

- **Server** — `/health` `/ready` `/metrics` `/webhook/*` `/api/*`, idempotency keys, rate limiting, body caps, RBAC bearer tokens, structured logging.
- **Deploy** — [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml), [Kubernetes manifests](deploy/k8s/deployment.yaml), [Helm chart](deploy/helm/incident-war-room). Guide: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- **Security** — read-only cloud access, credentials from env/workload identity, secret values rejected in config, human gate on every action, hash-chained audit. Model: [docs/SECURITY.md](docs/SECURITY.md)
- **Knowledge graph you own** — services, dependencies, infra, owners, runbooks, SLOs, deploys in plain JSON. Blast radius and suspect dependencies computed transitively. See [examples/graph.json](examples/graph.json).

## How it compares

| | Typical AI incident platform | Incident War Room |
|---|---|---|
| Core | LLM-first, opaque reasoning | Deterministic specialists, evidence attached |
| Root cause | Confident paragraph | Groundedness + confidence grades, abstains when thin |
| Context | Vendor integrations, closed graph | Open knowledge graph you own |
| Actions | Auto-remediation marketed | Human gate, dry-run default, always |
| Audit | Vendor dashboard | Hash-chained log, verifiable offline |
| Cost / lock-in | Per-seat SaaS | MIT, self-host, stdlib-only |
| Offline / CI | No | Yes, no model required |

## Roadmap

- [ ] Live-verified cloud runs with community-contributed credential setups
- [ ] Graph importers (service catalogs, Terraform state, Kubernetes labels)
- [ ] Approval UX integrations (Slack/Teams approve-reject buttons)
- [ ] Post-incident review generator from the audit chain
- [ ] More scenario packs (data, security, cost incidents)

Ideas and scenario packs are especially welcome — see Contributing.

## Documentation

| Doc | What |
|---|---|
| [ARCHITECTURE](docs/ARCHITECTURE.md) | System design and data flow |
| [AGENTS](docs/AGENTS.md) | The 13 specialists and the agent framework |
| [GROUNDEDNESS](docs/GROUNDEDNESS.md) | Evidence ledger, scoring, abstention |
| [INTEGRATORS](docs/INTEGRATORS.md) | Catalog, presets, config, read-only IAM |
| [NATIVE-CLIENTS](docs/NATIVE-CLIENTS.md) | Per-cloud auth setup |
| [SCENARIOS](docs/SCENARIOS.md) | Scenario API and alarm simulator |
| [SDK](docs/SDK.md) | Custom agents and integrators |
| [DEPLOYMENT](docs/DEPLOYMENT.md) / [SECURITY](docs/SECURITY.md) / [CLOUD](docs/CLOUD.md) / [CONNECTORS](docs/CONNECTORS.md) | Running it for real |

## Development

```bash
python3 -m unittest discover -s tests -v   # 84 tests
python3 -m incident_war_room.cli scenarios run-all
```

## Contributing

Bug reports, new integrators, scenario packs, and docs fixes are welcome. Keep the invariants: evidence before claims, groundedness before action, human gate always, no credentials in code or config, deterministic fallback for anything model-backed. Open an issue first for large changes so design stays coherent.

If this saves your team one 3 a.m. guessing session, a star helps other SRE teams find it.

## License

MIT — see [LICENSE](LICENSE).

<div align="center">

**Trust beats magic. Show the evidence. Let a human approve.**

</div>
