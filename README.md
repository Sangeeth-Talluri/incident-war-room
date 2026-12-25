# Incident War Room

Context-graph driven incident analysis for SRE teams. A PagerDuty (or Slack,
Teams, generic webhook) trigger gathers context from a knowledge graph of your
services, dependencies, infra, owners, runbooks, SLOs and recent deploys,
pulls telemetry through connectors, runs specialist analyzers in parallel,
and a commander ranks root-cause hypotheses by evidence. Risky actions wait
behind a human approval gate. Every step lands in a hash-chained audit log.

No model required. Deterministic core, stdlib only, works offline and in CI.
An optional model adapter can add an LLM summary later.

## Quick start

```bash
# Full demo: PagerDuty payload -> graph context -> war room -> gated rollback
python3 -m incident_war_room.cli demo

# Blast radius: who breaks if payments-db breaks?
python3 -m incident_war_room.cli blast payments-db

# Webhook server for real triggers
python3 -m incident_war_room.cli serve --port 8080
curl -X POST localhost:8080/webhook/pagerduty -d @examples/pagerduty-webhook.json

# Original telemetry-only analysis
python3 -m incident_war_room.cli analyze examples/sample-incident.json --propose
python3 -m unittest discover -s tests -v
```

## What you get back

Trigger, graph context (owner, tier, runbooks, SLO, infra, dependencies,
dependents, blast radius + score, owners to page), evidence timeline, ranked
findings with severity/confidence, suggested action as a pending gated action,
and audit verification. Approve with `--approve-by sre-oncall` for a dry-run.

## Pieces

- **Knowledge graph** (`graph.py`) — services/infra/owners/runbooks/SLOs/deploys,
  transitive blast radius and suspect dependencies.
- **Connectors** (`connectors.py`) — trigger parsers for PagerDuty, generic,
  Slack, Teams; telemetry connector interface with file/mock implementations
  shaped like Prometheus, Loki, Datadog, Grafana, CloudWatch, GitHub deploys.
- **Pipeline** (`pipeline.py`) — trigger -> context -> parallel specialists ->
  commander -> timeline -> human gate -> dry-run -> hash-chained audit.
  A dead connector degrades, never kills the war room.
- **SDK** (`sdk.py`) — `WarRoom`, `add_connector`, `add_analyzer`, `@analyzer`.
- **Server** (`server.py`) — stdlib webhook server, JSON in/out.

Docs: [Architecture](docs/ARCHITECTURE.md) · [Connectors](docs/CONNECTORS.md) ·
[SDK](docs/SDK.md) · [Positioning](docs/POSITIONING.md)

## Why

AI incident platforms promise an autonomous on-call engineer. During an
incident, trust beats magic: show the evidence, name the blast radius,
propose the action, let a human approve. Open graph, open code, no lock-in.

## License

MIT
