# Incident War Room

Parallel incident analysis for SRE teams. Three specialist analyzers run at
the same time — logs, metrics, deploys — a commander ranks their findings by
evidence, and risky actions like rollback wait behind a human approval gate.
Every step lands in a hash-chained audit log you can verify later.

No model required. The core is deterministic rules, so it works offline, in
CI, and during the incident itself. An optional model adapter interface lets
you plug in an LLM summarizer later without changing the core.

## Why

During an incident, one person reads logs, another watches dashboards, a
third asks "what deployed?" This tool does those three checks in parallel,
shows the evidence, and never acts on production by itself.

## Quick start

```bash
python3 -m incident_war_room.cli analyze examples/sample-incident.json --propose
python3 -m incident_war_room.cli audit-verify audit.jsonl
python3 -m unittest discover -s tests -v
```

Output is JSON: ranked findings with evidence, severity, confidence, a
one-line summary, and a suggested action. With `--propose`, a rollback or
restart suggestion is recorded as a pending gated action — a human must
approve it before anything can execute, and execution defaults to dry-run.

## Input format

```json
{
  "service": "checkout-api",
  "logs": ["ERROR connection refused to payments-db"],
  "metrics": {"error_rate": 0.18, "p99_latency_ms": 2400},
  "deploys": [{"version": "v2.4.1", "minutes_before_incident": 9}]
}
```

## Design

- **Parallel specialists** — log patterns, metric thresholds, deploy timing.
- **Commander ranking** — findings scored by severity × confidence, evidence attached.
- **Human gate** — propose → approve/reject → execute. Unapproved actions refuse to run.
- **Hash-chained audit** — each entry hashes the previous one; tampering breaks verification.
- **Optional model adapter** — implement `summarize(findings)` to add an LLM summary.

## License

MIT
