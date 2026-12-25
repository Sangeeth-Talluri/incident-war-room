# Contributing

Thanks for helping make incident response more grounded.

## Good first contributions
- A new scenario pack (telemetry + graph + expected graded root cause)
- A new integrator (native read-only client + mocked-transport tests)
- Docs: a cloud auth setup you verified live
- Bug reports with a scenario or payload that reproduces the issue

## Invariants — please keep these
1. **Evidence before claims.** Causal claims cite evidence IDs.
2. **Groundedness before action.** Low groundedness abstains; it never drives containment.
3. **Human gate always.** No auto-remediation path, dry-run by default.
4. **No credentials** in code, config, tests, or examples. Auth by env var name / workload identity.
5. **Deterministic fallback** for anything model-backed. The core runs with no model.
6. **Read-only cloud access.** Least-privilege guidance with every integrator.

## Development
```bash
python3 -m unittest discover -s tests -v
python3 -m incident_war_room.cli scenarios run-all
python3 -m incident_war_room.cli demo
```

Open an issue first for large changes so design stays coherent.
