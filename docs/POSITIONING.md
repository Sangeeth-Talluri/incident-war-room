# Positioning

AI incident platforms promise an autonomous on-call engineer. This project
takes the opposite, auditable path:

| | Typical AI incident platform | Incident War Room |
|---|---|---|
| Core | LLM-first, opaque reasoning | Deterministic rules, evidence attached |
| Context | Vendor integrations, closed graph | Open knowledge graph you own (JSON) |
| Actions | Auto-remediation marketed | Human gate, dry-run default, always |
| Audit | Vendor dashboard | Hash-chained log you can verify offline |
| Cost/lock-in | Per-seat SaaS | MIT, self-host, stdlib-only server |
| Offline/CI | No | Yes, no model required |

The bet: during an incident, trust beats magic. Show the evidence, name the
blast radius, propose the action, let a human approve.
