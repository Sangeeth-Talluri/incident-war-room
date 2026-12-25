# Groundedness grading

AI output during an incident must be grounded, or it is a guess with a
confident voice. This platform grades every root-cause claim.

## Two separate grades

- **Confidence %** — how strongly the signals point one way.
- **Groundedness % (grade A–F)** — how well the claim is supported by
  independent, fresh, non-contradicted evidence.

A claim can be 99% confident and 30% grounded (one loud log pattern).
That claim must not drive a rollback.

## Evidence ledger

Every finding becomes a ledger entry: `EV-001`, source agent/connector,
signal, excerpt, timestamp, age, freshness (`fresh`/`aging`/`stale`),
and a sha256 hash of source+signal+excerpt. Causal claims in generated
text must cite ledger ids, e.g. `Most likely root cause: ... [EV-001]`.

## Scoring (0–100)

| Component | Weight | What earns it |
|---|---|---|
| Coverage | 25 | distinct signal types supporting the hypothesis |
| Corroboration | 20 | independent agents/sources agreeing |
| Temporal alignment | 15 | evidence clustered near incident start |
| Causal chain | 15 | multiple linked findings, not one jump |
| Freshness | 15 | evidence inside the incident window, not stale |
| Completeness | 10 | all connectors reporting; failures subtract |
| Contradiction penalty | −30 max | healthy signals arguing against it |

## Abstention

Below **55% groundedness** (or fewer than 2 evidence items) the commander
abstains: root cause is reported as **unknown**, the leading hypothesis is
labelled unproven, containment is limited to investigation, and the output
names the next probe that would raise the grade. Low-grounded output is
never presented as fact.

## Claim checker agent

Stage after reasoning, before containment. It rejects causal claims with
no citation or with citations missing from the ledger (including LLM
enrichment), replaces rejected text with the grounded statement, and
enforces abstention on the suggested action.

## Commander output

Ranked hypotheses, each with groundedness %, grade, confidence %,
evidence for (`EV-` ids), evidence against, score components, what would
raise/lower the grade, and the next probe to collect.
