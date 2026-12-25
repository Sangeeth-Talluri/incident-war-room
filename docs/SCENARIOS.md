# Scenario API + Alarm Simulator

Test the war room against real-world failures before production does.
A scenario is a deterministic fixture: telemetry (logs/metrics/deploys),
a knowledge graph, and the expected graded root cause. Running one fires a
simulated alarm through the full 12-agent pipeline and grades the result:
root-cause family, groundedness band, abstention, suggested action.
Containment stays approval-gated; nothing executes.

## Built-in library

| id | failure |
|---|---|
| `bad-deploy` | deploy 9 min before error spike → rollback |
| `db-pool-exhaustion` | connection pool saturated, no deploy |
| `downstream-outage` | dependency unreachable (refused/timeouts) |
| `config-change` | config push breaks auth |
| `traffic-spike` | 3.4x traffic, CPU/queue/throttling |
| `memory-leak-oom` | heap growth → OOMKill crash loop |
| `certificate-expiry` | expired TLS certificate on a dependency |
| `queue-backlog` | consumer lag, queue depth growing |
| `az-failure` | availability zone impaired, nodes NotReady |
| `noisy-neighbor` | shared-node CPU/memory contention |
| `thin-evidence` | one vague error, healthy metrics → must abstain |

## CLI

```bash
python3 -m incident_war_room.cli scenarios list
python3 -m incident_war_room.cli scenarios run bad-deploy
python3 -m incident_war_room.cli scenarios run-all        # pass/fail gate for CI
python3 -m incident_war_room.cli alarm test --scenario az-failure --source slack
python3 -m incident_war_room.cli alarm replay --source pagerduty \
    --file examples/pagerduty-webhook.json --telemetry examples/telemetry.json
```

`run` / `run-all` exit non-zero on any failed expectation — use `run-all`
as a regression gate when changing agents, thresholds, or groundedness.

## HTTP API

```bash
python3 -m incident_war_room.cli serve --port 8080

curl localhost:8080/api/scenarios
curl localhost:8080/api/scenarios/bad-deploy
curl -X POST localhost:8080/api/scenarios/bad-deploy/run \
     -d '{"source":"pagerduty"}'
curl -X POST localhost:8080/api/alarms/test \
     -d '{"scenario_id":"certificate-expiry","source":"teams"}'
curl -X POST localhost:8080/api/alarms/replay -d '{
  "source":"generic",
  "payload":{"incident_id":"r1","service":"checkout-api","title":"replay"},
  "telemetry":{"logs":["ERROR timeout calling payments-db"],
               "metrics":{"error_rate":0.3}},
  "expected":{"root_cause_contains":["downstream"],"min_groundedness":55}}'
curl localhost:8080/api/alarms/history
```

Sources: `pagerduty`, `generic`, `slack`, `teams` — the simulator generates
a realistic payload per source, so parser + pipeline are tested end to end.
Read endpoints need the `read` permission, runs/creates need `trigger`
(when RBAC tokens are configured). Metrics: `war_room_scenarios_run_total`,
`war_room_scenario_pass_total`, `war_room_scenario_fail_total`,
`war_room_alarms_tested_total`.

## Custom scenarios

Register your own failure modes at runtime (in-memory registry):

```bash
curl -X POST localhost:8080/api/scenarios -d '{
  "id":"custom-oom","title":"Custom OOM","service":"api",
  "telemetry":{"logs":["ERROR out of memory OOMKilled","ERROR panic fatal crash"],
               "metrics":{"memory_percent":99,"error_rate":0.2},
               "deploys":[]},
  "expected":{"root_cause_contains":["resource"],"min_groundedness":55,
              "abstain":false,"suggested_action":"propose_restart_or_scale"}}'
curl -X POST localhost:8080/api/scenarios/custom-oom/run -d '{}'
```

`expected` fields (all optional): `root_cause_contains` (any substring,
case-insensitive), `min_groundedness`, `max_groundedness`, `abstain`,
`suggested_action`. A `graph` may be supplied; otherwise a minimal graph
for the service is generated. Duplicate ids are rejected unless
`"replace": true`.

In code:

```python
from incident_war_room import ScenarioRegistry, run_scenario, run_alarm_test
registry = ScenarioRegistry()
out = run_scenario(registry.get("bad-deploy"), source="pagerduty")
print(out["evaluation"]["pass"], out["evaluation"]["root_cause"])
```
