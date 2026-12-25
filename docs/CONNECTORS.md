# Connectors & triggers

Triggers (webhook in): PagerDuty, generic JSON, Slack, Teams. The same
generic shape works for Opsgenie, Splunk On-Call, xMatters, Grafana Alerting,
Alertmanager, and Datadog monitors — map their payload to
`{incident_id, title, service, severity}` or write a 10-line parser.

Telemetry connectors (context out): implement `fetch(service, trigger) -> dict`
returning any of `{logs: [...], metrics: {...}, deploys: [...]}`.
Ships with file + mock implementations shaped like Prometheus, Loki, Datadog,
Grafana, CloudWatch, and GitHub deploy feeds. Real deployments swap `fetch()`
for an authenticated API call; credentials come from your environment.

Run the webhook server (stdlib only):

```bash
python3 -m incident_war_room.cli serve --port 8080 --graph examples/graph.json
curl -X POST localhost:8080/webhook/pagerduty -d @examples/pagerduty-webhook.json
```
