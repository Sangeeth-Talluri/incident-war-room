# Changelog

## 0.2.0
- Knowledge graph: services, dependencies, infra, owners, runbooks, SLOs,
  recent deploys, blast-radius traversal, owners-to-page.
- Trigger parsers: PagerDuty, generic webhook, Slack, Teams.
- Connector framework with file/mock implementations shaped like Prometheus,
  Loki, Datadog, Grafana, CloudWatch, GitHub deploys; dead connectors degrade.
- Full pipeline: trigger -> context -> parallel specialists -> commander ->
  evidence timeline -> human gate -> dry-run -> hash-chained audit.
- Python SDK (`WarRoom`, `@analyzer`) and stdlib webhook server.
- CLI: `demo`, `trigger`, `blast`, `serve` alongside `analyze`, `audit-verify`.

## 0.1.0
- Parallel log/metrics/deploy analyzers, commander ranking, human gate, audit.
