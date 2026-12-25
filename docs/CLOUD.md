# Run it in any environment

The platform is cloud-agnostic: one normalized telemetry shape
`{logs, metrics, deploys}`, adapters per backend, config via YAML/JSON +
environment, stdlib-only runtime. Same image on AWS, GCP, Azure, Oracle
Cloud, Kubernetes anywhere, or a laptop.

| Environment | Logs | Metrics | Deploys/events |
|---|---|---|---|
| AWS | aws-cloudwatch-logs | aws-cloudwatch-metrics, aws-xray | aws-ecs-events |
| GCP | gcp-cloud-logging | gcp-cloud-monitoring | gcp-gke-events |
| Azure | azure-monitor-logs | azure-monitor-metrics | azure-aks-events |
| Oracle | oci-logging | oci-monitoring | oci-oke-events |
| Kubernetes / on-prem | loki | prometheus | kubernetes |
| Generic | generic-http | datadog, grafana | generic-http |

Adapter modes: `mock` (demo/tests), `file` (JSON on disk), `http` (real REST
call; URL may contain `{service}`; auth header value read from the env var
named by `auth_env` at call time). Point `http` adapters at your cloud APIs
directly or at a small internal proxy that holds cloud credentials (IAM role,
workload identity, managed identity, instance principal) — credentials never
live in this repo or its config files. Response normalization tolerates each
cloud's wrapper/field spellings and metric aliases.

List the catalog: `war-room adapters`
