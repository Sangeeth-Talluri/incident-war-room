# Native clients (mode: native)

`mode: native` calls each provider's own API directly — real request
construction, signing, pagination, retry/backoff on 429/5xx, error
normalization, and response normalization into
`{logs, metrics, deploys, traces}`. Stdlib only: no vendor SDK required.
RSA signing (GCP service-account JWT, OCI request signing) is implemented
over parsed PEM keys with stdlib big-int math and verified against OpenSSL.

Credentials are read at call time from environment / standard credential
files / workload identity. Secret values never go in config; validation
rejects them. Every client is read-only.

```yaml
integrators:
  preset: aws
  items:
    aws-cloudwatch-logs:
      mode: native
      region: us-east-1
      log_group: /aws/checkout-api
```

## AWS — SigV4

Clients: CloudWatch Logs `FilterLogEvents` (paginated), CloudWatch Metrics
`GetMetricData`, X-Ray `GetTraceSummaries` (paginated), ECS
`DescribeServices`, EKS `DescribeCluster`. JSON APIs signed with AWS
Signature Version 4.

Credentials: `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` /
`AWS_SESSION_TOKEN`, else `~/.aws/credentials` profile (`profile:` config or
`AWS_PROFILE`). Region: `region:` config or `AWS_REGION`. IMDS/container
credential fetching is not done implicitly; in ECS/EKS, inject credentials
via your platform or use the optional `boto3` extra in your own extension.

Least privilege (read-only): `logs:FilterLogEvents`,
`cloudwatch:GetMetricData`, `xray:GetTraceSummaries`,
`ecs:DescribeServices`, `eks:DescribeCluster`.

Config: `region`, `log_group`, `filter_pattern`, `metric_namespace`,
`metric_names`, `dimension_name`, `dimension_value`, `cluster`, `query`
(X-Ray filter expression).

## GCP — OAuth2

Clients: Cloud Logging `entries:list` (paginated), Cloud Monitoring
`timeSeries` (paginated), Cloud Trace `traces` (paginated), GKE cluster list.

Auth, in order: `WAR_ROOM_GCP_TOKEN` / `GOOGLE_OAUTH_ACCESS_TOKEN`;
service-account key file (`credentials_path:` or
`GOOGLE_APPLICATION_CREDENTIALS`) with RS256 JWT exchange at
`oauth2.googleapis.com/token`; GCE/GKE metadata server (workload identity).
Project: `project:` config or `GOOGLE_CLOUD_PROJECT`.

Least privilege: `roles/logging.viewer`, `roles/monitoring.viewer`,
`roles/cloudtrace.user`, `roles/container.viewer`.

## Azure — managed identity / client credentials

Clients: Log Analytics query (also `azure-monitor-logs`), Azure Monitor
metrics (nextLink pagination), Application Insights query, AKS cluster get.

Auth, in order: `WAR_ROOM_AZURE_TOKEN` / `AZURE_ACCESS_TOKEN`; client
credentials (`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, secret from env var named
by `client_secret_env`, default `AZURE_CLIENT_SECRET`); managed identity
(App Service `IDENTITY_ENDPOINT`, else IMDS). Scopes are per-API
(management / loganalytics / applicationinsights).

Config: `workspace_id`, `app_id`, `resource_id`, `subscription_id`,
`resource_group`, `cluster`, `metric_names`, `query` (KQL).

Least privilege: Log Analytics Reader, Monitoring Reader,
Azure Kubernetes Service Cluster User Role.

## Oracle OCI — request signing

Clients: Logging search, Monitoring `summarizeMetricsData`, APM traces,
OKE cluster list. Requests signed `rsa-sha256` per OCI HTTP signing spec,
including `x-content-sha256` on POST bodies.

Credentials: `OCI_TENANCY_OCID`, `OCI_USER_OCID`, `OCI_FINGERPRINT`,
`OCI_KEY_FILE`, `OCI_REGION`, else `~/.oci/config` profile.
Config: `compartment_id`, `apm_domain_id`, `metric_namespace`, `query`.

Least privilege: read `log-content`, `metrics`, `apm-traces`, `clusters`
in the compartment.

## Kubernetes — API server

Clients: pods (label selector), pod logs (error lines), metrics-server pod
metrics (optional, degrades if absent), Warning events. Continue-token
pagination.

Auth: `server:` config / `WAR_ROOM_K8S_SERVER` + `WAR_ROOM_K8S_TOKEN`;
in-cluster serviceaccount token + namespace files; kubeconfig
(`KUBECONFIG` or `~/.kube/config`) server/token. Config: `namespace`,
`pod_logs`.

Least privilege ClusterRole: get/list `pods`, `pods/log`, `events`,
`metrics.k8s.io/pods`.

## Generic observability — native HTTP query APIs

| Integrator | Native API | Auth env |
|---|---|---|
| prometheus | `/api/v1/query` PromQL | `WAR_ROOM_PROMETHEUS_TOKEN` |
| loki | `/loki/api/v1/query_range` LogQL | `WAR_ROOM_LOKI_TOKEN`, `tenant:` |
| tempo | `/api/search` TraceQL | `WAR_ROOM_TEMPO_TOKEN`, `tenant:` |
| jaeger | `/api/traces` | `WAR_ROOM_JAEGER_TOKEN` |
| grafana | `/api/annotations` | `WAR_ROOM_GRAFANA_TOKEN` |
| datadog | `/api/v1/query` metrics | `DD_API_KEY`, `DD_APP_KEY`, `site:` |
| new-relic | NerdGraph NRQL | `NEW_RELIC_API_KEY`, `account_id:` |
| splunk | `/services/search/jobs` oneshot | `SPLUNK_TOKEN`, `endpoint:` |

Endpoints: `endpoint:` config or `PROMETHEUS_URL` / `LOKI_URL` / `TEMPO_URL`
/ `JAEGER_URL` / `GRAFANA_URL` / `SPLUNK_URL` (localhost defaults for the
self-hosted ones).

## Still proxy/file by design

- `opentelemetry`: a collector exposes no query API; point `mode: http` at
  your trace backend (Tempo/Jaeger native clients above) or a proxy.
- `generic-http`: your internal JSON endpoint, `mode: http`.
- Datadog logs/APM, Splunk saved searches, Azure Monitor Logs beyond Log
  Analytics: use the native metrics/log clients above or `mode: http`.

## Optional SDK extras

Native clients need nothing extra. If you prefer vendor SDKs in your own
extensions: `pip install "incident-war-room[aws,gcp,azure,oci,kubernetes,crypto]"`.

## Verification status

Unit tests mock the HTTP transport and verify URL, headers, signature
shape, request body, pagination, retry, and response parsing for every
client (`tests/test_native.py`). RSA signatures are additionally verified
with OpenSSL. Live-cloud verification requires your credentials in your
environment; without them the clients are mock-verified, not live-verified.
