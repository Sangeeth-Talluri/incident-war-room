# Integrators: programmable, configurable, pick-and-choose

One declarative config selects the observability products you already run.
Pick a per-cloud **preset**, or choose integrators one by one. Every
integrator returns the same normalized shape
`{logs, metrics, deploys, traces}`; a dead integrator degrades the war
room, it never kills it. Credentials come from your environment / cloud
workload identity — config files only name env vars (`auth_env`), never
secret values (validation rejects secret-looking keys).

```bash
war-room integrators list                 # full catalog
war-room integrators list --cloud gcp
war-room integrators presets
war-room integrators example aws --output war-room.yaml
war-room integrators validate --config war-room.yaml
war-room integrators test --config war-room.yaml --service checkout-api
war-room integrators test --preset kubernetes   # mock health check
```

## Config shape

```yaml
integrators:
  preset: gcp                 # aws|gcp|azure|oracle|kubernetes|onprem|generic
  disable: [gcp-gke-events]   # subtract from the preset
  enable: [prometheus]        # add anything else
  items:                      # per-integrator overrides
    gcp-cloud-logging:
      mode: native            # native (provider API) | http (proxy) | file | mock
      project: my-project
      query: 'resource.labels.service_name="{service}" severity>=ERROR'
      timeout: 10
```

Placeholders: `{service} {namespace} {project} {region} {window_minutes}`.
`mode: native` calls each provider's own API directly (AWS SigV4, GCP
OAuth2, Azure managed identity, OCI request signing, Kubernetes API,
native Prometheus/Loki/Tempo/Jaeger/Grafana/Datadog/New Relic/Splunk query
APIs) — see [NATIVE-CLIENTS.md](NATIVE-CLIENTS.md) for auth setup and
least-privilege access per cloud. `mode: http` remains for an internal
proxy that returns JSON; `opentelemetry` and `generic-http` are proxy/file
only by design (a collector has no query API). Response normalization
tolerates each cloud's wrappers/field spellings, metric aliases, span
lists, and OTLP `resourceSpans`. Legacy `adapters:` config still works
and merges into the selection.

## Programmable SDK

```python
from incident_war_room import WarRoom, register_integrator

@register_integrator("my-cmdb", kind="context",
                     schema={"base_url": {"required": True, "type": "str"}})
def cmdb(service, trigger, config):
    return {"logs": [...], "metrics": {...}, "deploys": [...], "traces": [...]}

room = WarRoom()
room.add_integrator("aws-cloudwatch-logs", {"mode": "native", "region": "us-east-1"})
room.add_integrator("my-cmdb", {"base_url": "https://cmdb.internal"})
```

Custom integrators appear in the catalog, validate against their schema,
and health-check like built-ins.

## Tracing

Trace integrators (X-Ray, Cloud Trace, App Insights, OCI APM,
OpenTelemetry, Tempo, Jaeger, Datadog APM) feed the **tracing agent**:
error-trace rate, latency breakdown by service, dependency call graph
from parent/child spans. Trace findings corroborate log/metric findings
in correlation and count toward groundedness like any other evidence.

## Copy-paste starter config per cloud


### AWS (CloudWatch, X-Ray, ECS, EKS)

Read-only access to grant (least privilege):

- `aws-cloudwatch-logs` — Amazon CloudWatch Logs: error log lines per log group. Grant: logs:FilterLogEvents, logs:GetLogEvents (read-only).
- `aws-cloudwatch-metrics` — Amazon CloudWatch Metrics: 5xx, latency, CPU/mem, queue depth. Grant: cloudwatch:GetMetricData, cloudwatch:ListMetrics.
- `aws-xray` — AWS X-Ray: fault/throttle traces, segment latency. Grant: xray:GetTraceSummaries, xray:BatchGetTraces.
- `aws-ecs-events` — Amazon ECS: service deployment + task stop events. Grant: ecs:DescribeServices, ecs:ListTasks.
- `aws-eks-events` — Amazon EKS: rollout + pod events. Grant: eks:DescribeCluster + k8s get/list events,pods (read-only).

```yaml
# Incident War Room integrators: aws preset.
# mode: native calls the provider API directly (SigV4 / OAuth2 /
# managed identity / OCI signing / k8s API). Credentials come from
# env / workload identity / standard credential files; secret
# values never go in this file. See docs/NATIVE-CLIENTS.md.
integrators:
  preset: aws
  items:
    aws-cloudwatch-logs:
      mode: native
      # Amazon CloudWatch Logs: error log lines per log group
      # read-only access: logs:FilterLogEvents, logs:GetLogEvents (read-only)
    aws-cloudwatch-metrics:
      mode: native
      # Amazon CloudWatch Metrics: 5xx, latency, CPU/mem, queue depth
      # read-only access: cloudwatch:GetMetricData, cloudwatch:ListMetrics
    aws-xray:
      mode: native
      # AWS X-Ray: fault/throttle traces, segment latency
      # read-only access: xray:GetTraceSummaries, xray:BatchGetTraces
    aws-ecs-events:
      mode: native
      # Amazon ECS: service deployment + task stop events
      # read-only access: ecs:DescribeServices, ecs:ListTasks
    aws-eks-events:
      mode: native
      # Amazon EKS: rollout + pod events
      # read-only access: eks:DescribeCluster + k8s get/list events,pods (read-only)
```

### GCP (Cloud Logging, Cloud Monitoring, Cloud Trace, GKE)

Read-only access to grant (least privilege):

- `gcp-cloud-logging` — Google Cloud Logging: severity>=ERROR entries. Grant: roles/logging.viewer.
- `gcp-cloud-monitoring` — Google Cloud Monitoring: time series: request count/latency, CPU/mem. Grant: roles/monitoring.viewer.
- `gcp-cloud-trace` — Google Cloud Trace: trace spans, error traces, latency breakdown. Grant: roles/cloudtrace.user (read traces).
- `gcp-gke-events` — Google Kubernetes Engine: rollout + pod events. Grant: roles/container.viewer.

```yaml
# Incident War Room integrators: gcp preset.
# mode: native calls the provider API directly (SigV4 / OAuth2 /
# managed identity / OCI signing / k8s API). Credentials come from
# env / workload identity / standard credential files; secret
# values never go in this file. See docs/NATIVE-CLIENTS.md.
integrators:
  preset: gcp
  items:
    gcp-cloud-logging:
      mode: native
      # Google Cloud Logging: severity>=ERROR entries
      # read-only access: roles/logging.viewer
    gcp-cloud-monitoring:
      mode: native
      # Google Cloud Monitoring: time series: request count/latency, CPU/mem
      # read-only access: roles/monitoring.viewer
    gcp-cloud-trace:
      mode: native
      # Google Cloud Trace: trace spans, error traces, latency breakdown
      # read-only access: roles/cloudtrace.user (read traces)
    gcp-gke-events:
      mode: native
      # Google Kubernetes Engine: rollout + pod events
      # read-only access: roles/container.viewer
```

### Azure (Monitor, Log Analytics, Application Insights, AKS)

Read-only access to grant (least privilege):

- `azure-monitor-logs` — Azure Monitor Logs: platform + diagnostic logs. Grant: Log Analytics Reader.
- `azure-log-analytics` — Azure Log Analytics (KQL): KQL log queries over workspace. Grant: Log Analytics Reader.
- `azure-monitor-metrics` — Azure Monitor Metrics: platform metrics: 5xx, latency, CPU/mem. Grant: Monitoring Reader.
- `azure-app-insights` — Azure Application Insights: requests, dependencies, exceptions, traces. Grant: Log Analytics Reader / Application Insights Component Contributor (read).
- `azure-aks-events` — Azure Kubernetes Service: rollout + pod events. Grant: Azure Kubernetes Service Cluster User Role + k8s get/list (read-only).

```yaml
# Incident War Room integrators: azure preset.
# mode: native calls the provider API directly (SigV4 / OAuth2 /
# managed identity / OCI signing / k8s API). Credentials come from
# env / workload identity / standard credential files; secret
# values never go in this file. See docs/NATIVE-CLIENTS.md.
integrators:
  preset: azure
  items:
    azure-monitor-logs:
      mode: native
      # Azure Monitor Logs: platform + diagnostic logs
      # read-only access: Log Analytics Reader
    azure-log-analytics:
      mode: native
      # Azure Log Analytics (KQL): KQL log queries over workspace
      # read-only access: Log Analytics Reader
    azure-monitor-metrics:
      mode: native
      # Azure Monitor Metrics: platform metrics: 5xx, latency, CPU/mem
      # read-only access: Monitoring Reader
    azure-app-insights:
      mode: native
      # Azure Application Insights: requests, dependencies, exceptions, traces
      # read-only access: Log Analytics Reader / Application Insights Component Contributor (read)
    azure-aks-events:
      mode: native
      # Azure Kubernetes Service: rollout + pod events
      # read-only access: Azure Kubernetes Service Cluster User Role + k8s get/list (read-only)
```

### Oracle Cloud (OCI Logging, Monitoring, APM, OKE)

Read-only access to grant (least privilege):

- `oci-logging` — OCI Logging: log search results. Grant: allow group war-room to read log-content in compartment (read-only).
- `oci-monitoring` — OCI Monitoring: metric data points + alarms. Grant: allow group war-room to read metrics in compartment.
- `oci-apm` — OCI APM: trace spans, error traces, service topology. Grant: allow group war-room to read apm-traces in compartment.
- `oci-oke-events` — OCI Container Engine (OKE): rollout + pod events. Grant: allow group war-room to read clusters in compartment + k8s get/list.

```yaml
# Incident War Room integrators: oracle preset.
# mode: native calls the provider API directly (SigV4 / OAuth2 /
# managed identity / OCI signing / k8s API). Credentials come from
# env / workload identity / standard credential files; secret
# values never go in this file. See docs/NATIVE-CLIENTS.md.
integrators:
  preset: oracle
  items:
    oci-logging:
      mode: native
      # OCI Logging: log search results
      # read-only access: allow group war-room to read log-content in compartment (read-only)
    oci-monitoring:
      mode: native
      # OCI Monitoring: metric data points + alarms
      # read-only access: allow group war-room to read metrics in compartment
    oci-apm:
      mode: native
      # OCI APM: trace spans, error traces, service topology
      # read-only access: allow group war-room to read apm-traces in compartment
    oci-oke-events:
      mode: native
      # OCI Container Engine (OKE): rollout + pod events
      # read-only access: allow group war-room to read clusters in compartment + k8s get/list
```

### Kubernetes anywhere (API, Prometheus, Loki, OpenTelemetry, Grafana)

Read-only access to grant (least privilege):

- `kubernetes` — Kubernetes API: events, pod restarts, rollout history, node conditions. Grant: ClusterRole: get/list/watch events,pods,deployments,nodes (read-only).
- `kubernetes-events` — Kubernetes Events: Warning events: OOMKilled, CrashLoopBackOff, FailedScheduling. Grant: ClusterRole: get/list/watch events (read-only).
- `prometheus` — Prometheus: PromQL instant/range queries. Grant: read-only query API token.
- `loki` — Grafana Loki: LogQL log streams. Grant: read-only tenant token.
- `opentelemetry` — OpenTelemetry (OTLP): OTLP traces/metrics/logs from any collector. Grant: collector read endpoint token (read-only).
- `grafana` — Grafana: annotations, alert state, dashboard links. Grant: Viewer role / read-only service account.

```yaml
# Incident War Room integrators: kubernetes preset.
# mode: native calls the provider API directly (SigV4 / OAuth2 /
# managed identity / OCI signing / k8s API). Credentials come from
# env / workload identity / standard credential files; secret
# values never go in this file. See docs/NATIVE-CLIENTS.md.
integrators:
  preset: kubernetes
  items:
    kubernetes:
      mode: native
      # Kubernetes API: events, pod restarts, rollout history, node conditions
      # read-only access: ClusterRole: get/list/watch events,pods,deployments,nodes (read-only)
    kubernetes-events:
      mode: native
      # Kubernetes Events: Warning events: OOMKilled, CrashLoopBackOff, FailedScheduling
      # read-only access: ClusterRole: get/list/watch events (read-only)
    prometheus:
      mode: native
      # Prometheus: PromQL instant/range queries
      # read-only access: read-only query API token
    loki:
      mode: native
      # Grafana Loki: LogQL log streams
      # read-only access: read-only tenant token
    opentelemetry:
      mode: http
      endpoint: https://proxy.internal/opentelemetry/{service}
      auth_env: WAR_ROOM_OTEL_TOKEN
      # OpenTelemetry (OTLP): OTLP traces/metrics/logs from any collector
      # read-only access: collector read endpoint token (read-only)
    grafana:
      mode: native
      # Grafana: annotations, alert state, dashboard links
      # read-only access: Viewer role / read-only service account
```

### On-prem / self-hosted (Prometheus, Loki, Tempo, Grafana, Kubernetes)

Read-only access to grant (least privilege):

- `prometheus` — Prometheus: PromQL instant/range queries. Grant: read-only query API token.
- `loki` — Grafana Loki: LogQL log streams. Grant: read-only tenant token.
- `tempo` — Grafana Tempo: TraceQL trace search. Grant: read-only tenant token.
- `grafana` — Grafana: annotations, alert state, dashboard links. Grant: Viewer role / read-only service account.
- `kubernetes` — Kubernetes API: events, pod restarts, rollout history, node conditions. Grant: ClusterRole: get/list/watch events,pods,deployments,nodes (read-only).
- `opentelemetry` — OpenTelemetry (OTLP): OTLP traces/metrics/logs from any collector. Grant: collector read endpoint token (read-only).

```yaml
# Incident War Room integrators: onprem preset.
# mode: native calls the provider API directly (SigV4 / OAuth2 /
# managed identity / OCI signing / k8s API). Credentials come from
# env / workload identity / standard credential files; secret
# values never go in this file. See docs/NATIVE-CLIENTS.md.
integrators:
  preset: onprem
  items:
    prometheus:
      mode: native
      # Prometheus: PromQL instant/range queries
      # read-only access: read-only query API token
    loki:
      mode: native
      # Grafana Loki: LogQL log streams
      # read-only access: read-only tenant token
    tempo:
      mode: native
      # Grafana Tempo: TraceQL trace search
      # read-only access: read-only tenant token
    grafana:
      mode: native
      # Grafana: annotations, alert state, dashboard links
      # read-only access: Viewer role / read-only service account
    kubernetes:
      mode: native
      # Kubernetes API: events, pod restarts, rollout history, node conditions
      # read-only access: ClusterRole: get/list/watch events,pods,deployments,nodes (read-only)
    opentelemetry:
      mode: http
      endpoint: https://proxy.internal/opentelemetry/{service}
      auth_env: WAR_ROOM_OTEL_TOKEN
      # OpenTelemetry (OTLP): OTLP traces/metrics/logs from any collector
      # read-only access: collector read endpoint token (read-only)
```

## Full catalog

| Integrator | Cloud | Kind | Product | Provides |
|---|---|---|---|---|

| `aws-cloudwatch-logs` | aws | logs | Amazon CloudWatch Logs | error log lines per log group |
| `aws-cloudwatch-metrics` | aws | metrics | Amazon CloudWatch Metrics | 5xx, latency, CPU/mem, queue depth |
| `aws-ecs-events` | aws | deploys | Amazon ECS | service deployment + task stop events |
| `aws-eks-events` | aws | deploys | Amazon EKS | rollout + pod events |
| `aws-xray` | aws | traces | AWS X-Ray | fault/throttle traces, segment latency |
| `azure-aks-events` | azure | deploys | Azure Kubernetes Service | rollout + pod events |
| `azure-app-insights` | azure | traces | Azure Application Insights | requests, dependencies, exceptions, traces |
| `azure-log-analytics` | azure | logs | Azure Log Analytics (KQL) | KQL log queries over workspace |
| `azure-monitor-logs` | azure | logs | Azure Monitor Logs | platform + diagnostic logs |
| `azure-monitor-metrics` | azure | metrics | Azure Monitor Metrics | platform metrics: 5xx, latency, CPU/mem |
| `datadog` | generic | metrics | Datadog | metrics, logs, monitors, APM traces |
| `gcp-cloud-logging` | gcp | logs | Google Cloud Logging | severity>=ERROR entries |
| `gcp-cloud-monitoring` | gcp | metrics | Google Cloud Monitoring | time series: request count/latency, CPU/mem |
| `gcp-cloud-trace` | gcp | traces | Google Cloud Trace | trace spans, error traces, latency breakdown |
| `gcp-gke-events` | gcp | deploys | Google Kubernetes Engine | rollout + pod events |
| `generic-http` | generic | context | Generic HTTP JSON | any internal JSON telemetry endpoint |
| `grafana` | generic | context | Grafana | annotations, alert state, dashboard links |
| `jaeger` | generic | traces | Jaeger | trace search by service/tag/error |
| `kubernetes` | kubernetes | context | Kubernetes API | events, pod restarts, rollout history, node conditions |
| `kubernetes-events` | kubernetes | deploys | Kubernetes Events | Warning events: OOMKilled, CrashLoopBackOff, FailedScheduling |
| `loki` | generic | logs | Grafana Loki | LogQL log streams |
| `new-relic` | generic | metrics | New Relic | NRQL metrics/logs/traces |
| `oci-apm` | oracle | traces | OCI APM | trace spans, error traces, service topology |
| `oci-logging` | oracle | logs | OCI Logging | log search results |
| `oci-monitoring` | oracle | metrics | OCI Monitoring | metric data points + alarms |
| `oci-oke-events` | oracle | deploys | OCI Container Engine (OKE) | rollout + pod events |
| `opentelemetry` | generic | traces | OpenTelemetry (OTLP) | OTLP traces/metrics/logs from any collector |
| `prometheus` | generic | metrics | Prometheus | PromQL instant/range queries |
| `splunk` | generic | logs | Splunk | SPL log search results |
| `tempo` | generic | traces | Grafana Tempo | TraceQL trace search |

Health checks (`integrators test`) build each selected integrator and run
one fetch for a service, reporting status, latency, and
logs/metrics/deploys/traces counts. Run it in CI with mock/file mode, and
against staging with native mode before trusting it in an incident.

