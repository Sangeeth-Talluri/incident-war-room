# Deployment

## Docker
```bash
docker build -t incident-war-room:1.0.0 .
docker compose up -d
curl localhost:8080/health
curl -X POST localhost:8080/webhook/pagerduty -d @examples/pagerduty-webhook.json
```

## Kubernetes
```bash
kubectl create secret generic war-room-secrets \
  --from-literal=tokens-json='{"op-token":"operator","ap-token":"approver"}'
kubectl apply -f deploy/k8s/deployment.yaml
```
Or Helm: `helm install war-room deploy/helm/incident-war-room`

## Configuration
`examples/war-room.yaml` (or JSON) + env overrides: `WAR_ROOM_CONFIG`,
`WAR_ROOM_PORT`, `WAR_ROOM_AUDIT_PATH`, `WAR_ROOM_GRAPH_PATH`,
`WAR_ROOM_TOKENS_JSON`, `WAR_ROOM_LLM_BASE_URL/MODEL/API_KEY`.

## Endpoints
`GET /health` roster+liveness · `GET /ready` readiness · `GET /metrics`
Prometheus text · `POST /webhook/{pagerduty,generic,slack,teams}` trigger.
Idempotency-Key header (or incident id) dedupes webhook retries; per-IP
rate limiting and body caps are on by default.
