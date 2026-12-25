# Security model

- **Nothing executes by itself.** Containment options are proposals behind a
  human approval gate; approved actions dry-run by default. Wiring a real
  executor is your explicit deployment decision.
- **RBAC:** bearer tokens map to roles (viewer/operator/approver/admin) with
  read/trigger/approve/admin permissions. No tokens configured = local dev
  mode only; configure `WAR_ROOM_TOKENS_JSON` from your secret manager in
  production. Terminate TLS at your ingress/load balancer.
- **Secrets:** never in repo or config files. Config names env vars
  (`auth_env`); values come from your secret manager / cloud identity.
- **Audit:** every run and gate decision is appended to a hash-chained log;
  any edit breaks verification (`war-room audit-verify audit.jsonl`).
- **Abuse controls:** per-IP rate limiting, body size cap, idempotency keys,
  structured JSON logs without payload secrets.
- **LLM (optional):** per-agent enrichment only; deterministic logic decides
  findings, ranking, and gating. Model failure falls back silently.
- **Container:** non-root user, healthcheck, resource limits in manifests.
