# Run Oddleaf safely

For a new installation start with the [platform guides](deploy.md), [operator sign-in](authentication.md) and [configuration reference](configuration.md).

## Local demo

The Compose stack is for a single developer on a trusted machine. It grants local access without a login and permits traffic from the Docker network. Anyone with equivalent access can inspect or reset demo state. Keep real traffic and credentials out of it.

| Loopback port | What to check |
| --- | --- |
| 8000 | Console, engine API and `GET /healthz` |
| 8080 | Synthetic invoice endpoint served by Envoy |
| 9091 | Collector health and `GET /metrics` |
| 8099 | Local webhook receiver and `GET /webhooks` |

If a port is busy, edit only the host side of the mapping in [Compose](../sandbox/docker-compose.yml). If you change 8000, use the new port in the link printed by `make demo`. If you change 8080, update the URL in `make demo-traffic` too.

**Investigate an account.** Run `make demo` after `make up`. It registers a synthetic application collector, sends 42 events to `POST /v1/ingest` and checks the local inbox for webhook receipts. Oddleaf runs its usual detection rules. Names in this example come from a fictional directory bundled only in the sandbox console. Running the command again reopens the case while the evidence remains in memory.

**Compare proxy traffic.** With curl installed, run `make demo-traffic` to send eight requests through Envoy. This separate example has no verified account or invoice owner. The metrics on port 9091 cover the proxy collector, so the first example won’t increase them.

**No proxy requests?** Run `docker compose -f sandbox/docker-compose.yml ps`. Then check `curl -fsS http://127.0.0.1:9091/metrics`. If `received` rises but `emitted` stays flat, inspect the engine URL and credentials. Check `dropped` and `engine_errors` before trusting a quiet console.

## Move to an isolated staging service

Deploy the engine and collector separately from the demo. Start with one service and an internal destination. Restrict network access before attaching any real data.

1. **Protect the engine.** Run one worker. Use TLS and a private network. Set `ODDLEAF_AUTH_MODE=dashboard` for browser sign-in or `local` for bearer-only access. Browser users do not need static tokens. For automation, configure a dedicated bearer token for the least privileged role that can perform the job. Leave both remote development overrides unset.
2. **Separate ingestion from administration.** For traffic-only ingestion, set `ODDLEAF_INGEST_TOKEN` on the engine and supply that value to the collector using `--collector-token-file`. For verified identity, [register a scoped collector](keycloak.md) with its own token and ID. Keep operator tokens out of collectors.
3. **Give identifiers continuity.** Generate independent random secrets for `ODDLEAF_HASH_SALT` on the collector and `ODDLEAF_TRACE_HMAC_KEY` on the engine. Keep them in a secret store. Identity sources require the collector salt. Without persistent keys, identifiers can change on restart.
4. **Protect storage.** Mount an owner-only volume for `ODDLEAF_DB_PATH` and `ODDLEAF_TRACE_DIR`. The database can contain webhook secrets. Encrypt storage and backups. Set `ODDLEAF_TRACE_MODE=recent_only` if you only need the in-memory trace buffer. Alert logs and configuration have separate lifetimes.
5. **Check what survives a restart.** Use `ODDLEAF_PRIORS_CHECKPOINT_PATH` for persisted calibration priors. A checkpoint does not preserve every live detector window. Verify coverage after each rollout.

For an existing sign-in gateway, use delegated authentication. In `proxy` or `oidc` mode, restrict `ODDLEAF_TRUSTED_PROXY_CIDRS` to the immediate proxy. Strip incoming user, group and tenant headers before setting verified values. Keep the engine unreachable from other clients. The operator sign-in path is separate from [API user identity](identity.md).

## Describe expected behavior

Copy [the example policy](../oddleaf.yaml.example), replace the example addresses and set `ODDLEAF_POLICY_PATH` on the engine. Start in observe mode. Check the expected networks and sensitive routes in Settings.

## Delivery

Start with **Delivery → Destinations**. Use an internal receiver you control and send a test notification. Check what the receiver actually got. Add a rule for one service, then inspect **History** for delivery attempts.

Keep tenant-specific destinations scoped to their authorized tenants. The operator’s active tenant and the owner of an affected resource can differ. Keep alerts internal whenever ownership is uncertain.

The optional `ODDLEAF_WEBHOOK_URLS` setting sends a separate best-effort copy of alerts. Leave it unset for tenant-aware routing. Use the console’s scoped destinations and rules instead.

## Stop observation

Remove the gateway’s telemetry export first. Leave existing authentication and authorization in place. If you deployed the optional reverse proxy, restore direct upstream routing before stopping the collector. Revoke collector tokens and follow your data retention policy for archives and backups.
