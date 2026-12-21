# Runtime configuration

Start with the [installation guide](deploy.md). Most installations need only the generated credentials, a public URL and one source of traffic. These are the defaults in the binaries. Service templates supply their own paths and listener addresses. Restart the affected process after changes.

| Environment | Where to set values |
| --- | --- |
| Linux units | `/etc/oddleaf/engine.env` and `/etc/oddleaf/collector.env`, one assignment per line |
| Compose | `deploy/private/engine.env` and `deploy/private/collector.env`. Explicit entries in [compose.yaml](../deploy/compose.yaml) take precedence |
| Kubernetes | `oddleaf-engine` and `oddleaf-collector` Secrets, one key per variable. Explicit pod env entries win |
| Helm | Same Secrets plus [chart values](helm.md#values). Omit secrets from Helm values |

**Secrets** include every password, setup code, bearer token, client secret, salt, signing key and credential-bearing URL. Credential reuse can prevent startup. Check the [upgrade guide](authentication.md#upgrade-an-existing-engine). Generate independent values with `openssl rand -hex 32`. Keep actual credentials out of Git and logs. When rotating an ingest token update the sender and receiver together. Rotating a salt breaks continuity with prior identifiers.

## Operator access

| Variable | Default | Values and effect |
| --- | --- | --- |
| `ODDLEAF_AUTH_MODE` | `dashboard`, or `local` when an operator token is present | `dashboard` for native password and OIDC, `local` for token-only API access, `proxy` or `oidc` for a trusted auth gateway, `dev-local` for an isolated demo |
| `ODDLEAF_PUBLIC_URL` | `http://127.0.0.1:8000` | Exact external HTTPS origin. HTTP only for localhost or loopback. Do not include the base path |
| `ODDLEAF_SETUP_CODE` | unset | Random one-time code, 32–512 characters. Only usable before the first local account exists |
| `ODDLEAF_PASSWORD_LOGIN` | `true` | `false` requires native OIDC and disables local sign-in and setup |
| `ODDLEAF_HTTP_BASIC` | `false` | `true` enables HTTP Basic for API clients using local accounts in dashboard mode |
| `ODDLEAF_SESSION_IDLE_SECONDS` | `1800` | Integer, at least 60 and no greater than the absolute lifetime |
| `ODDLEAF_SESSION_MAX_SECONDS` | `28800` | Integer up to 86400. OIDC sessions are capped at ID token expiry |
| `ODDLEAF_ADMIN_TOKEN` | unset | Operator bearer with administrative access |
| `ODDLEAF_RESPONDER_TOKEN` | unset | Operator bearer that can review alerts |
| `ODDLEAF_VIEWER_TOKEN` | unset | Operator bearer for investigations |
| `ODDLEAF_TRUSTED_PROXY_CIDRS` | empty | Comma-separated immediate proxy addresses or CIDRs in header-based modes. Empty refuses proxy identities |
| `ODDLEAF_TENANT_SCOPE` | unset | Comma-separated tenant IDs for scope-aware queries. Do not use this as an isolation boundary for the entire console |
| `ODDLEAF_MCP_OPERATOR` | `mcp-stdio-viewer` | Operator attribution for the stdio MCP viewer |
| `ODDLEAF_ALLOW_DOCKER_LOCAL_DEV` | `false` | Dev mode only. Allow Docker bridge peers to act as local admins |
| `ODDLEAF_ALLOW_REMOTE_DEV_LOCAL` | `false` | Dev mode only. Allows remote automatic admin access. Leave off |
| `ODDLEAF_SANDBOX` | unset | `1` allows the fictional demo script in the dev-local sandbox |

## Native single sign-on

Use `ODDLEAF_AUTH_MODE=dashboard`. Setting the issuer enables discovery. [Sign-in guide and Keycloak walkthrough](authentication.md#single-sign-on-with-keycloak-or-another-oidc-provider).

| Variable | Default | Values and effect |
| --- | --- | --- |
| `ODDLEAF_OIDC_ISSUER` | unset | Exact HTTPS issuer including realm path |
| `ODDLEAF_OIDC_CLIENT_ID` | unset | Required confidential console client ID |
| `ODDLEAF_OIDC_CLIENT_SECRET` | unset | Required secret for client authentication |
| `ODDLEAF_OIDC_GROUP_CLAIM` | `groups` | Top-level ID token claim containing a list of strings |
| `ODDLEAF_OIDC_GROUPS` | unset | Required JSON object mapping exact group names to `viewer`, `responder` or `admin` |
| `ODDLEAF_OIDC_CA_FILE` | system roots | Optional PEM trust bundle inside the engine. Include all required CAs for discovery, tokens and signing keys |

## Engine, data and alerts

| Variable | Default | Values and effect |
| --- | --- | --- |
| `ODDLEAF_ENGINE_HOST` | `127.0.0.1` | Address for the `oddleaf-engine` command. Image uses an explicit Uvicorn bind on all container interfaces |
| `ODDLEAF_ENGINE_PORT` | `8000` | TCP port for the native command. Container listens on 8000 |
| `ODDLEAF_CONSOLE_DIST` | auto-detect | Built console directory containing `index.html`. Image uses `/app/console_dist` |
| `ODDLEAF_BASE_PATH` | empty | Optional URL prefix such as `/oddleaf`. Strip prefix at the proxy, serve the console at the trailing slash and include the prefix in the OIDC redirect URI |
| `ODDLEAF_LOG_LEVEL` | `INFO` | Engine logging level, e.g. `WARNING` or `ERROR` |
| `ODDLEAF_INGEST_TOKEN` | unset | Bearer accepted from a traffic-only collector. Registered identity collectors use separate scoped credentials |
| `ODDLEAF_DB_PATH` | `~/.local/share/oddleaf/state.db` | Persistent SQLite file for accounts, settings, delivery and audit. Docker uses `/data/oddleaf_state.db` |
| `ODDLEAF_STATE_DB` | unset | Compatibility alias for the database path. Set only one |
| `ODDLEAF_DATA_DIR` | unset | Without an explicit path, use `oddleaf.db` in this directory |
| `ODDLEAF_POLICY_PATH` | unset | Policy file. See [policy settings](#policy-file) |
| `ODDLEAF_PRIORS_PATH` | unset | Initial detector priors file when policy omits one |
| `ODDLEAF_PRIORS_CHECKPOINT_PATH` | unset | File for periodic and shutdown checkpointing. Use a writable persistent path |
| `ODDLEAF_PRIORS_CHECKPOINT_INTERVAL_S` | `300` | Seconds between saves, minimum 0.5 |
| `ODDLEAF_TRACE_MODE` | `local_archive` | `local_archive` writes local history, `recent_only` uses memory, `external_readonly` does not write an archive |
| `ODDLEAF_TRACE_DIR` | `trace_archive` beside DB | Writable archive directory for local storage |
| `ODDLEAF_TRACE_RETENTION_DAYS` | `30` | Positive integer days, subject to the size budget |
| `ODDLEAF_TRACE_MAX_BYTES` | `536870912` | Archive budget in bytes, independent of alerts and state DB |
| `ODDLEAF_TRACE_HMAC_KEY` | ephemeral | Persistent secret for stable trace identifiers |
| `ODDLEAF_ALERT_LOG_PATH` | `/data/alerts.ndjson` | Writable file for alert history. Set an explicit path on native hosts |
| `ODDLEAF_ALERT_STDOUT` | `true` | Set `false` to omit alert records from process output |
| `ODDLEAF_WEBHOOK_URLS` | empty | Comma-separated legacy webhook destinations. Prefer **Delivery** for explicit routing and receipts |

## Collector

The Go collector reads the following environment variables. An explicitly supplied matching CLI flag wins. Run `oddleaf-collector --help` for listener flags and `oddleaf-collector ingest-log --help` for one-shot file arguments. Local files and TLS paths must be available inside the process or container.

| Variable | Default | Values and effect |
| --- | --- | --- |
| `ODDLEAF_MODE` | `envoy-als` | Passive `envoy-als`, inline `proxy`, or `ingest-log` for offline import |
| `ODDLEAF_ENGINE_URL` | `http://oddleaf-engine:8000/v1/ingest` | Complete batch ingest URL. Use TLS across hosts |
| `ODDLEAF_COLLECTOR_TOKEN` | unset | Match the engine's ingest token or use a registered collector token |
| `ODDLEAF_COLLECTOR_TOKEN_FILE` | unset | File containing the bearer secret. Configure only one token source |
| `ODDLEAF_COLLECTOR_ID` | unset | Registered collector ID for scoped identity evidence |
| `ODDLEAF_HASH_SALT` | ephemeral | Stable random secret. Required with identity configuration |
| `ODDLEAF_GRPC_ADDR` | `127.0.0.1:9090` | Host and port for the Envoy ALS gRPC receiver |
| `ODDLEAF_GRPC_TLS_CERT`, `ODDLEAF_GRPC_TLS_KEY` | unset | Server certificate chain and private key PEM paths, set together |
| `ODDLEAF_GRPC_CLIENT_CA` | unset | Trusted client CA PEM file for mutual TLS |
| `ODDLEAF_ADMIN_ADDR` | `127.0.0.1:9091` | Private health and metrics HTTP listener |
| `ODDLEAF_PROXY_ADDR` | `127.0.0.1:8080` | Optional reverse proxy listener. This mode places the collector in the request path |
| `ODDLEAF_UPSTREAM_URL` | unset | Upstream origin required in proxy mode |
| `ODDLEAF_SERVICE_NAME` | unset | Fallback service name. Offline import defaults to `offline-app` |
| `ODDLEAF_SOURCE_ID` | unset | Stable proxy source ID for recorded telemetry |
| `ODDLEAF_TRUSTED_PROXIES` | empty | Comma-separated peer IPs or CIDRs trusted for forwarded client IP resolution |
| `ODDLEAF_BUFFER_SIZE` | `4096` | Positive count of queued events |
| `ODDLEAF_BATCH_SIZE` | `100` | Positive events per ingest batch |
| `ODDLEAF_FLUSH_INTERVAL_MS` | `100` | Positive milliseconds between flushes |
| `ODDLEAF_ADAPTIVE_SLOT_THRESHOLD` | `16` | Distinct literals before promoting a variable path slot |
| `ODDLEAF_JWT_PROJECTION` | `false` | Legacy unsigned diagnostic. Leave off. It cannot establish trusted identity |
| `ODDLEAF_IDENTITY_CONFIG` | unset | [IdentitySource file](#identity-source-file) in YAML or JSON |
| `ODDLEAF_IDENTITY_INPUT` | unset | Input name that must match `spec.input` |
| `ODDLEAF_IDENTITY_STATE_DIR` | `.oddleaf-identity-state` | Identity CLI working state directory |
| `ODDLEAF_ASSERTION_ADDR` | unset | Address for side-channel assertion HTTP over mTLS |
| `ODDLEAF_ASSERTION_TLS_CERT`, `ODDLEAF_ASSERTION_TLS_KEY` | unset | Assertion server certificate and private key PEM files |
| `ODDLEAF_ASSERTION_CLIENT_CA` | unset | Client CA bundle for the assertion server |
| `ODDLEAF_ASSERTION_UDS` | unset | Permission-restricted Unix socket for local assertions |
| `ODDLEAF_ASSERTION_UDS_PEER_REF` | unset | Pinned peer reference for the Unix socket listener |
| `ODDLEAF_ASSERTION_STATE_PATH` | automatic temporary file | Consumed assertion journal. Use a private persistent path for side-channel deployments |

The Compose host settings `ODDLEAF_HOST_PORT` and `ODDLEAF_ALS_PORT` default to 8000 and 9090. Chart settings are listed in [Helm values](helm.md#values).

## Policy file

Start from [oddleaf.yaml.example](../oddleaf.yaml.example). The built-in parser handles flat YAML lists. Use JSON for nested objects such as calibration and staff rules. Verify the effective values at `GET /v1/policy/rbac` after restarting. Saved console overrides can change them.

| Key | Default and allowed values |
| --- | --- |
| `mode` | `observe` or `active`. Always set this explicitly. An enabled identity rule can select active mode when omitted |
| `trusted_cidrs`, `known_nat_ips` | Empty lists of trusted networks and known shared addresses |
| `staff_roles` | Empty list of role names. Use scoped rules for verified staff |
| `sensitive_routes` | Empty list of route patterns |
| `connector_allowed_cidrs` | Empty list of explicitly authorized private destination networks. Prefer a dedicated host address |
| `identity_staff_rules` | Empty list. Each rule names `id`, `name`, `source_id`, `service`, `namespace` and `role`. Defaults are `enabled=false`, `require_auth_confirmed=true`, and `allowed_context=familiar_client`. Other contexts are `office_only` and `any_authenticated` |
| `calibration.target_fpr_alpha` | 0.0005, constrained to 0.000001–0.05. This tunes the engine. Measure real false positives separately |
| `calibration.min_emit_bits` | 5.8, constrained to 4.5–8 |
| `calibration.max_emit_bits` | 9, constrained to the minimum through 12 |
| `calibration.base_emit_bits` | 6.5, bounded by the minimum and maximum |
| `calibration.enable_canary_lock` | `true` or `false`, default true |
| `calibration.priors_path` | Optional path to initial priors |

## Identity source file

Use [the collector walkthrough](keycloak.md) for application traffic. A file can contain multiple YAML documents, or `kind: IdentitySourceList` with an `items` array. Always validate using `oddleaf-collector identity validate --file SOURCE.yaml`. The following names are case-sensitive.

| Key | Value |
| --- | --- |
| `apiVersion`, `kind` | `oddleaf.io/v1alpha1` and `IdentitySource` |
| `metadata.name`, `metadata.revision`, `metadata.trustDomain` | Name with 1–64 letters, digits, dots, hyphens or underscores. Nonnegative revision defaults to 0. Domain defaults to `default` |
| `spec.services`, `spec.input`, `spec.mode` | Nonempty service list, named input, and `observe` (default), `active` or `disabled` |
| `spec.verifier.type` | `oidc_jwt`, `gateway_context` or `app_middleware` |
| `spec.mapping.subject`, `spec.mapping.namespace` | Subject JSON Pointer defaults to `/sub`. Stable namespace is required for gateway and application identities |
| `spec.mapping.principalKind` | `auto`, `human`, `workload` or `unknown` |
| `spec.mapping.delegatedActor`, `clientId`, `sessionId` | Optional JSON Pointers under mapping for delegation, client and session |
| `spec.mapping.activeTenant`, `resourceTenant`, `memberships` | Optional pointers to the selected tenant, resource owner and memberships |
| `spec.mapping.roles` | List of `namespace`, `pointer`, `allow` (input-to-role map) and optional `maxAge` duration. Default freshness is five minutes for OIDC or the gateway assertion lifetime |

**OIDC verifier keys** below belong under `spec.verifier`.

| Key | Value |
| --- | --- |
| `profile` | `rfc9068_v1` or `keycloak_access_v1` |
| `issuer`, `audiences` | Exact HTTPS issuer and nonempty list of accepted API audiences |
| `algorithms` | Explicit list. RS, PS and ES support 256, 384 and 512 variants. EdDSA is also supported |
| `jwksURI`, `allowedJWKSOrigins` | Optional pinned HTTPS JWKS URI and allowed origins. Defaults to issuer origin |
| `staticJWKS`, `staticJWKSPath` | Optional static public key set as a JSON string or file |
| `caBundlePath`, `caBundlePEM` | Optional custom trust bundle path or PEM text |
| `allowPrivateEndpoints` | Default false. Enable only for a trusted internal issuer |
| `clockSkew`, `jwksRefreshInterval`, `jwksTrustCutoff` | Defaults `30s` (max `5m`), `5m` and `15m` respectively |
| `confirmAuthentication` | Boolean, default false. Configure only where verified evidence can confirm application authentication |

**Gateway and application verifier keys** also belong under `spec.verifier`.

| Key | Value |
| --- | --- |
| `peerRef`, `binding` | Required trusted peer name and `same_record` (default) or `side_channel` |
| `maxAge`, `maxPendingAssertions` | Default `60s` (maximum `24h`) and 4096 pending items |
| `requirePositiveAuth` | Require a positive authentication decision. Keep enabled for verified accounts |
| `allowedFields`, `clientHeaderDenyList` | Optional lists of permitted context fields and extra denied client-controlled header names |
