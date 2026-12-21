# Connect an existing gateway

Keep authentication where it already happens. Decide which component can attest to the result and send only the facts needed for investigation.

| Your boundary | Example | What you must supply |
| --- | --- | --- |
| Envoy | [JWT metadata over ALS](envoy/envoy-jwt-metadata.yaml) | Your issuer, upstream cluster and mTLS credentials |
| NGINX | [auth_request](nginx/nginx-auth-request.conf) | A trusted auth service and local forwarding adapter |
| Traefik | [ForwardAuth](traefik/traefik-forwardauth.yaml) | Header stripping and authenticated forwarding |
| Caddy | [forward_auth](caddy/Caddyfile.forwardauth) | A trusted upstream and authenticated forwarding |
| Application | [Go](middleware/go/emitter.go) or [TypeScript](middleware/typescript/emitter.ts) | A server-side session lookup and a verified owner for each resource |

These are examples to adapt. A log file alone cannot prove who authenticated. For verified side-channel evidence, bind the assertion to the request ID and deliver it through mTLS or a permission-restricted Unix socket. Never accept identity headers directly from a client.

## Try the gateway mapping offline

```sh
(cd collector && go build -o bin/oddleaf-collector ./cmd/oddleaf-collector)
CLI=collector/bin/oddleaf-collector
"$CLI" identity init --preset gateway --service orders-api --out gateway.yaml
"$CLI" identity validate --file gateway.yaml
"$CLI" identity test --file gateway.yaml --fixture gateway
```

Check the peer reference, service, input name and role mapping before enabling [a source](../../docs/identity.md). Use a persistent `--assertion-state-path` and a stable collector salt for replay protection. Keep the journal private and route related assertions to the same collector.

Test removal in staging. Stop the telemetry export and confirm ordinary requests still work. Keep authentication, authorization and header stripping in place.
