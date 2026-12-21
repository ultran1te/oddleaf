# Connect Keycloak to an API

For staff signing in to Oddleaf itself, use [dashboard SSO](authentication.md#single-sign-on-with-keycloak-or-another-oidc-provider).

This example uses an API called `orders-api` and a realm called `work`. The goal is to follow an account across access-token refreshes while keeping unrelated issuers separate.

If your gateway already validates tokens, start with [gateway context](../examples/identity/README.md). The in-memory JWT path below uses an optional reverse proxy. That proxy becomes part of your request path. Keep an upstream bypass and test it in staging.

## 1. Check what Keycloak issues

Use the issuer exactly as it appears in the access token, including the realm. Give the calling client a dedicated audience mapper for `orders-api`. Include the audience in access tokens. Keep ID tokens out of the API.

For a browser client, use authorization code flow with PKCE. A service account can use client credentials. Check the resulting client roles under `/resource_access/orders-api/roles`. Only map roles you expect this service to use.

## 2. Generate and test the mapping

Run these commands from the repository root. Replace the example issuer with yours before deployment. The fixture works offline.

```sh
(cd collector && go build -o bin/oddleaf-collector ./cmd/oddleaf-collector)
CLI=collector/bin/oddleaf-collector
"$CLI" identity init --preset keycloak --service orders-api \
  --issuer https://login.example.com/realms/work \
  --audience orders-api --out identity.yaml

"$CLI" identity validate --file identity.yaml
"$CLI" identity test --file identity.yaml --fixture keycloak
```

Look for a passing access-token case and a rejected ID-token case. Review `identity.yaml`. It starts in `observe` mode. The default role mapping includes `reader` and `support`. Remove any role your API does not use.

## 3. Register the source and collector

In **Settings → Identity sources → Add source**, select Keycloak. Use the same issuer, audience, input and role mapping. Match the source ID to `metadata.name` in the file. For automation, create a source with `POST /v1/identity/sources` before applying revisions.

Register a collector with `POST /v1/identity/collectors` using an administrator credential over TLS. The [API schema](http://127.0.0.1:8000/openapi.json) describes the request. For this example the body has this shape.

```json
{
  "collector_id": "orders-edge",
  "name": "Orders edge",
  "token": "<fresh random secret from your secret store>",
  "allowed_source_ids": ["orders-api-keycloak"],
  "allowed_services": ["orders-api"],
  "allowed_trust_domains": ["default"]
}
```

Generate a real secret and mount it on the collector. Keep the operator credential separate. Configure a persistent `ODDLEAF_HASH_SALT` as described in [operations](operations.md).

## 4. Observe a staging request

This example assumes a local upstream on port 8100, a private engine URL and a token file readable by the collector. The collector needs HTTPS access to the realm’s discovery and public keys. It needs no Keycloak administrator password.

```sh
"$CLI" --mode proxy --proxy-addr 127.0.0.1:8200 \
  --upstream-url http://127.0.0.1:8100 \
  --engine-url https://oddleaf.example.com/v1/ingest \
  --collector-id orders-edge --collector-token-file /run/secrets/collector-token \
  --identity-config identity.yaml --identity-input orders-in-memory \
  --service orders-api
```

Send a normal request through your staging client. Check **Coverage** and the source revision, then inspect the identity decision. A missing audience usually points to the calling client’s mapper. An empty role list can be correct for a user with no role on this API.

**Updating a source.** The CLI’s `identity apply` writes local revisions unless you pass `--engine-url`. Remote apply updates an existing source and requires the current `--if-revision` and administrator authorization. A stale revision requires a fresh comparison.
