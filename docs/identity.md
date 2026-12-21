# Choose an identity source

Start with a question. Do you need to know that a route was scanned, which account signed in, or whose records that account accessed? Each answer needs different evidence.

| Evidence available | Useful starting point | Limit |
| --- | --- | --- |
| HTTP access metadata | [Offline logs](evaluation.md) or Envoy access logging | A shared IP cannot establish who signed in. |
| A signed JWT access token in memory | Generic OIDC or [Keycloak](keycloak.md) | The collector must verify issuer, audience, token type, signature and time limits. |
| An authentication result at the gateway | [Gateway context](../examples/identity/README.md) | The gateway must strip client claims and authenticate its connection to the collector. |
| An opaque session or the owner of a record | [Server middleware](../examples/identity/README.md) | Only the application may know which customer owns the record. |

## Roll out one source

1. In **Settings → Identity sources → Add source**, choose the service and the input that actually sees the authentication decision. Start in **Observe**.
2. Test the mapping with a fixture. A fixture checks your configuration. Verify key discovery and real requests on the collector separately.
3. Register the collector with a dedicated token. Restrict it to the source ID, services and trust domains it serves. Deploy the same mapping at both ends.
4. Check the active revision, collector status and identity coverage. Inspect one known successful request and one request with no identity. Missing information should stay visible.
5. Review staff rules only after the mapping is reliable. Bind each exception to a verified source, service, role namespace and role. Leave the policy in observe mode until you have reviewed its impact.

## Separate the actor from the customer

A support engineer working for company A opens a record owned by company B. The active organization is A. The resource owner is B. The route, email domain or login realm alone cannot tell you that B owns the record.

Keep the alert internal until the backend can provide authoritative ownership. Test the exact payload sent to B before enabling an external destination.

## Change or disable a mapping

Compare revisions before applying changes. Check for collectors still reporting an older revision. If the mapping is wrong, disable the source in the console and review the earlier revision before rolling back. Retain historical evidence for the investigation.

Back up state and keys before upgrading. The command `uv run --frozen python -m oddleaf_engine.migration --dry-run` from `engine/` inspects existing state. Point it at the intended database with `--db`.
