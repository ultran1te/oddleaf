# Sign in to the dashboard

These accounts control Oddleaf. To identify the people and services in your traffic, see [application identity](identity.md).

## Upgrade an existing engine

1. Back up the engine state. Confirm the path to the existing SQLite database. The new engine requires dashboard sign-in even on loopback unless you explicitly configure a different mode or supply an operator token.
2. Give each operator role, traffic-only ingest, registered collector, setup code and OIDC client its own credential. The engine now refuses to start when operator roles share a bearer token or a configured engine credential matches a registered collector. Replace reused values on both ends before upgrading.
3. For browser access, select `ODDLEAF_AUTH_MODE=dashboard` explicitly. Create the first [local administrator](#local-accounts) with the new CLI against the same database or configure [single sign-on](#single-sign-on-with-keycloak-or-another-oidc-provider). Without an explicit mode, existing operator bearer tokens select the token-only API.
4. Restart one worker. Verify a private window prompts for sign-in and check your role after login. API clients should send bearer tokens in the Authorization header. The old raw token cookie is no longer accepted.

The [demo](../README.md#try-the-demo) still grants automatic local admin access. Keep its volumes and credentials separate.

## Choose the sign-in method

| Use case | Configure |
| --- | --- |
| One administrator or small team | Local accounts with individual passphrases |
| Organization with MFA or managed offboarding | Native OIDC through the organization's provider |
| LDAP or Active Directory | Federate the directory in Keycloak and use its OIDC client |
| Automation | A dedicated, least-privilege bearer credential or opt-in HTTP Basic |
| Existing authenticated proxy | The separate `proxy` or `oidc` header integration |

Start at the root of a dedicated hostname. Set `ODDLEAF_PUBLIC_URL` to the browser origin with scheme and port, without a path. Loopback HTTP is for private tunnels. For remote access, terminate HTTPS, keep the backend private, disable buffering for `/v1/stream` and exclude query strings, cookies and authorization headers from logs. Keep the default single worker. Never enable development access on a shared installation.

## Local accounts

The [installation guides](deploy.md) generate a one-time setup code. It works only while the operator database is empty. Leaving the code unset disables web bootstrap. You can instead create the first account on the engine host.

```sh
oddleaf-operators create alex --role admin
oddleaf-operators create sam --role responder
oddleaf-operators create pat --role viewer
oddleaf-operators list
```

Run the CLI as the engine user with the **same database**. Use the commands below in place of `oddleaf-operators`, followed by the action. The CLI prompts for passphrases without echoing them. Only people with trusted host or container access should run it.

| Installation | Command prefix |
| --- | --- |
| Linux units | `sudo -u oddleaf-engine env ODDLEAF_DB_PATH=/var/lib/oddleaf-engine/state.db /opt/oddleaf/engine/.venv/bin/oddleaf-operators` |
| Docker Compose | `docker compose -f deploy/compose.yaml exec engine /app/.venv/bin/oddleaf-operators` |
| Kubernetes and Helm | `kubectl -n oddleaf exec -it deployment/oddleaf -c engine -- /app/.venv/bin/oddleaf-operators` |

Usernames are case-insensitive, 1–64 characters, beginning with an ASCII letter or digit. Dots, underscores, hyphens and @ are also allowed. Use a unique passphrase of 15–256 characters. Passwords are stored as salted Argon2id hashes. Failed sign-ins are throttled per name, connection peer and instance. The peer may be your reverse proxy. Handle additional limits at your edge.

Viewers investigate events. Responders can also review alerts. Administrators manage delivery, operator-sensitive settings, identity sources and resets. Verify your role under **Settings → Console access**. Browser authentication events appear in the audit history. Use OS auditing for privileged offline CLI actions.

## Single sign-on with Keycloak or another OIDC provider

1. Create a confidential OpenID Connect client for the dashboard, separate from any monitored API. Enable authorization code flow with S256 PKCE and client authentication using `client_secret_basic`. Disable password grants. Register only the exact redirect URI, for example `https://oddleaf.example.org/auth/oidc/callback`.
2. In Keycloak add a Group Membership mapper to the client's dedicated scope. Send a **list of strings** named `groups` in the ID token. Either use full group paths in the mapping or turn the full path option off and use unique group names. The client requests `openid profile`. Assign the mapper by default.
3. Require MFA or passkeys through your provider's sign-in policy. Use a dedicated operator group. Configure the following engine values. Keep the client secret in a protected variable or Secret.

```dotenv
ODDLEAF_AUTH_MODE=dashboard
ODDLEAF_PUBLIC_URL=https://oddleaf.example.org
ODDLEAF_OIDC_ISSUER=https://login.example.org/realms/work
ODDLEAF_OIDC_CLIENT_ID=oddleaf-console
ODDLEAF_OIDC_CLIENT_SECRET=REPLACE_WITH_THE_CLIENT_SECRET
ODDLEAF_OIDC_GROUP_CLAIM=groups
ODDLEAF_OIDC_GROUPS={"oddleaf-viewers":"viewer","on-call":"responder","oddleaf-admins":"admin"}
```

This example shows literal values. In Compose, surround JSON with single quotes in the env file. In Kubernetes use literal JSON without shell quotes. In the chart set `publicUrl` separately. Supply the variable names to the engine container only.

4. Restart. In a new private window, choose **Continue with single sign-on**. Test a viewer, an administrator and an account with no matching group. Only exact group matches grant access. The highest mapped role wins. Unmapped users are denied even if they administer the provider.
5. After verifying the admin path, set `ODDLEAF_PASSWORD_LOGIN=false` to require SSO for dashboard users. Leave `ODDLEAF_HTTP_BASIC` off and remove unnecessary operator tokens if your policy requires MFA. Keep a documented, restricted recovery procedure for provider outages.

Oddleaf checks discovery against the configured HTTPS issuer and validates issuer, audience, signature, expiry, nonce, state and PKCE. Supported ID token algorithms are RS256 and ES256. No provider refresh token is kept. A user's operator ID is stable for the issuer and subject. Group membership is read at login. Sessions end no later than the ID token expiry. A provider issuing five-minute ID tokens will require a new SSO round trip at least that often.

For **LDAP or Active Directory**, configure a read-only LDAP federation provider over protected transport in Keycloak, map directory groups, synchronize a test account and follow the OIDC steps. Directory binds and passwords stay with Keycloak. Oddleaf has no direct LDAP bind endpoint. See the [Keycloak administration guide](https://www.keycloak.org/docs/latest/server_admin/index.html).

## Basic and bearer credentials

In dashboard mode, set `ODDLEAF_HTTP_BASIC=true` only when a client needs username and password authentication. A request does not create a session. Use TLS and the Authorization header. For a non-GET Basic request, send `X-Oddleaf-Request: api` without a browser Origin. Prefer bearer credentials for repeated requests. Never put secrets in URLs.

```sh
# curl prompts for the passphrase
curl -fsS --user pat https://oddleaf.example.org/v1/me
```

For bearer access, configure one high-entropy token per needed role and send `Authorization: Bearer TOKEN`. Choose distinct values for every role, the collector and the setup code. Rotate by replacing the configuration and restarting. A static role token is shared by anyone holding it. Named accounts give better audit attribution.

## Sessions and recovery

Use the account button in the top bar to change a local passphrase, sign out this browser or end all Oddleaf sessions for your account. Local password changes end all sessions. Sign-out does not end the upstream provider session. Sign out there too on shared machines.

Oddleaf issues opaque, host-only HttpOnly cookies with SameSite=Lax and Secure on HTTPS. It keeps only session digests in process memory. Sessions expire after 30 idle minutes or eight hours by default. Console interaction refreshes the idle timer. Polling and the event stream alone do not. There is a ten-session limit per operator. Restarting the engine ends all browser sessions. Cookie writes require the configured origin and a console request header. See [OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) and [OAuth security guidance](https://www.rfc-editor.org/rfc/rfc9700.html).

## Recover or remove access

```sh
oddleaf-operators reset alex
oddleaf-operators role sam --role viewer
oddleaf-operators disable pat
```

Reset prompts for a new passphrase and re-enables a disabled account. Any of these changes invalidates that local user's existing sessions. Keep a second administrator before disabling or demoting the last local admin. If an OIDC account must lose access immediately, remove the group assignment, end its IdP sessions and restart the engine to clear cached browser sessions. Review and rotate any shared credentials separately.

**Sign-in problems.** Check the exact origin, your provider's client and redirect settings, and the server clock. A group error usually means the claim is absent from the ID token or its value differs from the configured group. A `429` means to wait one minute. An unexpected setup prompt on an existing deployment usually means a missing volume or changed DB path. Stop and verify storage before creating an account.

**Delegated authentication.** When a gateway already authenticates requests, `proxy` consumes `Remote-User` and `Remote-Groups`, and `oidc` consumes `X-Auth-Request-User` and `X-Auth-Request-Groups`. Both support `X-Forwarded-User` and `X-Forwarded-Groups`. Restrict `ODDLEAF_TRUSTED_PROXY_CIDRS` to the immediate proxy, strip all incoming user, group and tenant headers, and deny direct access to the engine. Enforce group admission upstream. These modes assign viewer access to otherwise authenticated users without a recognized elevated group. Native SSO uses `dashboard` mode.
