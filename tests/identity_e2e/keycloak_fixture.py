"""Real Keycloak 26.8.3 (pinned digest) test fixture for `make identity-e2e`.

Spins up an isolated, ephemeral Keycloak 26.8.3 container with TWO realms:
- `oddleaf-work`: public PKCE client `desk` (NO password grant), `desk-wrong-aud`,
  API audiences `orders-api` and `other-api`, M2M service account `sync`,
  active-tenant user attribute mapper, and distinct test users covering missing,
  multi-ordered (`["reader","support"]` and `["support","reader"]`), wrong-client,
  realm-admin, and live-changing roles.
- `oddleaf-partner`: separate realm with a user carrying the EXACT SAME `sub` UUID
  as `support-ab` in `oddleaf-work` to prove cross-issuer subject separation!

Also supports real Keycloak Admin API operations (using test-container ephemeral
admin creds — NEVER exposed to Oddleaf) for:
- Live role removal (`changing-role-user`) to test non-sticky revocation & document
  residual lifetime of already-issued valid tokens.
- Live RSA-2048 signing-key rotation (add new higher-priority key, disable/remove
  old key) to test real JWKS rotation!
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import secrets
import subprocess
import tarfile
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx

KEYCLOAK_IMAGE = (
    "quay.io/keycloak/keycloak:26.8.3"
    "@sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222"
)
SHARED_CROSS_ISSUER_SUB = "11111111-2222-4333-8444-555555555555"
PKCE_REDIRECT_URI = "http://127.0.0.1:61739/synthetic-callback"


class _KCLoginFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.action: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "form":
            attr_map = dict(attrs)
            if attr_map.get("id") == "kc-form-login":
                self.action = attr_map.get("action")


def decode_jwt_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a 3-part JWT")

    def _b64(seg: str) -> dict[str, Any]:
        pad = "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg + pad))

    return _b64(parts[0]), _b64(parts[1])


def _docker(*args: str, data: bytes | None = None, timeout: int = 180) -> str:
    return (
        subprocess.run(
            ["docker", *args],
            input=data,
            capture_output=True,
            check=True,
            timeout=timeout,
        )
        .stdout.decode("utf-8", errors="replace")
        .strip()
    )


def _audience_mapper(name: str, audience: str) -> dict[str, Any]:
    return {
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {
            "included.client.audience": audience,
            "access.token.claim": "true",
            "id.token.claim": "false",
        },
    }


def _active_tenant_mapper() -> dict[str, Any]:
    return {
        "name": "active-tenant-mapper",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {
            "user.attribute": "active_tenant",
            "claim.name": "active_tenant",
            "jsonType.label": "String",
            "access.token.claim": "true",
            "id.token.claim": "false",
            "userinfo.token.claim": "false",
        },
    }


def _client_def(name: str, **opts: Any) -> dict[str, Any]:
    return {
        "clientId": name,
        "enabled": True,
        "protocol": "openid-connect",
        "directAccessGrantsEnabled": False,  # Strictly NO password grant!
        **opts,
    }


def _build_work_realm(
    user_password: str,
    sync_secret: str,
    email_sentinel: str,
) -> dict[str, Any]:
    orders_aud = _audience_mapper("orders-api-audience", "orders-api")
    other_aud = _audience_mapper("other-api-audience", "other-api")
    tenant_map = _active_tenant_mapper()

    def _user(
        username: str,
        *,
        uid: str | None = None,
        client_roles: dict[str, list[str]] | None = None,
        realm_roles: list[str] | None = None,
        active_tenant: str | None = None,
    ) -> dict[str, Any]:
        u: dict[str, Any] = {
            "username": username,
            "enabled": True,
            "firstName": "Fixture",
            "lastName": username,
            "email": f"{username}.{email_sentinel}@example.invalid",
            "emailVerified": True,
            "credentials": [
                {"type": "password", "value": user_password, "temporary": False}
            ],
        }
        if uid:
            u["id"] = uid
        if client_roles:
            u["clientRoles"] = client_roles
        if realm_roles:
            u["realmRoles"] = realm_roles
        if active_tenant:
            u["attributes"] = {"active_tenant": [active_tenant]}
        return u

    return {
        "realm": "oddleaf-work",
        "enabled": True,
        "sslRequired": "all",
        "registrationAllowed": False,
        "accessTokenLifespan": 300,
        "roles": {
            "realm": [
                {"name": "admin"},
                {"name": "support"},
                {"name": "unrelated-realm-admin"},
            ],
            "client": {
                "orders-api": [{"name": "reader"}, {"name": "support"}],
                "other-api": [{"name": "support"}, {"name": "reader"}],
            },
        },
        "clients": [
            _client_def("orders-api", bearerOnly=True, standardFlowEnabled=False),
            _client_def("other-api", bearerOnly=True, standardFlowEnabled=False),
            _client_def(
                "desk",
                publicClient=True,
                standardFlowEnabled=True,
                redirectUris=[PKCE_REDIRECT_URI],
                attributes={"pkce.code.challenge.method": "S256"},
                protocolMappers=[orders_aud, tenant_map],
            ),
            _client_def(
                "desk-wrong-aud",
                publicClient=True,
                standardFlowEnabled=True,
                fullScopeAllowed=False,
                redirectUris=[PKCE_REDIRECT_URI],
                attributes={"pkce.code.challenge.method": "S256"},
                protocolMappers=[other_aud, tenant_map],
            ),
            _client_def(
                "sync",
                serviceAccountsEnabled=True,
                secret=sync_secret,
                publicClient=False,
                standardFlowEnabled=False,
                protocolMappers=[orders_aud],
            ),
        ],
        "users": [
            _user(
                "support-ab",
                uid=SHARED_CROSS_ISSUER_SUB,
                client_roles={"orders-api": ["reader", "support"]},
                active_tenant="org-a",
            ),
            _user(
                "support-ba",
                client_roles={"orders-api": ["support", "reader"]},
                active_tenant="org-a",
            ),
            _user(
                "wrong-client-user",
                client_roles={"other-api": ["support"]},
                active_tenant="org-a",
            ),
            _user(
                "realm-admin-user",
                realm_roles=["admin", "support", "unrelated-realm-admin"],
                active_tenant="org-a",
            ),
            _user(
                "no-role-user",
                active_tenant="org-a",
            ),
            _user(
                "changing-role-user",
                client_roles={"orders-api": ["support"]},
                active_tenant="org-a",
            ),
            {
                "username": "service-account-sync",
                "enabled": True,
                "serviceAccountClientId": "sync",
                "clientRoles": {"orders-api": ["support"]},
            },
        ],
    }


def _build_partner_realm(user_password: str, email_sentinel: str) -> dict[str, Any]:
    orders_aud = _audience_mapper("orders-api-audience", "orders-api")
    tenant_map = _active_tenant_mapper()
    same_sub_mapper = {
        "name": "controlled-cross-issuer-sub",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {
            "user.attribute": "external_sub",
            "claim.name": "sub",
            "jsonType.label": "String",
            "access.token.claim": "true",
            "id.token.claim": "false",
            "userinfo.token.claim": "false",
        },
    }
    return {
        "realm": "oddleaf-partner",
        "enabled": True,
        "sslRequired": "all",
        "registrationAllowed": False,
        "accessTokenLifespan": 300,
        "roles": {
            "client": {
                "orders-api": [{"name": "reader"}, {"name": "support"}],
            }
        },
        "clients": [
            _client_def("orders-api", bearerOnly=True, standardFlowEnabled=False),
            _client_def(
                "desk",
                publicClient=True,
                standardFlowEnabled=True,
                redirectUris=[PKCE_REDIRECT_URI],
                attributes={"pkce.code.challenge.method": "S256"},
                protocolMappers=[orders_aud, tenant_map, same_sub_mapper],
            ),
        ],
        "users": [
            {
                "username": "partner-same-sub",
                "enabled": True,
                "firstName": "Partner",
                "lastName": "SameSub",
                "email": f"partner.{email_sentinel}@example.invalid",
                "emailVerified": True,
                "credentials": [
                    {"type": "password", "value": user_password, "temporary": False}
                ],
                "clientRoles": {"orders-api": ["reader"]},
                "attributes": {
                    "external_sub": [SHARED_CROSS_ISSUER_SUB],
                    "active_tenant": ["org-b"],
                },
            }
        ],
    }


class KeycloakE2EFixture:
    """Manages an isolated, TLS-pinned Keycloak 26.8.3 container for E2E verification."""

    def __init__(
        self,
        *,
        run_id: str,
        network_name: str,
        ca_cert: Path,
        server_cert: Path,
        server_key: Path,
        email_sentinel: str,
    ) -> None:
        self.run_id = run_id
        self.network_name = network_name
        self.ca_cert = ca_cert
        self.server_cert = server_cert
        self.server_key = server_key
        self.email_sentinel = email_sentinel

        self.admin_user = "e2e-kc-admin"
        self.admin_password = secrets.token_urlsafe(24)
        self.user_password = secrets.token_urlsafe(24)
        self.sync_secret = secrets.token_urlsafe(32)
        self.console_client: dict[str, Any] | None = None

        self.container_id: str | None = None
        self.host_port: int = 0
        self.work_issuer: str = ""
        self.partner_issuer: str = ""
        self.work_discovery: dict[str, Any] = {}
        self.partner_discovery: dict[str, Any] = {}

    def _build_import_tar(self) -> bytes:
        realm = _build_work_realm(self.user_password, self.sync_secret, self.email_sentinel)
        if self.console_client:
            realm["clients"].append(self.console_client)
            realm["groups"] = [{"name": "on-call"}]
            for user in realm["users"]:
                if user["username"] == "no-role-user":
                    user["groups"] = ["/on-call"]
        work_raw = json.dumps(realm).encode("utf-8")
        partner_raw = json.dumps(
            _build_partner_realm(self.user_password, self.email_sentinel)
        ).encode("utf-8")
        cert_raw = self.server_cert.read_bytes()
        key_raw = self.server_key.read_bytes()

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for name, content in (
                ("tls.crt", cert_raw),
                ("tls.key", key_raw),
                ("import/oddleaf-work-realm.json", work_raw),
                ("import/oddleaf-partner-realm.json", partner_raw),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                info.mode = 0o444 if name.endswith(".crt") or name.endswith(".json") else 0o400
                info.uid = 1000
                tar.addfile(info, io.BytesIO(content))
        return buf.getvalue()

    def start(self) -> None:
        cid = _docker(
            "create",
            "--rm",
            "--name",
            f"oddleaf-e2e-kc-{self.run_id}",
            "--network",
            self.network_name,
            "--network-alias",
            "keycloak",
            "--label",
            f"oddleaf-e2e-run={self.run_id}",
            "--log-driver",
            "none",
            "-e",
            f"KC_BOOTSTRAP_ADMIN_USERNAME={self.admin_user}",
            "-e",
            f"KC_BOOTSTRAP_ADMIN_PASSWORD={self.admin_password}",
            "-p",
            "127.0.0.1::8443",
            KEYCLOAK_IMAGE,
            "start-dev",
            "--import-realm",
            "--http-enabled=false",
            "--https-certificate-file=/opt/keycloak/data/tls.crt",
            "--https-certificate-key-file=/opt/keycloak/data/tls.key",
        )
        self.container_id = cid
        _docker("cp", "-a", "-", f"{cid}:/opt/keycloak/data/", data=self._build_import_tar())
        _docker("start", cid)
        port_mapping = _docker("port", cid, "8443/tcp")
        self.host_port = int(port_mapping.splitlines()[0].rsplit(":", 1)[-1])
        self.work_issuer = f"https://127.0.0.1:{self.host_port}/realms/oddleaf-work"
        self.partner_issuer = f"https://127.0.0.1:{self.host_port}/realms/oddleaf-partner"

        with self._http_client() as client:
            for attempt in range(120):
                if attempt > 0 and attempt % 5 == 0:
                    running = subprocess.run(
                        ["docker", "inspect", "-f", "{{.State.Running}}", cid],
                        capture_output=True,
                        text=True,
                        check=False,
                    ).stdout.strip()
                    if running != "true":
                        raise RuntimeError("Keycloak container exited unexpectedly during startup")
                try:
                    r1 = client.get(f"{self.work_issuer}/.well-known/openid-configuration")
                    r2 = client.get(f"{self.partner_issuer}/.well-known/openid-configuration")
                    if r1.status_code == 200 and r2.status_code == 200:
                        self.work_discovery = r1.json()
                        self.partner_discovery = r2.json()
                        return
                except httpx.HTTPError:
                    pass
                time.sleep(1.0)
        raise TimeoutError("Keycloak 26.8.3 did not become ready within 120s")

    def stop(self) -> None:
        if self.container_id:
            subprocess.run(
                ["docker", "rm", "-f", self.container_id],
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.container_id = None

    def _http_client(self) -> httpx.Client:
        return httpx.Client(
            verify=str(self.ca_cert),
            follow_redirects=False,
            timeout=15.0,
            trust_env=False,
        )

    def pkce_login(
        self,
        username: str,
        *,
        realm: str = "oddleaf-work",
        client_id: str = "desk",
    ) -> dict[str, Any]:
        """Execute real Authorization Code + S256 PKCE login (zero password grant)."""
        issuer = self.work_issuer if realm == "oddleaf-work" else self.partner_issuer
        cfg = self.work_discovery if realm == "oddleaf-work" else self.partner_discovery

        verifier = secrets.token_urlsafe(48)
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
            .decode("ascii")
            .rstrip("=")
        )

        with self._http_client() as client:
            start = client.get(
                cfg["authorization_endpoint"],
                params={
                    "client_id": client_id,
                    "scope": "openid",
                    "response_type": "code",
                    "redirect_uri": PKCE_REDIRECT_URI,
                    "code_challenge_method": "S256",
                    "code_challenge": challenge,
                    "state": state,
                    "nonce": nonce,
                },
            )
            if start.status_code != 200:
                raise RuntimeError(f"PKCE auth endpoint HTTP {start.status_code}")

            parser = _KCLoginFormParser()
            parser.feed(start.text)
            if not parser.action or not parser.action.startswith(issuer + "/login-actions/"):
                raise RuntimeError("Unexpected Keycloak login form action")

            auth_resp = client.post(
                parser.action,
                data={"username": username, "password": self.user_password},
            )
            loc = auth_resp.headers.get("location", "")
            if auth_resp.status_code not in (302, 303) or not loc.startswith(PKCE_REDIRECT_URI + "?"):
                raise RuntimeError(
                    f"PKCE login failed for {username}: HTTP {auth_resp.status_code}"
                )
            qs = parse_qs(urlsplit(loc).query)
            if qs.get("state") != [state]:
                raise RuntimeError("PKCE state mismatch")

            tok_resp = client.post(
                cfg["token_endpoint"],
                data={
                    "client_id": client_id,
                    "grant_type": "authorization_code",
                    "redirect_uri": PKCE_REDIRECT_URI,
                    "code": qs["code"][0],
                    "code_verifier": verifier,
                },
            )
            if tok_resp.status_code != 200:
                raise RuntimeError(f"Token exchange failed: HTTP {tok_resp.status_code}")
            return tok_resp.json()

    def refresh_token(
        self,
        refresh_tok: str,
        *,
        realm: str = "oddleaf-work",
        client_id: str = "desk",
    ) -> dict[str, Any]:
        cfg = self.work_discovery if realm == "oddleaf-work" else self.partner_discovery
        with self._http_client() as client:
            resp = client.post(
                cfg["token_endpoint"],
                data={
                    "client_id": client_id,
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_tok,
                },
            )
            if resp.status_code != 200:
                raise RuntimeError(f"Refresh failed: HTTP {resp.status_code}")
            return resp.json()

    def client_credentials_grant(self) -> dict[str, Any]:
        with self._http_client() as client:
            resp = client.post(
                self.work_discovery["token_endpoint"],
                data={
                    "client_id": "sync",
                    "client_secret": self.sync_secret,
                    "grant_type": "client_credentials",
                },
            )
            if resp.status_code != 200:
                raise RuntimeError(f"Client credentials failed: HTTP {resp.status_code}")
            return resp.json()

    def _admin_token(self) -> str:
        base = f"https://127.0.0.1:{self.host_port}"
        with self._http_client() as client:
            r = client.post(
                f"{base}/realms/master/protocol/openid-connect/token",
                data={
                    "client_id": "admin-cli",
                    "grant_type": "password",
                    "username": self.admin_user,
                    "password": self.admin_password,
                },
            )
            if r.status_code != 200:
                raise RuntimeError(f"Keycloak admin token HTTP {r.status_code}")
            return str(r.json()["access_token"])

    def remove_orders_api_role(self, username: str, role_name: str) -> None:
        """Remove a client role from a user in `oddleaf-work` via Keycloak Admin REST API."""
        base = f"https://127.0.0.1:{self.host_port}/admin/realms/oddleaf-work"
        hdrs = {"Authorization": f"Bearer {self._admin_token()}"}
        with self._http_client() as client:
            users = client.get(f"{base}/users", params={"username": username, "exact": "true"}, headers=hdrs).json()
            if not users:
                raise RuntimeError(f"User {username} not found in Keycloak")
            uid = users[0]["id"]
            clients = client.get(f"{base}/clients", params={"clientId": "orders-api"}, headers=hdrs).json()
            cid = clients[0]["id"]
            role_obj = client.get(f"{base}/clients/{cid}/roles/{role_name}", headers=hdrs).json()
            r = client.request(
                "DELETE",
                f"{base}/users/{uid}/role-mappings/clients/{cid}",
                headers=hdrs,
                json=[{"id": role_obj["id"], "name": role_obj["name"]}],
            )
            if r.status_code not in (200, 204):
                raise RuntimeError(f"Role delete failed: HTTP {r.status_code}")

    def get_jwks(self, realm: str = "oddleaf-work") -> dict[str, Any]:
        cfg = self.work_discovery if realm == "oddleaf-work" else self.partner_discovery
        with self._http_client() as client:
            r = client.get(cfg["jwks_uri"])
            r.raise_for_status()
            return r.json()

    def rotate_rs256_signing_key(self) -> dict[str, Any]:
        """Perform REAL signing-key rotation in Keycloak `oddleaf-work`:
        1. Identify current active RS256 key component(s).
        2. Create a new RSA-2048 RS256 key component with priority 200.
        3. Delete/deactivate the old RSA signing key component(s) so Keycloak removes
           the old `kid` from JWKS and signs all new tokens with the new `kid`.
        """
        base = f"https://127.0.0.1:{self.host_port}/admin/realms/oddleaf-work"
        hdrs = {"Authorization": f"Bearer {self._admin_token()}"}
        with self._http_client() as client:
            keys_before = client.get(f"{base}/keys", headers=hdrs).json()
            old_rs256_kids = [
                k["kid"]
                for k in keys_before.get("keys", [])
                if k.get("algorithm") == "RS256" and k.get("status") == "ACTIVE"
            ]
            old_provider_ids = list(
                {
                    k["providerId"]
                    for k in keys_before.get("keys", [])
                    if k.get("algorithm") == "RS256" and k.get("providerId")
                }
            )
            realm_info = client.get(base, headers=hdrs).json()
            realm_id = realm_info["id"]

            # Create new higher-priority RSA-2048 signing key component
            r_add = client.post(
                f"{base}/components",
                headers=hdrs,
                json={
                    "name": "rsa-generated-rotated-e2e",
                    "providerId": "rsa-generated",
                    "providerType": "org.keycloak.keys.KeyProvider",
                    "parentId": realm_id,
                    "config": {
                        "priority": ["200"],
                        "enabled": ["true"],
                        "active": ["true"],
                        "algorithm": ["RS256"],
                        "keySize": ["2048"],
                    },
                },
            )
            if r_add.status_code not in (200, 201, 204):
                raise RuntimeError(f"Keycloak key add failed: HTTP {r_add.status_code} {r_add.text}")

            # Delete old RS256 provider component(s) so old key is removed from JWKS
            for pid in old_provider_ids:
                r_del = client.delete(f"{base}/components/{pid}", headers=hdrs)
                if r_del.status_code not in (200, 204):
                    raise RuntimeError(f"Keycloak old key delete failed: HTTP {r_del.status_code}")

            # Wait briefly for JWKS endpoint to reflect rotation
            new_rs256_kids: list[str] = []
            for _ in range(20):
                jwks = self.get_jwks("oddleaf-work")
                cur_kids = [
                    k["kid"]
                    for k in jwks.get("keys", [])
                    if k.get("alg") == "RS256" and k.get("use") == "sig"
                ]
                if cur_kids and all(ok not in cur_kids for ok in old_rs256_kids):
                    new_rs256_kids = cur_kids
                    break
                time.sleep(0.25)

            return {
                "old_kids": old_rs256_kids,
                "new_kids": new_rs256_kids,
                "old_removed_from_jwks": bool(
                    new_rs256_kids and all(ok not in new_rs256_kids for ok in old_rs256_kids)
                ),
            }
