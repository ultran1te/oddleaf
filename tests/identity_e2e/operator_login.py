"""Exercise a confidential console client with real Keycloak and HTTPS."""

import logging
import os
import secrets
import ssl
import tempfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from tests.identity_e2e.keycloak_fixture import (
    KeycloakE2EFixture,
    _client_def,
    _docker,
    _KCLoginFormParser,
)
from tests.identity_e2e.tls_certs import generate_ephemeral_pki

ORIGIN = "https://console.example.test"
CALLBACK = ORIGIN + "/auth/oidc/callback"
HEADERS = {"Origin": ORIGIN, "X-Oddleaf-Request": "console"}


def run(path: Path):
    logging.getLogger("httpx").setLevel(logging.WARNING)
    pki = generate_ephemeral_pki(path)
    run_id = secrets.token_hex(5)
    network = "oddleaf-operator-" + run_id
    secret = secrets.token_urlsafe(32)
    kc = KeycloakE2EFixture(
        run_id=run_id,
        network_name=network,
        ca_cert=pki.ca_cert,
        server_cert=pki.keycloak.cert,
        server_key=pki.keycloak.key,
        email_sentinel=run_id,
    )
    kc.console_client = _client_def(
        "oddleaf-console",
        publicClient=False,
        secret=secret,
        standardFlowEnabled=True,
        redirectUris=[CALLBACK],
        attributes={"pkce.code.challenge.method": "S256"},
        protocolMappers=[
            {
                "name": "operator-groups",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-group-membership-mapper",
                "config": {
                    "full.path": "false",
                    "claim.name": "groups",
                    "id.token.claim": "true",
                },
            }
        ],
    )
    _docker("network", "create", network)
    try:
        kc.start()
        os.environ.update(
            ODDLEAF_AUTH_MODE="dashboard",
            ODDLEAF_PUBLIC_URL=ORIGIN,
            ODDLEAF_DB_PATH=str(path / "state.db"),
            ODDLEAF_ALERT_LOG_PATH=str(path / "alerts.ndjson"),
            ODDLEAF_TRACE_DIR=str(path / "trace"),
            ODDLEAF_PASSWORD_LOGIN="false",
            ODDLEAF_OIDC_ISSUER=kc.work_issuer,
            ODDLEAF_OIDC_CLIENT_ID="oddleaf-console",
            ODDLEAF_OIDC_CLIENT_SECRET=secret,
            ODDLEAF_OIDC_CA_FILE=str(pki.ca_cert),
            ODDLEAF_OIDC_GROUPS='{"on-call":"responder"}',
        )
        from oddleaf_engine.api import create_app

        with TestClient(
            create_app(), base_url=ORIGIN, follow_redirects=False
        ) as console:

            def login(name):
                url = (
                    console.post("/auth/sso", headers=HEADERS)
                    .raise_for_status()
                    .json()["url"]
                )
                assert (
                    url.startswith(kc.work_issuer + "/")
                    and "code_challenge_method=S256" in url
                )
                with httpx.Client(
                    verify=ssl.create_default_context(cafile=str(pki.ca_cert)),
                    trust_env=False,
                ) as browser:
                    form = _KCLoginFormParser()
                    form.feed(browser.get(url).raise_for_status().text)
                    assert form.action and form.action.startswith(
                        kc.work_issuer + "/login-actions/"
                    )
                    result = browser.post(
                        form.action,
                        data={"username": name, "password": kc.user_password},
                    )
                    target = result.headers["location"]
                    assert target.startswith(CALLBACK + "?")
                    return target

            assert console.get("/v1/me").status_code == 401
            assert (
                console.get(login("realm-admin-user"))
                .headers["location"]
                .endswith("?signin=group")
            )
            assert console.get("/v1/me").status_code == 401
            callback = login("no-role-user")
            assert console.get(callback).headers["location"] == ORIGIN + "/"
            assert console.get("/v1/me").json()["role"] == "responder"
            assert console.get("/v1/identity/collectors").status_code == 403
            assert console.post("/auth/logout", headers=HEADERS).is_success
            assert console.get(callback).headers["location"].endswith("?signin=oidc")
            assert console.get("/v1/me").status_code == 401
            print(
                "PASS: OIDC, PKCE, unmapped group rejection, role, logout and single-use callback"
            )
    finally:
        kc.stop()
        _docker("network", "rm", network)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
