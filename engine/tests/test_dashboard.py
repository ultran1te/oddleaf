"""Contract tests for operator authentication. No credentials or IdP needed."""

import asyncio
import secrets
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from oddleaf_engine.api import create_app

ORIGIN = "https://console.example.test"
HEADERS = {"Origin": ORIGIN, "X-Oddleaf-Request": "console"}


@pytest.fixture
def config(tmp_path, monkeypatch):
    for key in (
        "AUTH_MODE",
        "ADMIN_TOKEN",
        "VIEWER_TOKEN",
        "RESPONDER_TOKEN",
        "OIDC_ISSUER",
        "HTTP_BASIC",
        "PASSWORD_LOGIN",
    ):
        monkeypatch.delenv("ODDLEAF_" + key, raising=False)
    setup = secrets.token_urlsafe(32)
    for k, v in {
        "PUBLIC_URL": ORIGIN,
        "SETUP_CODE": setup,
        "DB_PATH": str(tmp_path / "state.db"),
        "TRACE_DIR": str(tmp_path / "traces"),
        "ALERT_LOG_PATH": str(tmp_path / "alerts.ndjson"),
    }.items():
        monkeypatch.setenv("ODDLEAF_" + k, v)
    return {
        "name": "operator",
        "password": secrets.token_urlsafe(24),
        "setup_code": setup,
    }


def client(app):
    return TestClient(app, base_url=ORIGIN, headers=HEADERS)


def test_locked_without_bootstrap(config, monkeypatch):
    monkeypatch.delenv("ODDLEAF_SETUP_CODE")
    with client(create_app()) as c:
        assert c.get("/auth/options").json()["unconfigured"]
        assert c.post("/auth/setup", json=config).status_code == 403
        for path in (
            "/v1/me",
            "/v1/events",
            "/v1/stream?once=true",
            "/v1/analytics",
            "/v1/identity/collectors",
        ):
            assert c.get(path).status_code == 401
        assert c.get("/readyz").is_success


def test_setup_origin_session_and_restart(config):
    with client(create_app()) as c:
        assert (
            c.post(
                "/auth/setup",
                headers={"Origin": "https://other.example.test"},
                json=config,
            ).status_code
            == 403
        )
        assert (
            c.post("/auth/setup", json={**config, "password": "abc"}).status_code == 400
        )
        err = c.post("/auth/setup", json={**config, "name": None})
        assert err.status_code == 400 and config["password"] not in err.text
        result = c.post("/auth/setup", json=config)
        assert result.is_success
        cookie = result.headers["set-cookie"].lower()
        assert all(
            x in cookie
            for x in ("__host-", "httponly", "secure", "samesite=lax", "path=/")
        )
        assert c.post("/auth/setup", json=config).status_code == 409
        assert c.get("/v1/me").json()["role"] == "admin"
        assert c.post("/v1/reset", headers={"X-Oddleaf-Request": ""}).status_code == 403
        assert c.get("/v1/stream?once=true").is_success
        saved = c.cookies.get("__Host-oddleaf_operator")
    with client(create_app()) as c:
        assert not c.get("/auth/options").json()["setup"]
        c.cookies.set("__Host-oddleaf_operator", saved, domain="console.example.test")
        assert c.get("/v1/me").status_code == 401
        assert c.post("/auth/login", json=config).is_success
        assert c.post("/auth/logout").is_success
        assert c.get("/v1/me").status_code == 401


@pytest.mark.parametrize("expired", ["idle", "absolute", "disabled"])
def test_expired_and_disabled(config, expired):
    app = create_app()
    with client(app) as c:
        assert c.post("/auth/setup", json=config).is_success
        dashboard = app.state.dashboard
        session = next(iter(dashboard.sessions.values()))
        if expired == "idle":
            session.last -= dashboard.idle + 1
        elif expired == "absolute":
            session.end = time.monotonic() - 1
        else:
            dashboard.accounts.db.execute("UPDATE dashboard_accounts SET enabled=0")
        assert c.get("/v1/me").status_code == 401
        assert c.post("/auth/touch").status_code == 401
        assert not dashboard.sessions


def test_password_rotation_and_logout_all(config):
    with client(create_app()) as c:
        c.post("/auth/setup", json=config).raise_for_status()
        for action in ("password", "logout-all"):
            old = c.cookies.get("__Host-oddleaf_operator")
            c.post("/auth/login", json=config).raise_for_status()
            assert old != c.cookies.get("__Host-oddleaf_operator")
            new = secrets.token_urlsafe(32)
            c.post(
                "/auth/" + action, json={**config, "new_password": new}
            ).raise_for_status()
            assert (
                c.get(
                    "/v1/me", headers={"Cookie": "__Host-oddleaf_operator=" + old}
                ).status_code
                == 401
            )
            if action == "password":
                assert c.post("/auth/login", json=config).status_code == 401
                config["password"] = new
            c.post("/auth/login", json=config).raise_for_status()


def test_basic_opt_in_and_role_enforcement(config, monkeypatch):
    auth = (config["name"], config["password"])
    with client(create_app()) as c:
        c.post("/auth/setup", json=config).raise_for_status()
        assert c.get("/v1/me", auth=auth).status_code == 401
    monkeypatch.setenv("ODDLEAF_HTTP_BASIC", "true")
    app = create_app()
    with client(app) as c:
        assert c.get("/v1/me", auth=auth).json()["auth_mode"] == "basic"
        app.state.dashboard.accounts.db.execute(
            "UPDATE dashboard_accounts SET role='viewer'"
        )
        assert c.get("/v1/me", auth=auth).json()["role"] == "viewer"
        assert c.get("/v1/identity/collectors", auth=auth).status_code == 403
        assert c.post("/v1/reset", auth=auth).status_code == 403


def test_backoff_and_fail_closed(config):
    with client(create_app()) as c:
        for _ in range(8):
            assert (
                c.post(
                    "/auth/setup", json={**config, "setup_code": "wrong"}
                ).status_code
                == 403
            )
        assert c.post("/auth/setup", json=config).status_code == 429


@pytest.mark.asyncio
async def test_parallel_console_reads(config):
    app = create_app()
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=ORIGIN, headers=HEADERS
        ) as c,
    ):
        (await c.post("/auth/setup", json=config)).raise_for_status()
        responses = await asyncio.gather(
            *(
                c.get(path)
                for _ in range(10)
                for path in (
                    "/v1/me",
                    "/v1/analytics",
                    "/v1/events",
                    "/v1/calibration",
                )
            )
        )
        assert all(response.is_success for response in responses)


def test_responder_permissions_match_delivery_api(config):
    app = create_app()
    with client(app) as c:
        c.post("/auth/setup", json=config).raise_for_status()
        app.state.dashboard.accounts.db.execute(
            "UPDATE dashboard_accounts SET role='responder',revision=revision+1"
        )
        assert c.get("/v1/me").status_code == 401
        c.post("/auth/login", json=config).raise_for_status()
        permissions = c.get("/v1/me").json()["permissions"]
        assert permissions["feedback"]
        assert not permissions["triggers"] and not permissions["connectors"]
        assert c.post("/v1/connectors", json={}).status_code == 403


@pytest.mark.parametrize(
    "key", ["VIEWER_TOKEN", "INGEST_TOKEN", "SETUP_CODE", "OIDC_CLIENT_SECRET"]
)
def test_role_credentials_are_distinct(config, monkeypatch, key):
    secret = secrets.token_urlsafe(32)
    monkeypatch.setenv("ODDLEAF_ADMIN_TOKEN", secret)
    monkeypatch.setenv("ODDLEAF_" + key, secret)
    with pytest.raises(ValueError) as error:
        create_app()
    assert secret not in str(error.value)


def test_operator_and_collector_separation_on_registration_and_restart(
    config, monkeypatch
):
    token = secrets.token_urlsafe(32)
    admin = secrets.token_urlsafe(32)
    monkeypatch.setenv("ODDLEAF_ADMIN_TOKEN", admin)
    with client(create_app()) as c:
        headers = {"Authorization": "Bearer " + admin}
        for credential, expected in [(admin, 400), (token, 200)]:
            response = c.post(
                "/v1/identity/collectors",
                headers=headers,
                json={"collector_id": "local-orders", "token": credential},
            )
            assert response.status_code == expected
            assert credential not in response.text
    monkeypatch.setenv("ODDLEAF_ADMIN_TOKEN", token)
    with pytest.raises(ValueError, match="separate credentials"):
        create_app()
