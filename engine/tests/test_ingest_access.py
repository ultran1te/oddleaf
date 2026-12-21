"""The telemetry path must enforce its own credentials, separate from operator roles."""
import httpx
import pytest

from oddleaf_engine.api import create_app


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["local", "proxy"])
async def test_ingest_requires_credentials(mode, monkeypatch):
    monkeypatch.delenv("ODDLEAF_INGEST_TOKEN", raising=False)
    app = create_app(auth_mode=mode)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/v1/ingest", json={"events": []})
        assert response.status_code == 401


@pytest.mark.asyncio
async def test_ingest_token_cannot_impersonate_a_registered_collector(monkeypatch):
    monkeypatch.setenv("ODDLEAF_INGEST_TOKEN", "fixture-ingest")
    app = create_app(auth_mode="local")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        headers = {"Authorization": "Bearer fixture-ingest"}
        response = await client.post("/v1/ingest", headers=headers, json={"events": []})
        assert response.status_code == 200
        headers["X-Oddleaf-Collector-ID"] = "unknown"
        response = await client.post("/v1/ingest", headers=headers, json={"events": []})
        assert response.status_code == 401


@pytest.mark.asyncio
async def test_dev_local_restricts_ingest_to_local_peers(monkeypatch):
    for key in ("ALLOW_DOCKER_LOCAL_DEV", "ALLOW_REMOTE_DEV_LOCAL", "INGEST_TOKEN"):
        monkeypatch.delenv("ODDLEAF_" + key, raising=False)
    app = create_app(auth_mode="dev-local")
    transport = httpx.ASGITransport(app=app, client=("203.0.113.5", 4321))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/v1/ingest", json={"events": []})
        assert response.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("peer,expected", [("192.0.2.14", 403), ("192.0.2.15", 200)])
async def test_oidc_console_only_trusts_a_configured_proxy(peer, expected):
    app = create_app(auth_mode="oidc", trusted_proxy_cidrs=["192.0.2.15/32"])
    transport = httpx.ASGITransport(app=app, client=(peer, 4321))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/v1/me", headers={"X-Auth-Request-User": "tester"})
        assert response.status_code == expected


@pytest.mark.asyncio
async def test_console_rejects_cross_site_writes():
    app = create_app(auth_mode="dev-local")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/v1/reset", headers={"Sec-Fetch-Site": "cross-site"})
        assert response.status_code == 403
