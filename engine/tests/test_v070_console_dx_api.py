"""Comprehensive Oddleaf v0.7.0 Console DX API, SQLite WAL Repository, Audit Chain,
Triggers/Dry-Run, HMAC+SSRF Connectors, RBAC/ABAC, Feedback+Undo, SSE, and Static SPA tests.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import httpx
import pytest

from tests.helpers import make_event, make_verified_identity_evidence
from oddleaf_engine.api import create_app
from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.policy import OddleafPolicy
from oddleaf_engine.repository import StateRepository
from oddleaf_engine.schemas import ExtractedID
from oddleaf_engine.triggers import (
    SSRFBlockedError,
    sign_webhook_payload,
    validate_connector_url,
    verify_webhook_signature,
)


def test_sqlite_wal_persistence_and_sha256_audit_chain_tamper_detection(tmp_path: Path) -> None:
    db_file = tmp_path / "oddleaf.db"
    repo = StateRepository(db_file)
    assert repo.health_check() is True

    trg = repo.upsert_trigger(
        {
            "name": "HR Company X Critical",
            "when": {"service": "pocketbase", "min_evidence_bits": 9.0, "has_tenant_org": True},
            "connector_ids": ["con_hr"],
            "action_hint": "page_soc",
        }
    )
    con = repo.upsert_connector(
        {
            "id": "con_hr",
            "name": "Company X Webhook",
            "kind": "webhook",
            "url": "https://hooks.example.com/oddleaf",
            "hmac_secret": "whsec_super_secret_999",
        }
    )
    assert con["has_secret"] is True
    assert "hmac_secret" not in con
    assert "super_secret" not in con["secret_hint"]

    e1 = repo.append_audit(
        operator="sec-lead@acme.io",
        operator_role="admin",
        action="trigger.create",
        resource=trg["id"],
        diff={"enabled": True},
    )
    e2 = repo.append_audit(
        operator="sec-lead@acme.io",
        operator_role="admin",
        action="connector.create",
        resource=con["id"],
        diff={"kind": "webhook"},
    )
    assert e1["seq"] == 1 and e2["seq"] == 2
    assert e2["prev_hash"] == e1["entry_hash"]
    assert repo.verify_chain()["valid"] is True
    repo.close()

    # Re-open from disk and confirm WAL persistence intact
    repo2 = StateRepository(db_file)
    assert len(repo2.list_triggers()) == 1
    assert repo2.get_connector("con_hr", include_secret=True)["hmac_secret"] == "whsec_super_secret_999"  # type: ignore[index]
    v_ok = repo2.verify_chain()
    assert v_ok["valid"] is True and v_ok["count"] == 2 and v_ok["broken_seq"] is None
    repo2.close()

    # Tamper 1 byte in audit_log row seq=2 directly in SQLite -> verify_chain MUST catch seq=2!
    raw_conn = sqlite3.connect(str(db_file))
    raw_conn.execute("UPDATE audit_log SET resource = 'con_TAMPERED' WHERE seq = 2")
    raw_conn.commit()
    raw_conn.close()

    repo3 = StateRepository(db_file)
    v_bad = repo3.verify_chain()
    assert v_bad["valid"] is False
    assert v_bad["broken_seq"] == 2
    repo3.close()


def test_hmac_signing_and_ssrf_defense_blocks_metadata_and_private_ips() -> None:
    body = b'{"event_type":"oddleaf.alert","data":{"id":"alt_1"}}'
    sig, _ = sign_webhook_payload("whsec_test_key", body, ts_s=1_766_000_000)
    assert sig.startswith("t=1766000000,v1=")
    assert verify_webhook_signature("whsec_test_key", body, sig) is True
    assert verify_webhook_signature("wrong_key", body, sig) is False
    assert verify_webhook_signature("whsec_test_key", body + b" ", sig) is False

    # Unconditionally block AWS/GCP/Azure metadata, loopback, RFC1918, and IPv4-mapped IPv6
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://127.0.0.1:8080/hook",
        "http://10.0.0.5/internal",
        "https://192.168.1.10/hook",
        "http://localhost:9000/hook",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_connector_url(bad_url, resolve_dns=False)

    # Enterprise allowlist permits internal CIDR, but STILL unconditionally blocks 169.254.169.254!
    allow = (
        ipaddress.ip_network("10.40.12.0/24"),
        ipaddress.ip_network("169.254.0.0/16"),  # Even if misconfigured, metadata /32 stays blocked!
    )
    host, ips = validate_connector_url("https://10.40.12.5/hec", allowed_cidrs=allow, resolve_dns=False)
    assert host == "10.40.12.5" and ips == ["10.40.12.5"]
    with pytest.raises(SSRFBlockedError):
        validate_connector_url("http://169.254.169.254/latest/meta-data/", allowed_cidrs=allow, resolve_dns=False)


@pytest.mark.asyncio
async def test_v070_dx_endpoints_triggers_connectors_logs_rbac_feedback_undo_and_sse(tmp_path: Path) -> None:
    # Start a tiny local HTTP sink to test signed connector test ping (explicitly allowlisting 127.0.0.1/32)
    received: list[tuple[dict[str, str], bytes]] = []

    class _SinkHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received.append(({k.lower(): v for k, v in self.headers.items()}, raw))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _SinkHandler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        policy = OddleafPolicy(
            trusted_cidrs=(ipaddress.ip_network("10.50.0.0/16"),),
            staff_roles=frozenset({"support"}),
            connector_allowed_cidrs=(ipaddress.ip_network("127.0.0.1/32"),),
        )
        det = BehavioralDetector(DetectorConfig(cooldown_ms=0, policy=policy))
        em = AlertEmitter(log_path=tmp_path / "alerts.ndjson", webhook_urls=[], ring_buffer_size=200)
        repo = StateRepository(tmp_path / "oddleaf.db")
        app = create_app(
            detector=det,
            emitter=em,
            repository=repo,
            auth_mode="local",
            auth_tokens={
                "tok_viewer": ("alice-ro@acme.io", "viewer"),
                "tok_responder": ("soc-oncall@acme.io", "responder"),
                "tok_admin": ("sec-lead@acme.io", "admin"),
            },
            clock_ms=lambda: 1_766_000_005_000,
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            h_view = {"Authorization": "Bearer tok_viewer"}
            h_resp = {"Authorization": "Bearer tok_responder"}
            h_adm = {"Authorization": "Bearer tok_admin"}

            # 1) Unauthenticated rejected (401), /health & /readyz open
            assert (await client.get("/health")).json()["version"] == "0.7.0"
            assert (await client.get("/readyz")).status_code == 200
            assert (await client.get("/v1/me")).status_code == 401
            me_v = (await client.get("/v1/me", headers=h_view)).json()
            assert me_v["role"] == "viewer" and me_v["permissions"]["policy_write"] is False

            # 2) RBAC enforcement: viewer cannot create triggers or submit feedback; responder can't edit policy
            r_forb_trg = await client.post(
                "/v1/triggers",
                headers=h_view,
                json={"name": "Blocked", "when": {"service": "gitea"}, "connector_ids": []},
            )
            assert r_forb_trg.status_code == 403
            r_forb_pol = await client.put(
                "/v1/policy/rbac",
                headers=h_resp,
                json={"staff_roles": ["support", "sre"]},
            )
            assert r_forb_pol.status_code == 403

            # 3) Register authenticated collector + ingest sequential enumeration events -> generates alert + populates /v1/logs
            r_col_hr = await client.post(
                "/v1/identity/collectors",
                headers=h_adm,
                json={
                    "collector_id": "col-hr",
                    "name": "HR Collector",
                    "token": "coltok_hr_secret_5555",
                    "allowed_source_ids": ["oidc-hr"],
                    "allowed_services": ["hr-platform"],
                    "allowed_trust_domains": ["default"],
                },
            )
            assert r_col_hr.status_code == 200
            h_col_hr = {
                "X-Oddleaf-Collector-ID": "col-hr",
                "Authorization": "Bearer coltok_hr_secret_5555",
            }
            ts = 1_766_000_000_000
            batch = [
                make_event(
                    timestamp_ms=ts + i * 200,
                    service="hr-platform",
                    actor_id="tok:enum_hr",
                    client_ip="198.51.100.44",
                    route_template="/api/v1/employees/{int}",
                    extracted_ids=[ExtractedID(slot="path:4", value_hash=f"emp_{i}", kind="int", numeric_value=i + 1)],
                    identity_evidence=make_verified_identity_evidence(
                        service="hr-platform",
                        collector_id="col-hr",
                        source_id="oidc-hr",
                        principal_id="p_enum_hr",
                        credential_id="tok:enum_hr",
                        active_tenant="org:company_x",
                        timestamp_ms=ts + i * 200,
                    ),
                ).model_dump(mode="json")
                for i in range(10)
            ]
            r_ing = await client.post("/v1/ingest", headers=h_col_hr, json={"events": batch})
            assert r_ing.status_code == 200
            assert r_ing.json()["alerts_emitted"] >= 1
            alert_id = r_ing.json()["alert_ids"][0]

            # 4) /v1/logs filtering
            r_logs = await client.get("/v1/logs?service=hr-platform&q=employees&limit=5", headers=h_view)
            assert r_logs.status_code == 200
            assert r_logs.json()["count"] == 5
            assert r_logs.json()["buffer_size"] == 10

            # 5) Admin creates SSRF-checked connector & runs live signed test ping
            r_ssrf = await client.post(
                "/v1/connectors",
                headers=h_adm,
                json={
                    "name": "Evil Metadata",
                    "kind": "webhook",
                    "url": "http://169.254.169.254/latest/meta-data/",
                },
            )
            assert r_ssrf.status_code == 400

            r_con = await client.post(
                "/v1/connectors",
                headers=h_adm,
                json={
                    "name": "Company X Sink",
                    "kind": "webhook",
                    "url": f"http://127.0.0.1:{port}/oddleaf",
                    "hmac_secret": "whsec_live_test_123",
                },
            )
            assert r_con.status_code == 200
            con_id = r_con.json()["id"]
            assert r_con.json()["has_secret"] is True and "hmac_secret" not in r_con.json()

            r_ping = await client.post(f"/v1/connectors/{con_id}/test", headers=h_adm)
            assert r_ping.status_code == 200
            ping_body = r_ping.json()
            assert ping_body["ok"] is True and ping_body["status_code"] == 200
            assert len(received) == 1
            recv_hdrs, recv_raw = received[0]
            assert verify_webhook_signature(
                "whsec_live_test_123", recv_raw, recv_hdrs["x-oddleaf-signature-256"]
            )

            # 6) Trigger create + Dry-Run matching our hr-platform org:company_x alert
            r_trg = await client.post(
                "/v1/triggers",
                headers=h_adm,
                json={
                    "name": "HR Platform -> Company X",
                    "when": {
                        "service": "hr-platform",
                        "min_evidence_bits": 6.5,
                        "categories_any": ["id_enumeration"],
                        "tenant_org_hash": "org:company_x",
                    },
                    "connector_ids": [con_id],
                },
            )
            assert r_trg.status_code == 200
            r_dry = await client.post(
                "/v1/triggers/dry-run",
                headers=h_resp,
                json={"when": r_trg.json()["when"]},
            )
            assert r_dry.status_code == 200
            assert r_dry.json()["matched_count"] >= 1

            # 7) Policy RBAC update + live ABAC predicate evaluation
            r_pol_upd = await client.put(
                "/v1/policy/rbac",
                headers=h_adm,
                json={"trusted_cidrs": ["10.50.0.0/16"], "staff_roles": ["support", "sre"]},
            )
            assert r_pol_upd.status_code == 200
            r_eval_yes = await client.post(
                "/v1/policy/rbac/evaluate",
                headers=h_view,
                json={"jwt_role": "support", "client_ip": "10.50.2.10", "cadence_rpm": 12},
            )
            assert r_eval_yes.json()["matched"] is True
            assert r_eval_yes.json()["effect"]["allow_cross_tenant"] is True
            r_eval_no = await client.post(
                "/v1/policy/rbac/evaluate",
                headers=h_view,
                json={"jwt_role": "support", "client_ip": "198.51.100.1", "cadence_rpm": 12},
            )
            assert r_eval_no.json()["matched"] is False

            # 8) Unified Feedback (confirm_threat pins canary) + Undo reverses cleanly
            r_fb = await client.post(
                "/v1/feedback",
                headers=h_resp,
                json={
                    "alert_id": alert_id,
                    "service": "hr-platform",
                    "actor_id": "tok:enum_hr",
                    "verdict": "confirm_threat",
                    "note": "Confirmed scraper",
                },
            )
            assert r_fb.status_code == 200
            fb_id = r_fb.json()["id"]
            _, cal = det.calibration.get("hr-platform")
            assert any("tok:enum_hr" in name for name, _ in cal.confirmed_canaries)

            r_undo = await client.post(f"/v1/feedback/{fb_id}/undo", headers=h_resp)
            assert r_undo.status_code == 200
            assert r_undo.json()["undone"] is True
            assert not any("tok:enum_hr" in name for name, _ in cal.confirmed_canaries)

            # 9) SHA-256 Audit chain verification
            r_aud = await client.get("/v1/audit", headers=h_view)
            assert r_aud.json()["count"] >= 6
            r_ver = await client.get("/v1/audit/verify", headers=h_view)
            assert r_ver.json()["valid"] is True and r_ver.json()["broken_seq"] is None

            # 10) Multiplexed SSE stream headers & initial calibration frame
            r_sse = await client.get("/v1/stream?once=true", headers=h_view)
            assert r_sse.status_code == 200
            assert "text/event-stream" in r_sse.headers["content-type"]
            assert r_sse.headers["x-accel-buffering"] == "no"
            assert "no-cache" in r_sse.headers["cache-control"]
            assert "event: calibration" in r_sse.text
    finally:
        server.shutdown()
        repo.close()


@pytest.mark.asyncio
async def test_static_console_dist_base_path_injection_assets_and_strict_csp(tmp_path: Path) -> None:
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text(
        '<!doctype html><html><head><title>Oddleaf</title>'
        '<script type="application/json" id="oddleaf-config">{"basePath":""}</script>'
        '</head><body><div id="root"></div></body></html>',
        encoding="utf-8",
    )
    (assets_dir / "app.1234.js").write_text("console.log('oddleaf');", encoding="utf-8")

    app = create_app(
        repository=StateRepository(tmp_path / "spa.db"),
        console_dist=dist_dir,
        base_path="/oddleaf/",
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_root = await client.get("/")
        assert r_root.status_code == 200
        assert '{"basePath":"/oddleaf"}' in r_root.text
        csp = r_root.headers["content-security-policy"]
        assert "script-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp

        r_spa = await client.get("/triggers/builder")
        assert r_spa.status_code == 200
        assert '{"basePath":"/oddleaf"}' in r_spa.text

        r_asset = await client.get("/assets/app.1234.js")
        assert r_asset.status_code == 200
        assert "immutable" in r_asset.headers["cache-control"]

        # API 404s must NOT return index.html
        r_api_404 = await client.get("/v1/does-not-exist")
        assert r_api_404.status_code == 404


@pytest.mark.asyncio
async def test_proxy_auth_mode_fail_closed_and_group_role_mapping(tmp_path: Path) -> None:
    # 1) Fail-closed when ODDLEAF_TRUSTED_PROXY_CIDRS does not include peer IP (127.0.0.1)
    app_closed = create_app(
        repository=StateRepository(tmp_path / "proxy_closed.db"),
        auth_mode="proxy",
        trusted_proxy_cidrs=["10.99.0.0/16"],
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_closed), base_url="http://test") as c1:
        r_deny = await c1.get("/v1/me", headers={"Remote-User": "spoof@evil.io", "Remote-Groups": "admin"})
        assert r_deny.status_code == 403

    # 2) Trusted proxy CIDR (127.0.0.1/32 for ASGITransport) maps Remote-User & Remote-Groups cleanly
    app_ok = create_app(
        repository=StateRepository(tmp_path / "proxy_ok.db"),
        auth_mode="proxy",
        trusted_proxy_cidrs=["127.0.0.1/32"],
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_ok), base_url="http://test") as c2:
        r_me = await c2.get("/v1/me", headers={"Remote-User": "ops@acme.io", "Remote-Groups": "soc,responder"})
        assert r_me.status_code == 200
        assert r_me.json()["operator"] == "ops@acme.io"
        assert r_me.json()["role"] == "responder"
        assert r_me.json()["permissions"]["feedback"] is True
        assert r_me.json()["permissions"]["policy_write"] is False


@pytest.mark.asyncio
async def test_analytics_endpoint_empty_populated_and_abac_effect_summary(tmp_path: Path) -> None:
    repo = StateRepository(tmp_path / "analytics.db")
    det = BehavioralDetector()
    app = create_app(detector=det, repository=repo, auth_mode="dev-local")
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1) Empty state renders clean zeroed analytics & 24 buckets
            r_empty = await client.get("/v1/analytics")
            assert r_empty.status_code == 200
            empty = r_empty.json()
            assert empty["total_events_ingested"] == 0
            assert empty["total_alerts"] == 0
            assert empty["active_services"] == []
            assert empty["identities"] == {
                "total": 0,
                "veteran": 0,
                "established": 0,
                "probation": 0,
                "anonymous": 0,
                "flagged": 0,
            }
            assert empty["sliding_windows"]["total_window_events"] == 0
            assert empty["sliding_windows"]["window_sec"] == 300
            assert len(empty["time_series"]) == 24
            assert all(b["requests"] == 0 and b["alerts"] == 0 and b["errors"] == 0 for b in empty["time_series"])
            assert empty["calibration_health"]["canaries_total"] == 5
            assert empty["setup_checklist"] == {
                "has_traffic": False,
                "has_connectors": False,
                "has_triggers": False,
                "has_policy_rules": False,
            }

            # 2) GET /v1/policy/rbac includes human-readable effect_summary + intact effect dict
            r_pol0 = await client.get("/v1/policy/rbac")
            assert r_pol0.status_code == 200
            rules0 = r_pol0.json()["abac_rules"]
            assert len(rules0) >= 1
            for rule in rules0:
                assert isinstance(rule["effect"], dict)
                assert isinstance(rule["effect_summary"], str) and len(rule["effect_summary"]) > 0

            # Updating custom ABAC rule without effect_summary auto-synthesizes a string summary
            r_pol_put = await client.put(
                "/v1/policy/rbac",
                json={
                    "trusted_cidrs": ["10.50.0.0/16"],
                    "abac_rules": [
                        {
                            "id": "abac-custom-triage",
                            "name": "Custom Triage",
                            "enabled": True,
                            "match": {"jwt_role_in": ["support"], "ip_in_trusted_cidrs": True},
                            "effect": {"allow_cross_tenant": True, "cross_tenant_read_prior_bits": -1.5},
                        }
                    ],
                },
            )
            assert r_pol_put.status_code == 200
            custom_rule = r_pol_put.json()["abac_rules"][0]
            assert custom_rule["effect"]["allow_cross_tenant"] is True
            assert "Treat cross-tenant reads as expected" in custom_rule["effect_summary"]
            assert "Allow" not in custom_rule["effect_summary"]
            assert custom_rule["prior_adjustment_bits"] == -1.5

            # 3) Configure connector & trigger, ingest mixed traffic (anon + established + enumerator alert)
            r_con = await client.post(
                "/v1/connectors",
                json={
                    "name": "SOC Webhook",
                    "kind": "webhook",
                    "url": "https://hooks.example.com/oddleaf",
                },
            )
            assert r_con.status_code == 200
            r_trg = await client.post(
                "/v1/triggers",
                json={
                    "name": "High Severity",
                    "when": {"min_evidence_bits": 6.5},
                    "connector_ids": [r_con.json()["id"]],
                },
            )
            assert r_trg.status_code == 200

            base_ts = 1_760_000_000_000
            events: list[dict[str, object]] = []
            # 1 anonymous visitor
            events.append(
                make_event(
                    timestamp_ms=base_ts,
                    service="billing-api",
                    actor_id="ip:198.51.100.20",
                    actor_type="anonymous",
                    client_ip="198.51.100.20",
                    method="GET",
                    route_template="/api/health",
                    status_code=200,
                    resp_bytes=128,
                ).model_dump(mode="json")
            )
            # 1 established user (30 clean requests -> established cohort)
            for i in range(30):
                events.append(
                    make_event(
                        timestamp_ms=base_ts + (i + 1) * 5_000,
                        service="billing-api",
                        actor_id="tok:est_user",
                        actor_type="api_token",
                        client_ip="203.0.113.10",
                        method="GET",
                        route_template="/api/invoices",
                        status_code=200,
                        resp_bytes=2400,
                    ).model_dump(mode="json")
                )
            # 1 noisy enumerator (probation + flagged + 403 errors)
            for i in range(18):
                events.append(
                    make_event(
                        timestamp_ms=base_ts + 200_000 + i * 2_000,
                        service="billing-api",
                        actor_id="tok:enum_bad",
                        actor_type="api_token",
                        client_ip="198.51.100.99",
                        method="GET",
                        route_template="/api/invoices/{int}",
                        status_code=403 if i % 5 == 0 else 200,
                        resp_bytes=900,
                        extracted_ids=[
                            ExtractedID(
                                slot="path:id",
                                value_hash=f"inv_{i}",
                                kind="int",
                                numeric_value=1000 + i,
                            )
                        ],
                    ).model_dump(mode="json")
                )

            r_ing = await client.post("/v1/ingest", json={"events": events})
            assert r_ing.status_code == 200
            assert r_ing.json()["alerts_emitted"] >= 1

            # 4) Verify populated /v1/analytics
            r_pop = await client.get("/v1/analytics")
            assert r_pop.status_code == 200
            pop = r_pop.json()
            assert pop["total_events_ingested"] == len(events)
            assert pop["total_alerts"] >= 1
            assert pop["avg_process_ms"] >= 0.0
            assert len(pop["active_services"]) == 1
            svc_row = pop["active_services"][0]
            assert svc_row["service"] == "billing-api"
            assert svc_row["events"] == len(events)
            assert svc_row["alerts"] >= 1
            assert svc_row["routes_learned"] >= 3
            assert svc_row["actors"] == 3

            idents = pop["identities"]
            assert idents["total"] == 3
            assert idents["anonymous"] == 1
            assert idents["established"] == 1
            assert idents["probation"] == 1
            assert idents["flagged"] >= 1
            assert idents["veteran"] + idents["established"] + idents["probation"] + idents["anonymous"] == idents["total"]

            sw = pop["sliding_windows"]
            assert sw["total_window_events"] == len(events)
            assert sw["active_actors_in_window"] == 3
            assert sw["routes_learned"] >= 3

            ts = pop["time_series"]
            assert len(ts) == 24
            assert sum(b["requests"] for b in ts) == len(events)
            assert sum(b["errors"] for b in ts) == 4
            assert sum(b["alerts"] for b in ts) >= 1

            ch = pop["calibration_health"]
            assert ch["canaries_passing"] == ch["canaries_total"]
            assert ch["canaries_total"] >= 5

            assert pop["setup_checklist"] == {
                "has_traffic": True,
                "has_connectors": True,
                "has_triggers": True,
                "has_policy_rules": True,
            }
    finally:
        repo.close()


@pytest.mark.asyncio
async def test_analytics_ranges_overview_states_deliveries_and_identity_profiles(tmp_path: Path) -> None:
    import asyncio
    import time

    received: list[bytes] = []

    class _Receiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            received.append(self.rfile.read(length))
            self.send_response(202)
            self.end_headers()
            self.wfile.write(b'{"accepted":true}')

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), _Receiver)
    port = server.server_address[1]
    t = Thread(target=server.serve_forever, daemon=True)
    t.start()

    policy = OddleafPolicy(connector_allowed_cidrs=(ipaddress.ip_network("127.0.0.1/32"),))
    det = BehavioralDetector(config=DetectorConfig(policy=policy))
    repo = StateRepository(tmp_path / "blueprint.db")
    app = create_app(detector=det, repository=repo, auth_mode="dev-local")
    transport = httpx.ASGITransport(app=app)

    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1) State 1: first_run
            r0 = await client.get("/v1/analytics?range=1h")
            assert r0.status_code == 200
            a0 = r0.json()
            assert a0["overview_state"] == "first_run"
            assert a0["last_event_ts_ms"] is None
            assert a0["seconds_since_last_event"] is None
            assert a0["unreviewed_alerts_count"] == 0
            assert a0["range"] == "1h"
            assert len(a0["time_series"]) == 24
            assert a0["identity_coverage"] == {
                "authenticated_requests": 0,
                "unattributed_requests": 0,
                "total_requests": 0,
                "pct": 0.0,
                "with_tenant_org": 0,
            }
            assert a0["routes_summary"] == {"total": 0, "baselined": 0, "learning": 0}
            assert a0["destinations_summary"] == {
                "total": 0,
                "enabled": 0,
                "last_accepted_ms": None,
                "failing_count": 0,
            }

            # 2) Configure webhook connector + test notification -> recorded in GET /v1/deliveries
            r_con = await client.post(
                "/v1/connectors",
                json={
                    "name": "Acme HR Sink",
                    "kind": "webhook",
                    "url": f"http://127.0.0.1:{port}/hook",
                    "hmac_secret": "whsec_blueprint_42",
                },
            )
            assert r_con.status_code == 200
            con_id = r_con.json()["id"]

            r_test = await client.post(f"/v1/connectors/{con_id}/test")
            assert r_test.status_code == 200 and r_test.json()["ok"] is True

            r_deliv1 = await client.get("/v1/deliveries?limit=50")
            assert r_deliv1.status_code == 200
            d1 = r_deliv1.json()
            assert d1["count"] == 1
            assert d1["accepted_count"] == 1
            assert d1["failed_count"] == 0
            assert d1["deliveries"][0]["status"] == "test_accepted"
            assert d1["deliveries"][0]["http_status"] == 202
            assert d1["deliveries"][0]["connector_name"] == "Acme HR Sink"

            # Add trigger so live alert auto-dispatches & records accepted delivery
            r_trg = await client.post(
                "/v1/triggers",
                json={
                    "name": "Acme HR High Priority",
                    "when": {"service": "people-api", "min_evidence_bits": 6.5},
                    "connector_ids": [con_id],
                },
            )
            assert r_trg.status_code == 200

            # Register authenticated collector for verified people-api identity
            r_col_ppl = await client.post(
                "/v1/identity/collectors",
                json={
                    "collector_id": "col-people",
                    "name": "People Collector",
                    "token": "coltok_people_secret_7777",
                    "allowed_source_ids": ["oidc-people"],
                    "allowed_services": ["people-api"],
                    "allowed_trust_domains": ["default"],
                },
            )
            assert r_col_ppl.status_code == 200
            h_col_ppl = {
                "X-Oddleaf-Collector-ID": "col-people",
                "Authorization": "Bearer coltok_people_secret_7777",
            }

            # 3) State 2: traffic_gap (benign events 20 minutes ago, 0 alerts)
            now_ms = int(time.time() * 1000)
            old_ts = now_ms - 20 * 60 * 1000
            gap_events = [
                make_event(
                    timestamp_ms=old_ts - (6 - i) * 10_000,
                    service="people-api",
                    actor_id="tok:alice_hr",
                    actor_type="api_token",
                    client_ip="10.20.1.5",
                    method="GET",
                    route_template="/api/employees",
                    status_code=500 if i == 5 else 200,
                    resp_bytes=2048,
                    latency_ms=24.0,
                    identity_evidence=make_verified_identity_evidence(
                        service="people-api",
                        collector_id="col-people",
                        source_id="oidc-people",
                        principal_id="p_alice_hr",
                        credential_id="tok:alice_hr",
                        roles=["hr_viewer"],
                        active_tenant="org:acme_hr",
                        timestamp_ms=old_ts - (6 - i) * 10_000,
                    ),
                ).model_dump(mode="json")
                for i in range(6)
            ]
            r_gap_ing = await client.post("/v1/ingest", headers=h_col_ppl, json={"events": gap_events})
            assert r_gap_ing.status_code == 200
            assert r_gap_ing.json()["alerts_emitted"] == 0

            r_gap = await client.get("/v1/analytics?range=1h")
            assert r_gap.status_code == 200
            ag = r_gap.json()
            assert ag["overview_state"] == "traffic_gap"
            assert ag["seconds_since_last_event"] is not None and ag["seconds_since_last_event"] >= 1100
            assert any(b["has_gap"] is True for b in ag["time_series"])
            assert sum(b["errors_5xx"] for b in ag["time_series"]) == 1
            assert sum(b["resp_kb"] for b in ag["time_series"]) > 0
            assert any(b["avg_latency_ms"] > 0 for b in ag["time_series"])
            assert ag["identity_coverage"]["authenticated_requests"] == 6
            assert ag["identity_coverage"]["pct"] == 100.0
            assert ag["identity_coverage"]["with_tenant_org"] == 6
            assert ag["routes_summary"]["baselined"] >= 1
            assert ag["destinations_summary"]["total"] == 1
            assert ag["destinations_summary"]["enabled"] == 1
            assert ag["destinations_summary"]["last_accepted_ms"] is not None
            assert ag["destinations_summary"]["failing_count"] == 0

            # Verify all 5 date ranges return 24 well-formed buckets
            for rng in ("15m", "1h", "6h", "24h", "7d"):
                rr = await client.get(f"/v1/analytics?range={rng}")
                assert rr.status_code == 200
                body = rr.json()
                assert body["range"] == rng
                assert len(body["time_series"]) == 24
                sample_b = body["time_series"][0]
                for key in (
                    "ts_ms",
                    "label",
                    "requests",
                    "alerts",
                    "errors_4xx",
                    "errors_5xx",
                    "resp_kb",
                    "avg_latency_ms",
                    "has_gap",
                ):
                    assert key in sample_b

            # 4) State 3: quiet (fresh benign traffic right now, 0 alerts)
            fresh_events = [
                make_event(
                    timestamp_ms=now_ms - 5_000 + i * 1_000,
                    service="people-api",
                    actor_id="tok:alice_hr",
                    actor_type="api_token",
                    client_ip="10.20.1.5",
                    method="GET",
                    route_template="/api/employees",
                    status_code=200,
                    resp_bytes=2048,
                    latency_ms=15.0,
                    identity_evidence=make_verified_identity_evidence(
                        service="people-api",
                        collector_id="col-people",
                        source_id="oidc-people",
                        principal_id="p_alice_hr",
                        credential_id="tok:alice_hr",
                        roles=["hr_viewer"],
                        active_tenant="org:acme_hr",
                        timestamp_ms=now_ms - 5_000 + i * 1_000,
                    ),
                ).model_dump(mode="json")
                for i in range(4)
            ]
            assert (
                await client.post("/v1/ingest", headers=h_col_ppl, json={"events": fresh_events})
            ).status_code == 200
            r_quiet = await client.get("/v1/analytics?range=15m")
            assert r_quiet.status_code == 200
            assert r_quiet.json()["overview_state"] == "quiet"
            assert r_quiet.json()["seconds_since_last_event"] < 60

            # 5) State 4: active_incident -> auto-dispatch webhook -> review -> undo
            attack_events = [
                make_event(
                    timestamp_ms=now_ms + i * 300,
                    service="people-api",
                    actor_id="tok:scraper_x",
                    actor_type="api_token",
                    client_ip="198.51.100.77",
                    method="GET",
                    route_template="/api/employees/{int}",
                    status_code=403 if i % 4 == 0 else 200,
                    resp_bytes=950,
                    latency_ms=12.0,
                    identity_evidence=make_verified_identity_evidence(
                        service="people-api",
                        collector_id="col-people",
                        source_id="oidc-people",
                        principal_id="p_scraper_x",
                        credential_id="tok:scraper_x",
                        roles=["contractor"],
                        active_tenant="org:acme_hr",
                        timestamp_ms=now_ms + i * 300,
                    ),
                    extracted_ids=[
                        ExtractedID(
                            slot="path:id",
                            value_hash=f"emp_{i}",
                            kind="int",
                            numeric_value=5000 + i,
                        )
                    ],
                ).model_dump(mode="json")
                for i in range(18)
            ]
            r_atk = await client.post("/v1/ingest", headers=h_col_ppl, json={"events": attack_events})
            assert r_atk.status_code == 200
            alert_ids = r_atk.json()["alert_ids"]
            assert len(alert_ids) >= 1

            # Wait briefly for background async TriggerDispatcher delivery
            for _ in range(25):
                if len(received) >= 2:
                    break
                await asyncio.sleep(0.05)

            r_inc = await client.get("/v1/analytics?range=1h")
            assert r_inc.status_code == 200
            ainc = r_inc.json()
            assert ainc["overview_state"] == "active_incident"
            assert ainc["unreviewed_alerts_count"] == len(alert_ids)

            r_deliv2 = await client.get("/v1/deliveries?limit=50")
            d2 = r_deliv2.json()
            assert d2["accepted_count"] >= 2
            assert any(item["status"] == "accepted" and item["alert_id"] == alert_ids[0] for item in d2["deliveries"])

            # Reviewing every open alert moves overview_state back to quiet; Undo restores active_incident
            fb_ids: list[str] = []
            for aid in alert_ids:
                rf = await client.post(
                    "/v1/feedback",
                    json={
                        "alert_id": aid,
                        "service": "people-api",
                        "actor_id": "tok:scraper_x",
                        "verdict": "confirm_threat",
                        "note": "Triaged",
                    },
                )
                assert rf.status_code == 200
                fb_ids.append(rf.json()["id"])
            assert (await client.get("/v1/analytics?range=1h")).json()["unreviewed_alerts_count"] == 0
            assert (await client.get("/v1/analytics?range=1h")).json()["overview_state"] == "quiet"

            assert (await client.post(f"/v1/feedback/{fb_ids[0]}/undo")).status_code == 200
            assert (await client.get("/v1/analytics?range=1h")).json()["overview_state"] == "active_incident"

            # 6) Verify GET /v1/actors & GET /v1/profiles/{service}/{actor_id} richness for Identities tab
            r_act = await client.get("/v1/actors?service=people-api")
            assert r_act.status_code == 200
            actors_list = r_act.json()["actors"]
            assert len(actors_list) == 2
            alice = next(a for a in actors_list if a["actor_id"] == "tok:alice_hr")
            assert alice["trust_tier"] in ("veteran", "established", "probation", "anonymous")
            assert alice["verified_role"] == "hr_viewer"
            assert alice["tenant_org_hash"] == "org:acme_hr"
            assert "10.20.1.5" in alice["seen_ips"]
            assert "tok:alice_hr" in alice["linked_tokens"]
            assert isinstance(alice["regimes"], list)

            r_prof = await client.get("/v1/profiles/people-api/tok:scraper_x")
            assert r_prof.status_code == 200
            prof = r_prof.json()
            assert prof["trust_tier"] in ("veteran", "established", "probation", "anonymous")
            assert prof["verified_role"] == "contractor"
            assert prof["tenant_org_hash"] == "org:acme_hr"
            assert "198.51.100.77" in prof["seen_ips"]
            assert isinstance(prof["idor_edges"], list)
            assert len(prof["top_routes"]) >= 1
            assert len(prof["recent_alerts"]) >= 1
    finally:
        server.shutdown()
        repo.close()


@pytest.mark.asyncio
async def test_editorial_redesign_citations_ratios_routes_reconciliation_and_alert_context(
    tmp_path: Path,
) -> None:
    import time

    from oddleaf_engine.schemas import AlertEvent
    from oddleaf_engine.triggers import explain_trigger_match

    det = BehavioralDetector()
    em = AlertEmitter(log_to_stdout=False)
    repo = StateRepository(tmp_path / "editorial.db")
    app = create_app(detector=det, emitter=em, repository=repo, auth_mode="dev-local")
    transport = httpx.ASGITransport(app=app)

    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            now_ms = int(time.time() * 1000)
            # 1) Warm baseline on pocketbase /api/collections/invoices/records with varied sizes
            #    so p50 (~3800B) and p90 (~4320B) are distinct, plus 1 anonymous request on a learning route.
            sizes = [3600, 3700, 3800, 3800, 3900, 4100, 4320, 4320]
            warm_events = []
            for idx, sz in enumerate(sizes):
                warm_events.append(
                    make_event(
                        timestamp_ms=now_ms - 120_000 + idx * 4_000,
                        service="pocketbase",
                        actor_id=f"tok:user_{idx % 4}",
                        actor_type="api_token",
                        client_ip=f"10.10.{idx}.5",
                        user_agent="Mozilla/5.0 Chrome/131.0",
                        header_fingerprint=f"hdr:u{idx}",
                        method="GET",
                        route_template="/api/collections/invoices/records",
                        status_code=200,
                        resp_bytes=sz,
                        requested_page_size=10,
                        jwt_org_hash="org:acme",
                    ).model_dump(mode="json")
                )
            # Learning route (< 5 samples) + anonymous request for unattributed_requests check
            warm_events.append(
                make_event(
                    timestamp_ms=now_ms - 60_000,
                    service="pocketbase",
                    actor_id="ip:198.51.100.5",
                    actor_type="anonymous",
                    client_ip="198.51.100.5",
                    user_agent="curl/8.4.0",
                    method="GET",
                    route_template="/api/health",
                    status_code=200,
                    resp_bytes=120,
                ).model_dump(mode="json")
            )
            r_warm = await client.post("/v1/ingest", json={"events": warm_events})
            assert r_warm.status_code == 200

            # 2) Trigger a bulk invoice read (34,800 B, perPage=50) -> verify honest p50 vs p90 ratios + citations
            spike_ev = make_event(
                timestamp_ms=now_ms - 20_000,
                service="pocketbase",
                actor_id="tok:fresh_scraper",
                actor_type="api_token",
                client_ip="198.51.100.88",
                user_agent="python-httpx/0.27.0",
                header_fingerprint="hdr:py_atk",
                method="GET",
                route_template="/api/collections/invoices/records",
                status_code=200,
                resp_bytes=34_800,
                requested_page_size=50,
                jwt_org_hash="org:acme",
            )
            r_spike = await client.post("/v1/ingest", json={"events": [spike_ev.model_dump(mode="json")]})
            assert r_spike.status_code == 200
            assert r_spike.json()["alerts_emitted"] == 1
            pb_alert_id = r_spike.json()["alert_ids"][0]

            r_evs = await client.get("/v1/events?service=pocketbase")
            assert r_evs.status_code == 200
            pb_al = r_evs.json()["events"][0]
            sigs = pb_al["signals"]
            assert sigs["cited_event_id"] == spike_ev.event_id
            assert sigs["cited_method"] == "GET"
            assert sigs["cited_route_template"] == "/api/collections/invoices/records"
            assert sigs["cited_status_code"] == 200
            assert sigs["cited_resp_bytes"] == 34_800
            assert sigs["cited_client_ip"] == "198.51.100.88"
            assert sigs["cited_user_agent"] == "python-httpx/0.27.0"
            assert sigs["cited_timestamp_ms"] == spike_ev.timestamp_ms
            assert sigs["route_clean_samples"] >= 8
            assert sigs["route_page_clean_samples"] >= 8
            assert sigs["route_window_sec"] == 300
            assert isinstance(sigs["baseline_seen_ips"], list)
            assert isinstance(sigs["baseline_seen_uas"], list)
            # Honest ratios: route_byte_vs_p50 != route_byte_vs_p90 when p50 < p90
            p50 = float(sigs["route_clean_p50_bytes"])
            p90 = float(sigs["route_clean_p90_bytes"])
            assert p50 > 0 and p90 > p50
            assert sigs["route_byte_vs_p50"] == round(34_800 / p50, 2)
            assert sigs["route_byte_vs_p90"] == round(34_800 / p90, 2)
            assert sigs["route_byte_vs_p50"] > sigs["route_byte_vs_p90"]
            # Enriched delivery_summary & verdict on /v1/events
            assert pb_al["delivery_summary"] == {
                "status": "unmatched",
                "http_status": None,
                "connector_name": None,
                "ts_ms": None,
                "count": 0,
            }
            assert pb_al["verdict"] is None

            # 3) Reconcile calibration.snapshot().routes and analytics.routes_list with routes_summary
            r_cal = await client.get("/v1/calibration?service=pocketbase")
            assert r_cal.status_code == 200
            cal_svc = r_cal.json()["services"]["pocketbase"]
            assert isinstance(cal_svc["routes"], list)
            assert len(cal_svc["routes"]) == cal_svc["tracked_routes_count"]
            assert all("baselined" in r for r in cal_svc["routes"])

            r_ana = await client.get("/v1/analytics?service=pocketbase&range=1h")
            assert r_ana.status_code == 200
            ana = r_ana.json()
            assert ana["routes_summary"]["total"] == len(ana["routes_list"])
            assert ana["routes_summary"]["baselined"] == sum(1 for r in ana["routes_list"] if r["baselined"])
            assert ana["routes_summary"]["learning"] == sum(1 for r in ana["routes_list"] if not r["baselined"])
            assert ana["identity_coverage"]["unattributed_requests"] == 1
            assert ana["active_services"][0]["unattributed_requests"] == 1

            # 4) Actors & Profile expose seen_uas and descriptive regimes
            r_act = await client.get("/v1/actors?service=pocketbase")
            assert r_act.status_code == 200
            actor_row = next(a for a in r_act.json()["actors"] if a["actor_id"] == "tok:fresh_scraper")
            assert "python-httpx/0.27.0" in actor_row["seen_uas"]
            r_prof = await client.get("/v1/profiles/pocketbase/tok:fresh_scraper")
            assert r_prof.status_code == 200
            assert "python-httpx/0.27.0" in r_prof.json()["seen_uas"]

            # 5) Create connectors & triggers to test read-only routing_preview & is_test flag
            r_con = await client.post(
                "/v1/connectors",
                json={
                    "name": "Acme SOC Sink",
                    "kind": "ndjson",
                    "url": "https://hooks.example.com/soc",
                },
            )
            assert r_con.status_code == 200
            con_id = r_con.json()["id"]

            # Test ping -> is_test=True in GET /v1/deliveries
            r_ping = await client.post(f"/v1/connectors/{con_id}/test")
            assert r_ping.status_code == 200
            r_deliv = await client.get("/v1/deliveries?limit=20")
            assert r_deliv.status_code == 200
            assert r_deliv.json()["deliveries"][0]["is_test"] is True

            # Rule 1: Service mismatch for gitea (requires pocketbase)
            r_t1 = await client.post(
                "/v1/triggers",
                json={
                    "name": "PocketBase SOC",
                    "when": {"service": "pocketbase", "min_evidence_bits": 6.0},
                    "connector_ids": [con_id],
                },
            )
            # Rule 2: Matches gitea conditions, ZERO destinations selected
            r_t2 = await client.post(
                "/v1/triggers",
                json={
                    "name": "Gitea Unwired Draft",
                    "when": {"service": "gitea", "min_evidence_bits": 5.0},
                    "connector_ids": [],
                },
            )
            # Rule 3: Disabled rule
            r_t3 = await client.post(
                "/v1/triggers",
                json={
                    "name": "Disabled Rule",
                    "enabled": False,
                    "when": {"service": "gitea"},
                    "connector_ids": [con_id],
                },
            )
            assert r_t1.status_code == 200 and r_t2.status_code == 200 and r_t3.status_code == 200

            # Direct unit check of explain_trigger_match on gitea alert
            gitea_alert_1 = AlertEvent(
                alert_id="alt_gitea_ctx_1",
                timestamp_ms=now_ms - 5_000,
                service="gitea",
                actor_id="tok:dev_dana",
                severity="critical",
                risk_score=88.0,
                confidence=0.92,
                categories=["context_shift", "error_probing"],
                summary="Gitea denied export burst",
                signals={
                    "evidence_bits": 14.5,
                    "tenant_org_hash": "org:acme",
                    "context_shift_flags": ["new_subnet", "new_ua_family"],
                    "cited_event_id": "ev_gitea_target",
                    "cited_route_template": "/api/v1/admin/export_3",
                    "cited_status_code": 403,
                    "cited_resp_bytes": 240,
                },
                sample_routes=["/api/v1/admin/export_3"],
                recommended_hook_action="revoke_token",
            )
            # Same (service, actor, tenant) earlier alert -> MUST appear in comparable_alerts
            gitea_alert_same_tenant = AlertEvent(
                alert_id="alt_gitea_ctx_earlier",
                timestamp_ms=now_ms - 9_000,
                service="gitea",
                actor_id="tok:dev_dana",
                severity="high",
                risk_score=74.0,
                confidence=0.86,
                categories=["context_shift"],
                summary="Earlier gitea alert",
                signals={
                    "evidence_bits": 10.2,
                    "tenant_org_hash": "org:acme",
                    "context_shift_flags": ["new_subnet"],
                    "cited_event_id": "ev_gitea_earlier",
                    "cited_route_template": "/api/v1/admin/export_1",
                    "cited_status_code": 403,
                    "cited_resp_bytes": 240,
                },
                sample_routes=["/api/v1/admin/export_1"],
                recommended_hook_action="step_up_auth",
            )
            # Same (service, actor) but DIFFERENT tenant -> MUST NEVER appear in comparable_alerts!
            gitea_alert_other_tenant = AlertEvent(
                alert_id="alt_gitea_other_tenant",
                timestamp_ms=now_ms - 7_000,
                service="gitea",
                actor_id="tok:dev_dana",
                severity="high",
                risk_score=76.0,
                confidence=0.88,
                categories=["context_shift"],
                summary="Different tenant alert",
                signals={
                    "evidence_bits": 11.0,
                    "tenant_org_hash": "org:other_corp",
                    "context_shift_flags": ["new_subnet"],
                    "cited_event_id": "ev_gitea_other",
                },
                sample_routes=["/api/v1/admin/export_2"],
                recommended_hook_action="step_up_auth",
            )
            # Legacy alert without cited_event_id & no matching log -> reliable_association=False
            legacy_alert = AlertEvent(
                alert_id="alt_legacy_no_cite",
                timestamp_ms=now_ms - 45_000,
                service="gitea",
                actor_id="tok:legacy_user",
                severity="medium",
                risk_score=58.0,
                confidence=0.72,
                categories=["error_probing"],
                summary="Legacy alert without cited_event_id",
                signals={"evidence_bits": 7.4},
                sample_routes=["/api/v1/repos"],
                recommended_hook_action="observe",
            )
            for al in (gitea_alert_same_tenant, gitea_alert_other_tenant, gitea_alert_1, legacy_alert):
                em.emit(al)

            # Seed matching recent_logs rows for tok:dev_dana:
            # - 15 benign rows 2 hours earlier (MUST be excluded from incident-window items!)
            # - 1 benign row 30s earlier (within ±60s, MUST NOT inflate denied burst span_ms!)
            # - 6 denied export rows spanning exactly 4,000ms (including earlier, target, after)
            old_benign_logs = [
                {
                    "event_id": f"ev_gitea_old_{i}",
                    "timestamp_ms": now_ms - 7_200_000 + i * 5_000,
                    "service": "gitea",
                    "actor_id": "tok:dev_dana",
                    "actor_type": "api_token",
                    "client_ip": "10.50.3.21",
                    "method": "GET",
                    "route_template": "/api/v1/user/repos",
                    "status_code": 200,
                    "resp_bytes": 1800,
                    "latency_ms": 14.0,
                    "alert_id": None,
                }
                for i in range(15)
            ]
            app.state.recent_logs.extend(
                old_benign_logs
                + [
                    {
                        "event_id": "ev_gitea_benign_30s",
                        "timestamp_ms": now_ms - 39_000,
                        "service": "gitea",
                        "actor_id": "tok:dev_dana",
                        "actor_type": "api_token",
                        "client_ip": "10.50.3.21",
                        "method": "GET",
                        "route_template": "/api/v1/issues",
                        "status_code": 200,
                        "resp_bytes": 1400,
                        "latency_ms": 12.0,
                        "alert_id": None,
                    },
                    {
                        "event_id": "ev_gitea_earlier",
                        "timestamp_ms": now_ms - 7_000,
                        "service": "gitea",
                        "actor_id": "tok:dev_dana",
                        "actor_type": "api_token",
                        "client_ip": "198.51.100.44",
                        "method": "GET",
                        "route_template": "/api/v1/admin/export_1",
                        "status_code": 403,
                        "resp_bytes": 240,
                        "latency_ms": 9.0,
                        "alert_id": "alt_gitea_ctx_earlier",
                    },
                    {
                        "event_id": "ev_gitea_mid_2",
                        "timestamp_ms": now_ms - 6_000,
                        "service": "gitea",
                        "actor_id": "tok:dev_dana",
                        "actor_type": "api_token",
                        "client_ip": "198.51.100.44",
                        "method": "GET",
                        "route_template": "/api/v1/admin/export_2",
                        "status_code": 403,
                        "resp_bytes": 240,
                        "latency_ms": 9.0,
                        "alert_id": None,
                    },
                    {
                        "event_id": "ev_gitea_target",
                        "timestamp_ms": now_ms - 5_000,
                        "service": "gitea",
                        "actor_id": "tok:dev_dana",
                        "actor_type": "api_token",
                        "client_ip": "198.51.100.44",
                        "method": "GET",
                        "route_template": "/api/v1/admin/export_3",
                        "status_code": 403,
                        "resp_bytes": 240,
                        "latency_ms": 11.0,
                        "alert_id": "alt_gitea_ctx_1",
                    },
                    {
                        "event_id": "ev_gitea_after",
                        "timestamp_ms": now_ms - 3_000,
                        "service": "gitea",
                        "actor_id": "tok:dev_dana",
                        "actor_type": "api_token",
                        "client_ip": "198.51.100.44",
                        "method": "GET",
                        "route_template": "/api/v1/admin/export_4",
                        "status_code": 403,
                        "resp_bytes": 240,
                        "latency_ms": 10.0,
                        "alert_id": None,
                    },
                ]
            )

            deliv_count_before = repo.list_deliveries(limit=100)["count"]
            r_ctx = await client.get("/v1/alerts/alt_gitea_ctx_1/context")
            assert r_ctx.status_code == 200
            ctx = r_ctx.json()

            # Strictly read-only: ZERO deliveries recorded by calling /context!
            assert repo.list_deliveries(limit=100)["count"] == deliv_count_before
            assert ctx["routing_preview"]["preview_only"] is True
            assert ctx["routing_preview"]["nothing_sent"] is True
            assert ctx["actor_context"]["tenant_org_hash"] == "org:acme"

            rules_by_name = {r["trigger_name"]: r for r in ctx["routing_preview"]["rules"]}
            assert rules_by_name["PocketBase SOC"]["matched"] is False
            assert rules_by_name["PocketBase SOC"]["result_label"] == "Service mismatch"
            assert rules_by_name["PocketBase SOC"]["mismatches"][0] == {
                "field": "service",
                "label": "Service mismatch",
                "required": "pocketbase",
                "actual": "gitea",
            }
            assert rules_by_name["Gitea Unwired Draft"]["conditions_matched"] is True
            assert rules_by_name["Gitea Unwired Draft"]["has_destinations"] is False
            assert rules_by_name["Gitea Unwired Draft"]["matched"] is False
            assert rules_by_name["Gitea Unwired Draft"]["result_label"] == "Conditions match · No destination selected"
            assert rules_by_name["Disabled Rule"]["result_label"] == "Rule disabled"

            # Direct positive match check on PocketBase alert via explain_trigger_match
            pb_preview = explain_trigger_match(
                r_t1.json(),
                next(a for a in em.query_events(limit=50) if a.alert_id == pb_alert_id),
                {con_id: r_con.json()},
            )
            assert pb_preview["matched"] is True
            assert pb_preview["result_label"] == "Matches · Acme SOC Sink"

            # Related requests: incident-windowed (<=8 rows, excludes 2h-old benign rows!)
            # + denied burst span_ms == 4_000 (not 36_000!)
            rel = ctx["related_requests"]
            assert rel["reliable_association"] is True
            assert rel["total_related_count"] == 20
            assert len(rel["items"]) == 5
            assert all(not it["event_id"].startswith("ev_gitea_old_") for it in rel["items"])
            assert [it["relation"] for it in rel["items"]] == [
                "before_alert",
                "earlier_alert",
                "before_alert",
                "this_alert",
                "after_alert",
            ]
            assert rel["items"][1]["linked_alert_id"] == "alt_gitea_ctx_earlier"
            assert rel["items"][3]["linked_alert_id"] == "alt_gitea_ctx_1"
            assert rel["burst_summary"]["denied_count"] == 4
            assert rel["burst_summary"]["span_ms"] == 4_000
            assert rel["burst_summary"]["denied_span_ms"] == 4_000

            # Comparable alerts: strict tenant isolation!
            comp = ctx["comparable_alerts"]
            assert [c["alert_id"] for c in comp] == ["alt_gitea_ctx_earlier"]
            assert comp[0]["shared_categories"] == ["context_shift"]
            assert comp[0]["added_categories"] == ["error_probing"]
            assert comp[0]["removed_categories"] == []
            assert comp[0]["shared_context_flags"] == ["new_subnet"]
            assert comp[0]["added_context_flags"] == ["new_ua_family"]

            # Legacy alert without matching cited_event_id -> reliable_association=False
            r_leg = await client.get("/v1/alerts/alt_legacy_no_cite/context")
            assert r_leg.status_code == 200
            assert r_leg.json()["related_requests"]["reliable_association"] is False
    finally:
        repo.close()
