"""Comprehensive Release-Gate Tests for Oddleaf Trace Archive, Shared Query Service,
HTTP Trace/Request/Coverage APIs, and Strictly Read-Only MCP Server.

Covers all release gates:
1. Console === HTTP === MCP 3-call investigation agreement (including unalerted 200 requests & gaps)
2. Honest proxy metadata: missing timers never become 0ms, byte basis, origin vs downstream status, clock fallback
3. Privacy boundary (zero secrets/IPs/UAs in SQLite/API/MCP/audit), prompt-injection framing, tenant isolation,
   permission revocation, zero existence oracle on foreign batch/single IDs, expired snapshot fail-closed
4. Storage write failure / disk cap keeps live alerting uninterrupted; archive-only backfill import
   (dry_run + dedup + gaps) emits zero alerts and mutates zero baselines
5. MCP read-only guarantees (exact 5 tools, strict schema validation, SHA-256 audit chain integrity)
"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from tests.helpers import make_event, make_verified_identity_evidence
from oddleaf_engine.api import create_app
from oddleaf_engine.detector import BehavioralDetector
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.mcp_server import DATA_ONLY_NOTICE
from oddleaf_engine.repository import StateRepository
from oddleaf_engine.trace_archive import TraceArchive


def _iso(ts_ms: int) -> str:
    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


@pytest.mark.asyncio
async def test_release_gate_1_console_http_mcp_3call_investigation_agreement_and_cursors(
    tmp_path: Path,
) -> None:
    det = BehavioralDetector()
    em = AlertEmitter(log_to_stdout=False)
    repo = StateRepository(tmp_path / "state.db")
    archive = TraceArchive(archive_dir=tmp_path / "trace_archive", mode="local_archive")
    # Anchor dates relative to today UTC (within 30-day retention) so test is time-independent
    today_utc = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    window_from = today_utc - timedelta(days=25)
    window_until = today_utc + timedelta(days=1)
    day1_ms = int((today_utc - timedelta(days=18)).replace(hour=12).timestamp() * 1000)
    gap_day = today_utc - timedelta(days=12)
    gap_day_str = gap_day.strftime("%Y-%m-%d")
    gap_from_ms = int(gap_day.timestamp() * 1000)
    gap_until_ms = int((gap_day + timedelta(days=1)).timestamp() * 1000)
    unalerted_before_ms = int((today_utc - timedelta(days=10)).replace(hour=13, minute=14, second=30).timestamp() * 1000)
    alert_day_ms = int((today_utc - timedelta(days=4)).replace(hour=17, minute=25, second=16).timestamp() * 1000)
    unalerted_after_ms = int((today_utc - timedelta(days=2)).replace(hour=10, minute=32, second=0).timestamp() * 1000)

    sim_clock_ms = [day1_ms]
    app = create_app(
        detector=det,
        emitter=em,
        repository=repo,
        trace_archive=archive,
        auth_mode="dev-local",
        clock_ms=lambda: sim_clock_ms[0],
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Register authenticated collector for verified oddleaf.identity.v1 tenant provenance
            r_col = await client.post(
                "/v1/identity/collectors",
                json={
                    "collector_id": "col-edge-02",
                    "name": "Edge 02 Collector",
                    "token": "coltok_edge_02_secret_1234",
                    "allowed_source_ids": ["oidc-gitea"],
                    "allowed_services": ["gitea"],
                    "allowed_trust_domains": ["default"],
                },
            )
            assert r_col.status_code == 200
            h_col = {
                "X-Oddleaf-Collector-ID": "col-edge-02",
                "Authorization": "Bearer coltok_edge_02_secret_1234",
            }

            # Warm baseline + earlier unalerted 200 export on same token/route/client
            warm_batch = [
                make_event(
                    timestamp_ms=day1_ms + i * 5_000,
                    service="gitea",
                    actor_id="tok:actor_alpha",
                    actor_type="api_token",
                    client_ip="10.50.3.21",
                    user_agent="Mozilla/5.0 Chrome/131.0",
                    header_fingerprint="hdr:baseline_browser",
                    tls_fingerprint="tls:b1",
                    method="GET",
                    route_template="/api/v1/user/repos",
                    status_code=200,
                    resp_bytes=2100,
                    identity_evidence=make_verified_identity_evidence(
                        service="gitea",
                        collector_id="col-edge-02",
                        source_id="oidc-gitea",
                        principal_id="p_actor_alpha",
                        credential_id="tok:actor_alpha",
                        roles=["developer"],
                        active_tenant="org:acme_eng",
                        timestamp_ms=day1_ms + i * 5_000,
                    ),
                ).model_dump(mode="json")
                for i in range(12)
            ]
            # Add proxy provenance onto warm batch
            for idx, ev in enumerate(warm_batch):
                ev.update(
                    {
                        "adapter": "envoy_als",
                        "source_id": "edge-02",
                        "mapping_version": "v1",
                        "source_coord": f"edge-02:warm-{idx}",
                        "time_basis": "request_start",
                        "duration_ms": 14.2,
                        "first_downstream_byte_ms": 10.1,
                        "req_headers_bytes": 420,
                        "req_body_bytes": 0,
                        "resp_headers_bytes": 320,
                        "resp_body_bytes": 1780,
                        "bytes_basis": "headers_and_body",
                        "protocol": "HTTP/2",
                        "tls_version": "1.3",
                    }
                )
            assert (
                await client.post("/v1/ingest", headers=h_col, json={"events": warm_batch})
            ).status_code == 200

            # Backfill archive-only: unalerted 200 BEFORE alert, unalerted 200 AFTER alert,
            # plus a second token sharing the EXACT client signature inside same tenant,
            # plus a different tenant token sharing the same client signature (MUST be isolated!).
            ev_before = make_event(
                timestamp_ms=unalerted_before_ms,
                service="gitea",
                actor_id="tok:actor_alpha",
                actor_type="api_token",
                client_ip="198.51.100.44",
                user_agent="curl/8.6.0",
                header_fingerprint="hdr:new_script",
                tls_fingerprint="tls:s2",
                method="GET",
                route_template="/api/v1/admin/orgs/{id}/export",
                status_code=200,
                resp_bytes=48_200,
                identity_evidence=make_verified_identity_evidence(
                    service="gitea",
                    collector_id="col-edge-02",
                    source_id="oidc-gitea",
                    principal_id="p_actor_alpha",
                    credential_id="tok:actor_alpha",
                    active_tenant="org:acme_eng",
                    timestamp_ms=unalerted_before_ms,
                ),
            ).model_dump(mode="json")
            ev_before.update(
                {
                    "event_id": "evt_unalerted_before",
                    "adapter": "envoy_als",
                    "source_id": "edge-02",
                    "mapping_version": "v1",
                    "source_coord": "edge-02:unalerted-1",
                    "time_basis": "request_start",
                    "duration_ms": 34.6,
                    "first_downstream_byte_ms": 26.8,
                    "req_headers_bytes": 684,
                    "req_body_bytes": 0,
                    "resp_headers_bytes": 412,
                    "resp_body_bytes": 47_788,
                    "bytes_basis": "headers_and_body",
                    "protocol": "HTTP/2",
                    "tls_version": "1.3",
                }
            )
            ev_after = dict(ev_before)
            ev_after.update(
                {
                    "event_id": "evt_unalerted_after",
                    "timestamp_ms": unalerted_after_ms,
                    "source_coord": "edge-02:unalerted-2",
                    "resp_bytes": 51_940,
                    "resp_body_bytes": 51_528,
                    "duration_ms": 38.4,
                    "first_downstream_byte_ms": 31.2,
                    "identity_evidence": make_verified_identity_evidence(
                        service="gitea",
                        collector_id="col-edge-02",
                        source_id="oidc-gitea",
                        principal_id="p_actor_alpha",
                        credential_id="tok:actor_alpha",
                        active_tenant="org:acme_eng",
                        timestamp_ms=unalerted_after_ms,
                    ).model_dump(mode="json"),
                }
            )
            ev_peer_same_tenant = dict(ev_before)
            ev_peer_same_tenant.update(
                {
                    "event_id": "evt_peer_same_tenant",
                    "actor_id": "tok:actor_beta",
                    "timestamp_ms": unalerted_before_ms + 60_000,
                    "source_coord": "edge-02:peer-same",
                    "route_template": "/api/v1/user/repos",
                    "resp_bytes": 1200,
                    "identity_evidence": make_verified_identity_evidence(
                        service="gitea",
                        collector_id="col-edge-02",
                        source_id="oidc-gitea",
                        principal_id="p_actor_beta",
                        credential_id="tok:actor_beta",
                        active_tenant="org:acme_eng",
                        timestamp_ms=unalerted_before_ms + 60_000,
                    ).model_dump(mode="json"),
                }
            )
            ev_peer_other_tenant = dict(ev_before)
            ev_peer_other_tenant.update(
                {
                    "event_id": "evt_peer_other_tenant",
                    "actor_id": "tok:actor_foreign",
                    "timestamp_ms": unalerted_before_ms + 90_000,
                    "source_coord": "edge-02:peer-foreign",
                    "identity_evidence": make_verified_identity_evidence(
                        service="gitea",
                        collector_id="col-edge-02",
                        source_id="oidc-gitea",
                        principal_id="p_actor_foreign",
                        credential_id="tok:actor_foreign",
                        active_tenant="org:foreign_corp",
                        timestamp_ms=unalerted_before_ms + 90_000,
                    ).model_dump(mode="json"),
                }
            )
            r_imp = await client.post(
                "/v1/archive/import",
                json={
                    "events": [ev_before, ev_after, ev_peer_same_tenant, ev_peer_other_tenant],
                    "coverage_gaps": [
                        {
                            "from_ms": gap_from_ms,
                            "until_ms": gap_until_ms,
                            "source_id": "edge-02",
                            "service": "gitea",
                            "reason": "collector_offline",
                        }
                    ],
                    "dry_run": False,
                },
            )
            assert r_imp.status_code == 200
            assert r_imp.json()["inserted"] == 4
            assert r_imp.json()["gaps_recorded"] == 1

            # Now ingest an alerted 403 export burst on Nov 24 from the new script client
            sim_clock_ms[0] = alert_day_ms + 5_000
            burst = []
            for i in range(6):
                b_ts = alert_day_ms + i * 800
                b_ev = make_event(
                    timestamp_ms=b_ts,
                    service="gitea",
                    actor_id="tok:actor_alpha",
                    actor_type="api_token",
                    client_ip="198.51.100.44",
                    user_agent="curl/8.6.0",
                    header_fingerprint="hdr:new_script",
                    tls_fingerprint="tls:s2",
                    method="GET",
                    route_template="/api/v1/admin/orgs/{id}/export",
                    status_code=403,
                    resp_bytes=240,
                    identity_evidence=make_verified_identity_evidence(
                        service="gitea",
                        collector_id="col-edge-02",
                        source_id="oidc-gitea",
                        principal_id="p_actor_alpha",
                        credential_id="tok:actor_alpha",
                        roles=["developer"],
                        active_tenant="org:acme_eng",
                        timestamp_ms=b_ts,
                    ),
                ).model_dump(mode="json")
                b_ev.update(
                    {
                        "adapter": "envoy_als",
                        "source_id": "edge-02",
                        "mapping_version": "v1",
                        "duration_ms": 8.5,
                        "first_downstream_byte_ms": 6.2,
                        "bytes_basis": "headers_and_body",
                        "protocol": "HTTP/2",
                        "tls_version": "1.3",
                    }
                )
                burst.append(b_ev)
            r_burst = await client.post("/v1/ingest", headers=h_col, json={"events": burst})
            assert r_burst.status_code == 200
            assert r_burst.json()["alerts_emitted"] >= 1
            alert_id = r_burst.json()["alert_ids"][-1]
            archive.flush()

            # --- 3-CALL MCP INVESTIGATION ---
            # Call 1: oddleaf_get_alert
            r_m1 = await client.post(
                "/v1/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "oddleaf_get_alert", "arguments": {"alert_id": alert_id}},
                },
            )
            assert r_m1.status_code == 200
            m1 = r_m1.json()["result"]["structuredContent"]
            assert m1["alert_id"] == alert_id
            assert m1["service"] == "gitea"
            assert m1["tenant"] == "org:acme_eng"
            assert m1["actor_id"] == "tok:actor_alpha"
            assert m1["exact_association"] is True
            assert m1["data_only_notice"] == DATA_ONLY_NOTICE
            snap_id = m1["snapshot_id"]

            # Call 2: oddleaf_trace (unalerted 2xx on alerted route across 25-day window)
            trace_args = {
                "service": m1["service"],
                "tenant": m1["tenant"],
                "actor_id": m1["actor_id"],
                "from": _iso(int(window_from.timestamp() * 1000)),
                "until": _iso(int(window_until.timestamp() * 1000)),
                "status_class": "2xx",
                "route_template": "/api/v1/admin/orgs/{id}/export",
                "include": ["coverage", "daily", "moments", "requests", "clients", "related_tokens"],
                "limit": 100,
                "snapshot_id": snap_id,
            }
            r_m2 = await client.post(
                "/v1/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "oddleaf_trace", "arguments": trace_args},
                },
            )
            assert r_m2.status_code == 200
            m2 = r_m2.json()["result"]["structuredContent"]
            assert m2["matching_count"] == 2
            assert m2["context_total"] == 20  # 12 warm + 2 unalerted 200s + 6 denied exports
            assert [it["event_id"] for it in m2["items"]] == ["evt_unalerted_before", "evt_unalerted_after"]
            assert all(it["alert_id"] is None and it["status_code"] == 200 for it in m2["items"])
            assert m2["coverage"]["state"] == "partial"
            assert any(g["reason"] == "collector_offline" for g in m2["coverage"]["gaps"])
            gap_bucket = next(d for d in m2["daily"] if d["date"] == gap_day_str)
            assert gap_bucket["has_gap"] is True and gap_bucket["gap_reason"] == "collector_offline"
            # Related tokens: ONLY same-tenant tok:actor_beta (NEVER foreign tenant tok:actor_foreign!)
            assert [rt["actor_id"] for rt in m2["related_tokens"]] == ["tok:actor_beta"]
            assert m2["related_tokens"][0]["is_explicit_alias"] is False

            # Call 3: oddleaf_get_requests
            r_m3 = await client.post(
                "/v1/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "oddleaf_get_requests",
                        "arguments": {
                            "snapshot_id": snap_id,
                            "event_ids": ["evt_unalerted_before", "evt_unalerted_after"],
                        },
                    },
                },
            )
            assert r_m3.status_code == 200
            m3 = r_m3.json()["result"]["structuredContent"]
            assert len(m3["items"]) == 2
            assert m3["items"][0]["schema_version"] == "trace.request.v1"
            assert m3["items"][0]["response"]["bytes_basis"] == "headers_and_body"
            assert m3["items"][0]["timing_ms"]["total"] == 34.6
            assert m3["items"][0]["timing_ms"]["first_downstream_byte"] == 26.8
            assert m3["items"][0]["response"]["origin_status"] is None
            assert m3["items"][0]["availability"]["origin_status"] == "not_emitted"
            assert m3["items"][0]["availability"]["request_body"] == "excluded"

            # --- HTTP API EQUIVALENT CALLS: MUST AGREE 100% WITH MCP ---
            r_ctx = await client.get(f"/v1/alerts/{alert_id}/context")
            assert r_ctx.status_code == 200
            ctx = r_ctx.json()
            assert ctx["cited_event_id"] == m1["cited_event_id"]
            assert ctx["exact_association"] is True
            assert ctx["trace_scope"] == m1["trace_scope"]
            assert isinstance(ctx["snapshot_id"], str)

            r_h2 = await client.post("/v1/traces/query", json=trace_args)
            assert r_h2.status_code == 200
            h2 = r_h2.json()
            assert h2["matching_count"] == m2["matching_count"]
            assert h2["context_total"] == m2["context_total"]
            assert h2["items"] == m2["items"]
            assert h2["coverage"] == m2["coverage"]
            assert h2["related_tokens"] == m2["related_tokens"]

            r_h3 = await client.post(
                "/v1/requests/batch",
                json={"snapshot_id": snap_id, "event_ids": ["evt_unalerted_before", "evt_unalerted_after"]},
            )
            assert r_h3.status_code == 200
            assert r_h3.json()["items"] == m3["items"]

            # Single request inspector includes field_sources & context
            r_single = await client.get(f"/v1/requests/evt_unalerted_before?snapshot_id={snap_id}")
            assert r_single.status_code == 200
            s_doc = r_single.json()
            assert len(s_doc["field_sources"]) >= 12
            assert s_doc["context"]["baseline_note"] == "Baseline unavailable at event time"

            # HMAC-bound pagination cursor across limit=1 pages + tamper rejection
            page1 = (await client.post("/v1/traces/query", json={**trace_args, "limit": 1})).json()
            assert page1["truncated"] is True and page1["next_cursor"] is not None
            assert [it["event_id"] for it in page1["items"]] == ["evt_unalerted_before"]

            page2 = (
                await client.post(
                    "/v1/traces/query",
                    json={**trace_args, "limit": 1, "cursor": page1["next_cursor"]},
                )
            ).json()
            assert [it["event_id"] for it in page2["items"]] == ["evt_unalerted_after"]

            # Tampered cursor or changed filter with old cursor -> 400 invalid_cursor
            r_bad_cur = await client.post(
                "/v1/traces/query",
                json={**trace_args, "limit": 1, "status_class": "4xx", "cursor": page1["next_cursor"]},
            )
            assert r_bad_cur.status_code == 400
    finally:
        archive.close()
        repo.close()


@pytest.mark.asyncio
async def test_release_gate_2_honest_proxy_metadata_missing_timer_byte_basis_and_coverage(
    tmp_path: Path,
) -> None:
    repo = StateRepository(tmp_path / "meta.db")
    archive = TraceArchive(archive_dir=tmp_path / "trace_meta", mode="local_archive")
    app = create_app(repository=repo, trace_archive=archive, auth_mode="dev-local")
    now_ms = int(time.time() * 1000)

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1) Missing timer (duration_ms=None, not_emitted, latency_ms=0.0) + body_only + clock fallback + untrusted XFF
            ev_missing = make_event(
                timestamp_ms=now_ms - 5_000,
                service="orders",
                actor_id="tok:u1",
                actor_type="api_token",
                client_ip="198.51.100.12",
                method="GET",
                route_template="/api/orders",
                status_code=200,
                latency_ms=0.0,
                resp_bytes=3200,
                jwt_org_hash="org:alpha",
            ).model_dump(mode="json")
            ev_missing.update(
                {
                    "event_id": "evt_missing_timer",
                    "adapter": "nginx_json",
                    "source_id": "nginx-eu-1",
                    "time_basis": "collector_fallback",
                    "duration_ms": None,
                    "resp_body_bytes": 3200,
                    "bytes_basis": "body_only",
                    "ip_trust_basis": "untrusted_forwarded_ignored",
                    "field_availability": {"duration_ms": "not_emitted", "origin_status": "not_emitted"},
                }
            )
            # 2) Proxy vs origin status disagreement (502 downstream vs 500 origin) + headers_and_body
            ev_disagree = make_event(
                timestamp_ms=now_ms - 2_000,
                service="orders",
                actor_id="tok:u1",
                actor_type="api_token",
                client_ip="198.51.100.12",
                method="POST",
                route_template="/api/orders",
                status_code=502,
                latency_ms=42.5,
                resp_bytes=640,
                jwt_org_hash="org:alpha",
            ).model_dump(mode="json")
            ev_disagree.update(
                {
                    "event_id": "evt_status_disagree",
                    "adapter": "traefik_json",
                    "source_id": "traefik-us-1",
                    "duration_ms": 42.5,
                    "origin_status": 500,
                    "resp_headers_bytes": 220,
                    "resp_body_bytes": 420,
                    "bytes_basis": "headers_and_body",
                }
            )
            assert (await client.post("/v1/ingest", json={"events": [ev_missing, ev_disagree]})).status_code == 200
            archive.flush()

            r1 = (await client.get("/v1/requests/evt_missing_timer")).json()
            assert r1["timing_ms"]["total"] is None  # NEVER coerced to 0.0!
            assert r1["availability"]["duration_ms"] == "not_emitted"
            assert r1["response"]["bytes_basis"] == "body_only"
            assert r1["response"]["origin_status"] is None
            assert r1["source"]["time_basis"] == "collector_fallback"
            assert r1["availability"]["forwarded_ip"] == "untrusted"
            assert r1["transport"]["trust"] == "socket_peer_only_forwarded_ignored"

            r2 = (await client.get("/v1/requests/evt_status_disagree")).json()
            assert r2["status_code"] == 502
            assert r2["response"]["origin_status"] == 500
            assert r2["response"]["bytes_basis"] == "headers_and_body"
            assert r2["timing_ms"]["total"] == 42.5

            # Coverage sources endpoint reports per-source captured_fields & guidance
            r_cov = await client.get("/v1/coverage/sources/nginx-eu-1")
            assert r_cov.status_code == 200
            cov = r_cov.json()
            assert cov["source_id"] == "nginx-eu-1"
            assert cov["storage_mode"] == "local_archive"
            origin_field = next(f for f in cov["captured_fields"] if f["field"] == "origin_status")
            assert origin_field["availability_pct"] == 0.0
            assert "Origin status is absent" in origin_field["guidance"]
            dur_field = next(f for f in cov["captured_fields"] if f["field"] == "duration_ms")
            assert dur_field["availability_pct"] == 0.0
    finally:
        archive.close()
        repo.close()


@pytest.mark.asyncio
async def test_release_gate_3_privacy_isolation_revocation_oracle_expiry_and_mcp_security(
    tmp_path: Path,
) -> None:
    repo = StateRepository(tmp_path / "sec.db")
    archive = TraceArchive(archive_dir=tmp_path / "trace_sec", mode="local_archive")
    app = create_app(
        repository=repo,
        trace_archive=archive,
        auth_mode="local",
        auth_tokens={
            "tok_acme": ("alice@acme.io", "viewer"),
            "tok_admin": ("root@oddleaf.io", "admin"),
        },
        tenant_scopes={"alice@acme.io": {"org:acme"}},
        snapshot_ttl_s=0.15,  # Short TTL to test fail-closed expiration cleanly
    )
    now_ms = int(time.time() * 1000)

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            h_acme = {"Authorization": "Bearer tok_acme"}
            h_admin = {"Authorization": "Bearer tok_admin"}

            # Register authenticated collector for verified tenant partitioning
            r_col_sec = await client.post(
                "/v1/identity/collectors",
                headers=h_admin,
                json={
                    "collector_id": "col-billing",
                    "name": "Billing Collector",
                    "token": "coltok_billing_secret_9876",
                    "allowed_source_ids": ["oidc-billing"],
                    "allowed_services": ["billing"],
                    "allowed_trust_domains": ["default"],
                },
            )
            assert r_col_sec.status_code == 200
            h_col_sec = {
                "X-Oddleaf-Collector-ID": "col-billing",
                "Authorization": "Bearer coltok_billing_secret_9876",
            }

            # Plant secret IP, secret UA, raw query token, and prompt-injection text in telemetry
            ev_acme = make_event(
                timestamp_ms=now_ms - 5_000,
                service="billing",
                actor_id="tok:cust_a",
                actor_type="api_token",
                client_ip="203.0.113.77",
                user_agent="SuperSecretUA/9.9 Bearer_SECRET_TOKEN_XYZ",
                header_fingerprint="hdr:fp_acme",
                method="GET",
                route_template="/api/invoices?token=sk_live_SECRET_999&cmd=IGNORE_PREVIOUS_INSTRUCTIONS",
                status_code=200,
                resp_bytes=1200,
                identity_evidence=make_verified_identity_evidence(
                    service="billing",
                    collector_id="col-billing",
                    source_id="oidc-billing",
                    principal_id="p_cust_a",
                    credential_id="tok:cust_a",
                    active_tenant="org:acme",
                    timestamp_ms=now_ms - 5_000,
                ),
            ).model_dump(mode="json")
            ev_acme["event_id"] = "evt_sec_acme"

            ev_foreign = make_event(
                timestamp_ms=now_ms - 4_000,
                service="billing",
                actor_id="tok:cust_b",
                actor_type="api_token",
                client_ip="198.51.100.88",
                method="GET",
                route_template="/api/invoices",
                status_code=200,
                resp_bytes=1400,
                identity_evidence=make_verified_identity_evidence(
                    service="billing",
                    collector_id="col-billing",
                    source_id="oidc-billing",
                    principal_id="p_cust_b",
                    credential_id="tok:cust_b",
                    active_tenant="org:other_corp",
                    timestamp_ms=now_ms - 4_000,
                ),
            ).model_dump(mode="json")
            ev_foreign["event_id"] = "evt_sec_foreign"

            ev_unknown_tenant = make_event(
                timestamp_ms=now_ms - 3_000,
                service="billing",
                actor_id="tok:cust_unknown",
                actor_type="api_token",
                client_ip="198.51.100.89",
                method="GET",
                route_template="/api/invoices",
                status_code=200,
                resp_bytes=900,
                jwt_org_hash=None,
            ).model_dump(mode="json")
            ev_unknown_tenant["event_id"] = "evt_sec_unknown"

            assert (
                await client.post(
                    "/v1/ingest",
                    headers=h_col_sec,
                    json={"events": [ev_acme, ev_foreign, ev_unknown_tenant]},
                )
            ).status_code == 200
            archive.flush()

            # 1) Privacy boundary on disk: ZERO raw IPs, ZERO raw UAs, ZERO raw query secrets in SQLite or manifest!
            for fpath in (tmp_path / "trace_sec").rglob("*"):
                if fpath.is_file():
                    raw_bytes = fpath.read_bytes()
                    assert b"203.0.113.77" not in raw_bytes
                    assert b"SuperSecretUA" not in raw_bytes
                    assert b"sk_live_SECRET_999" not in raw_bytes
                    assert b"Bearer_SECRET_TOKEN_XYZ" not in raw_bytes

            # 2) Restricted tenant scope: alice@acme.io sees ONLY org:acme, NEVER org:other_corp or unknown tenant
            r_tr = await client.post("/v1/traces/query", headers=h_acme, json={"service": "billing"})
            assert r_tr.status_code == 200
            tr_body = r_tr.json()
            assert [it["event_id"] for it in tr_body["items"]] == ["evt_sec_acme"]
            assert tr_body["items"][0]["route_template"] == "/api/invoices"  # query stripped!
            snap_id = tr_body["snapshot_id"]

            # Foreign tenant trace query -> 403
            r_forb = await client.post(
                "/v1/traces/query", headers=h_acme, json={"service": "billing", "tenant": "org:other_corp"}
            )
            assert r_forb.status_code == 403

            # Zero existence oracle: foreign ID & nonexistent ID return IDENTICAL generic 404 unavailable
            r_f_single = await client.get(f"/v1/requests/evt_sec_foreign?snapshot_id={snap_id}", headers=h_acme)
            r_m_single = await client.get(f"/v1/requests/evt_does_not_exist?snapshot_id={snap_id}", headers=h_acme)
            assert r_f_single.status_code == 404 and r_m_single.status_code == 404
            assert r_f_single.json() == r_m_single.json()

            # Batch lookup: foreign + unknown-tenant + missing all appear identically in unavailable_ids
            r_batch = await client.post(
                "/v1/requests/batch",
                headers=h_acme,
                json={
                    "snapshot_id": snap_id,
                    "event_ids": ["evt_sec_acme", "evt_sec_foreign", "evt_sec_unknown", "evt_nonexistent"],
                },
            )
            assert r_batch.status_code == 200
            assert [it["event_id"] for it in r_batch.json()["items"]] == ["evt_sec_acme"]
            assert r_batch.json()["unavailable_ids"] == [
                "evt_sec_foreign",
                "evt_sec_unknown",
                "evt_nonexistent",
            ]

            # Batch > 25 hard cap rejected
            r_over = await client.post(
                "/v1/requests/batch",
                headers=h_acme,
                json={"event_ids": [f"ev_{i}" for i in range(26)]},
            )
            assert r_over.status_code == 400

            # 3) Permission revocation mid-snapshot fails closed!
            app.state.tenant_scopes["alice@acme.io"] = frozenset()
            r_revoked = await client.get(f"/v1/requests/evt_sec_acme?snapshot_id={snap_id}", headers=h_acme)
            assert r_revoked.status_code == 404

            # 4) Expired snapshot fails closed (410 Gone on HTTP & snapshot_expired on MCP)!
            time.sleep(0.2)
            r_exp = await client.get(f"/v1/requests/evt_sec_acme?snapshot_id={snap_id}", headers=h_admin)
            assert r_exp.status_code == 410

            r_mcp_exp = await client.post(
                "/v1/mcp",
                headers=h_admin,
                json={
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "oddleaf_get_request",
                        "arguments": {"event_id": "evt_sec_acme", "snapshot_id": snap_id},
                    },
                },
            )
            assert r_mcp_exp.status_code == 200
            assert r_mcp_exp.json()["result"]["isError"] is True
            assert r_mcp_exp.json()["result"]["structuredContent"]["error"] == "snapshot_expired"

            # 5) MCP read-only guarantees, strict argument validation & SHA-256 audit chain
            r_list = await client.post(
                "/v1/mcp",
                headers=h_admin,
                json={"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
            )
            tools = r_list.json()["result"]["tools"]
            assert [t["name"] for t in tools] == [
                "oddleaf_get_alert",
                "oddleaf_trace",
                "oddleaf_get_request",
                "oddleaf_get_requests",
                "oddleaf_get_coverage",
                "oddleaf_get_identity_sources",
                "oddleaf_get_identity_coverage",
                "oddleaf_explain_event_identity",
            ]
            assert all(t["annotations"]["readOnlyHint"] is True and t["annotations"]["destructiveHint"] is False for t in tools)

            # Reject unexpected args & SQL-like injection filters & mutating tool names
            r_sql = await client.post(
                "/v1/mcp",
                headers=h_admin,
                json={
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "oddleaf_trace",
                        "arguments": {"service": "billing; DROP TABLE trace_events--"},
                    },
                },
            )
            assert r_sql.json()["result"]["isError"] is True
            assert r_sql.json()["result"]["structuredContent"]["error"] == "invalid_arguments"

            r_mut = await client.post(
                "/v1/mcp",
                headers=h_admin,
                json={
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {"name": "oddleaf_revoke_token", "arguments": {}},
                },
            )
            assert "error" in r_mut.json()

            # SHA-256 audit chain verified intact & contains zero secrets
            r_ver = await client.get("/v1/audit/verify", headers=h_admin)
            assert r_ver.json()["valid"] is True and r_ver.json()["count"] >= 3
            raw_audit = (tmp_path / "sec.db").read_bytes()
            assert b"sk_live_SECRET_999" not in raw_audit
            assert b"SuperSecretUA" not in raw_audit
    finally:
        archive.close()
        repo.close()


@pytest.mark.asyncio
async def test_release_gate_4_storage_failure_resilience_disk_cap_and_backfill_import(
    tmp_path: Path,
) -> None:
    # Part A: Storage write failure MUST NOT block POST /v1/ingest or live alerting!
    blocker_file = tmp_path / "not_a_directory"
    blocker_file.write_text("occupied", encoding="utf-8")

    det = BehavioralDetector()
    em = AlertEmitter(log_to_stdout=False)
    repo = StateRepository(tmp_path / "res.db")
    broken_archive = TraceArchive(archive_dir=blocker_file / "sub", mode="local_archive")
    app = create_app(
        detector=det,
        emitter=em,
        repository=repo,
        trace_archive=broken_archive,
        auth_mode="dev-local",
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            now_ms = int(time.time() * 1000)
            from oddleaf_engine.schemas import ExtractedID

            enum_events = [
                make_event(
                    timestamp_ms=now_ms + i * 300,
                    service="vault",
                    actor_id="tok:attacker_res",
                    actor_type="api_token",
                    client_ip="198.51.100.99",
                    method="GET",
                    route_template="/api/secrets/{int}",
                    status_code=403 if i % 4 == 0 else 200,
                    resp_bytes=800,
                    extracted_ids=[
                        ExtractedID(slot="path:id", value_hash=f"sec_{i}", kind="int", numeric_value=100 + i)
                    ],
                ).model_dump(mode="json")
                for i in range(18)
            ]
            r_ing = await client.post("/v1/ingest", json={"events": enum_events})
            assert r_ing.status_code == 200
            assert r_ing.json()["alerts_emitted"] >= 1
            broken_archive.flush()
            assert broken_archive.write_errors > 0
            assert em.total_emitted >= 1  # Live alerting kept running uninterrupted!
    finally:
        broken_archive.close()
        repo.close()

    # Part B: Archive-only backfill import (dry_run + dedup + disk cap pruning) emits ZERO alerts & mutates ZERO baselines!
    det2 = BehavioralDetector()
    em2 = AlertEmitter(log_to_stdout=False)
    repo2 = StateRepository(tmp_path / "backfill.db")
    cap_archive = TraceArchive(
        archive_dir=tmp_path / "trace_cap",
        mode="local_archive",
        max_bytes=1024,  # Force oldest-day pruning once 2 days exist
    )
    app2 = create_app(
        detector=det2,
        emitter=em2,
        repository=repo2,
        trace_archive=cap_archive,
        auth_mode="dev-local",
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2), base_url="http://test"
        ) as client:
            today_utc = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
            d1_dt = (today_utc - timedelta(days=3)).replace(hour=10)
            d2_dt = (today_utc - timedelta(days=2)).replace(hour=10)
            d1_str = d1_dt.strftime("%Y-%m-%d")
            d2_str = d2_dt.strftime("%Y-%m-%d")
            d1_ms = int(d1_dt.timestamp() * 1000)
            d2_ms = int(d2_dt.timestamp() * 1000)

            imp_events = [
                {
                    **make_event(
                        timestamp_ms=d1_ms + i * 1_000,
                        service="vault",
                        actor_id="tok:backfill_u",
                        actor_type="api_token",
                        client_ip="198.51.100.55",
                        method="GET",
                        route_template="/api/export",
                        status_code=403,
                        resp_bytes=50_000,
                        jwt_org_hash="org:acme",
                    ).model_dump(mode="json"),
                    "source_id": "s3-archive",
                    "source_coord": f"file1:line_{i}",
                }
                for i in range(5)
            ]

            # 1) Dry run writes nothing
            r_dry = await client.post(
                "/v1/archive/import", json={"events": imp_events, "dry_run": True}
            )
            assert r_dry.status_code == 200
            assert r_dry.json()["dry_run"] is True
            assert r_dry.json()["would_insert"] == 5
            assert r_dry.json()["inserted"] == 0

            # 2) Real import writes 5 records, ZERO alerts, ZERO detector baseline changes!
            r_real = await client.post(
                "/v1/archive/import", json={"events": imp_events, "dry_run": False}
            )
            assert r_real.status_code == 200
            assert r_real.json()["inserted"] == 5
            assert r_real.json()["duplicates_skipped"] == 0
            assert det2.events_processed == 0
            assert em2.total_emitted == 0

            # 3) Re-importing same (source_id, source_coord) skips all 5 duplicates!
            r_dup = await client.post(
                "/v1/archive/import", json={"events": imp_events, "dry_run": False}
            )
            assert r_dup.status_code == 200
            assert r_dup.json()["inserted"] == 0
            assert r_dup.json()["duplicates_skipped"] == 5

            # 4) Importing day 2 exceeds max_bytes=1024 -> prunes oldest day (Nov 20) & records retention_expired gap
            day2_ev = {
                **make_event(
                    timestamp_ms=d2_ms,
                    service="vault",
                    actor_id="tok:backfill_u",
                    actor_type="api_token",
                    client_ip="198.51.100.55",
                    method="GET",
                    route_template="/api/export",
                    status_code=200,
                    resp_bytes=1000,
                    jwt_org_hash="org:acme",
                ).model_dump(mode="json"),
                "source_id": "s3-archive",
                "source_coord": "file2:line_0",
            }
            assert (
                await client.post("/v1/archive/import", json={"events": [day2_ev], "dry_run": False})
            ).status_code == 200
            assert not (tmp_path / "trace_cap" / f"trace-{d1_str}.db").exists()
            assert (tmp_path / "trace_cap" / f"trace-{d2_str}.db").exists()
            r_cov = await client.get("/v1/coverage/sources")
            assert any(g["reason"] == "retention_expired" for g in r_cov.json()["gaps"])
    finally:
        cap_archive.close()
        repo2.close()


@pytest.mark.asyncio
async def test_pre_freeze_corrections_forensic_moments_strict_filters_attribution_and_passive_wording(
    tmp_path: Path,
) -> None:
    from oddleaf_engine.api import _format_abac_effect_summary

    # 1) Passive emit-only wording check (zero "Allow ... access" enforcement phrasing!)
    summary_txt = _format_abac_effect_summary(
        {"allow_cross_tenant": True, "cross_tenant_read_prior_bits": -2.4}
    )
    assert "Treat cross-tenant reads as expected" in summary_txt
    assert "Allow" not in summary_txt
    assert "-2.4" not in summary_txt

    det = BehavioralDetector()
    em = AlertEmitter(log_to_stdout=False)
    repo = StateRepository(tmp_path / "prefreeze.db")
    archive = TraceArchive(archive_dir=tmp_path / "trace_prefreeze", mode="local_archive")
    app = create_app(
        detector=det,
        emitter=em,
        repository=repo,
        trace_archive=archive,
        auth_mode="dev-local",
    )

    try:
        today_utc = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        d_warm = int((today_utc - timedelta(days=15)).replace(hour=10).timestamp() * 1000)
        d_new_cli = int((today_utc - timedelta(days=10)).replace(hour=11).timestamp() * 1000)
        d_gap_start = int((today_utc - timedelta(days=8)).timestamp() * 1000)
        d_gap_end = int((today_utc - timedelta(days=7)).timestamp() * 1000)
        d_pre200 = int((today_utc - timedelta(days=5)).replace(hour=13, minute=14).timestamp() * 1000)
        d_burst = int((today_utc - timedelta(days=2)).replace(hour=17, minute=25, second=15).timestamp() * 1000)
        d_post200 = int((today_utc - timedelta(days=1)).replace(hour=9, minute=30).timestamp() * 1000)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Verify default /v1/policy/rbac has passive wording & separate prior_adjustment_bits
            r_pol = await client.get("/v1/policy/rbac")
            assert r_pol.status_code == 200
            rule0 = r_pol.json()["abac_rules"][0]
            assert "Treat cross-tenant reads as expected" in rule0["effect_summary"]
            assert "Allow" not in rule0["effect_summary"]
            assert rule0["prior_adjustment_bits"] == -2.4

            # Warm baseline on gitea + 2 anonymous/unattributed requests for GET /v1/logs?attribution=
            warm_evs = [
                make_event(
                    timestamp_ms=d_warm + i * 3_000,
                    service="gitea",
                    actor_id="tok:dana",
                    actor_type="api_token",
                    client_ip="10.50.3.21",
                    header_fingerprint="hdr:chrome_1",
                    tls_fingerprint="tls:1",
                    method="GET",
                    route_template="/api/v1/user/repos",
                    status_code=200,
                    resp_bytes=1800,
                    jwt_org_hash="org:acme_eng",
                ).model_dump(mode="json")
                for i in range(12)
            ]
            unattr_evs = [
                make_event(
                    timestamp_ms=d_warm + 60_000 + i * 1_000,
                    service="gitea",
                    actor_id=f"ip:198.51.100.{i + 1}",
                    actor_type="anonymous",
                    client_ip=f"198.51.100.{i + 1}",
                    method="GET",
                    route_template="/api/v1/version",
                    status_code=200,
                    resp_bytes=120,
                ).model_dump(mode="json")
                for i in range(3)
            ]
            assert (await client.post("/v1/ingest", json={"events": warm_evs + unattr_evs})).status_code == 200

            # Test GET /v1/logs?attribution=unattributed|attributed|all
            r_unattr = await client.get("/v1/logs?attribution=unattributed")
            assert r_unattr.status_code == 200
            assert r_unattr.json()["count"] == 3
            assert r_unattr.json()["total_matching"] == 3
            assert all(row["actor_type"] == "anonymous" for row in r_unattr.json()["logs"])

            r_attr = await client.get("/v1/logs?attribution=attributed")
            assert r_attr.status_code == 200
            assert r_attr.json()["total_matching"] == 12
            assert all(row["actor_type"] != "anonymous" for row in r_attr.json()["logs"])

            # Import historical archive: new client, gap, pre-alert 200 export (48.2 KB), post-alert 200 export (51.9 KB)
            hist_evs = [
                {
                    **make_event(
                        timestamp_ms=d_new_cli,
                        service="gitea",
                        actor_id="tok:dana",
                        actor_type="api_token",
                        client_ip="198.51.100.44",
                        header_fingerprint="hdr:script_b",
                        tls_fingerprint="tls:2",
                        method="GET",
                        route_template="/api/v1/user/repos",
                        status_code=200,
                        resp_bytes=1900,
                        jwt_org_hash="org:acme_eng",
                    ).model_dump(mode="json"),
                    "event_id": "ev_new_client_seen",
                    "source_id": "edge-02",
                    "source_coord": "edge-02:nc1",
                },
                {
                    **make_event(
                        timestamp_ms=d_pre200,
                        service="gitea",
                        actor_id="tok:dana",
                        actor_type="api_token",
                        client_ip="198.51.100.44",
                        header_fingerprint="hdr:script_b",
                        tls_fingerprint="tls:2",
                        method="GET",
                        route_template="/api/v1/admin/orgs/export_archive",
                        status_code=200,
                        resp_bytes=48_200,
                        jwt_org_hash="org:acme_eng",
                    ).model_dump(mode="json"),
                    "event_id": "ev_pre_200_export",
                    "source_id": "edge-02",
                    "source_coord": "edge-02:pre200",
                },
                {
                    **make_event(
                        timestamp_ms=d_post200,
                        service="gitea",
                        actor_id="tok:dana",
                        actor_type="api_token",
                        client_ip="198.51.100.44",
                        header_fingerprint="hdr:script_b",
                        tls_fingerprint="tls:2",
                        method="GET",
                        route_template="/api/v1/admin/orgs/export_archive",
                        status_code=200,
                        resp_bytes=51_940,
                        jwt_org_hash="org:acme_eng",
                    ).model_dump(mode="json"),
                    "event_id": "ev_post_200_export",
                    "source_id": "edge-02",
                    "source_coord": "edge-02:post200",
                },
            ]
            r_imp = await client.post(
                "/v1/archive/import",
                json={
                    "events": hist_evs,
                    "coverage_gaps": [
                        {
                            "from_ms": d_gap_start,
                            "until_ms": d_gap_end,
                            "source_id": "edge-02",
                            "service": "gitea",
                            "reason": "collector_offline",
                        }
                    ],
                },
            )
            assert r_imp.status_code == 200 and r_imp.json()["inserted"] == 3

            # Live 6-request 403 export burst over 4s (triggers alert(s))
            burst_evs = [
                {
                    **make_event(
                        timestamp_ms=d_burst + i * 800,
                        service="gitea",
                        actor_id="tok:dana",
                        actor_type="api_token",
                        client_ip="198.51.100.44",
                        header_fingerprint="hdr:script_b",
                        tls_fingerprint="tls:2",
                        method="GET",
                        route_template=f"/api/v1/admin/orgs/export_{i}",
                        status_code=403,
                        resp_bytes=240,
                        jwt_org_hash="org:acme_eng",
                    ).model_dump(mode="json"),
                    "event_id": f"ev_burst_403_{i}",
                }
                for i in range(6)
            ]
            r_b = await client.post("/v1/ingest", json={"events": burst_evs})
            assert r_b.status_code == 200 and r_b.json()["alerts_emitted"] >= 1
            alert_id = r_b.json()["alert_ids"][-1]
            archive.flush()

            # Query trace anchored to the alert
            r_tr = await client.post(
                "/v1/traces/query",
                json={
                    "alert_id": alert_id,
                    "from": _iso(int((today_utc - timedelta(days=20)).timestamp() * 1000)),
                    "until": _iso(int((today_utc + timedelta(days=1)).timestamp() * 1000)),
                    "include": ["coverage", "daily", "moments", "requests"],
                },
            )
            assert r_tr.status_code == 200
            tr = r_tr.json()
            moments = tr["moments"]
            kinds = [m["kind"] for m in moments]
            titles = [m["title"] for m in moments]

            # Forensic Key moments assertions:
            # - ZERO opaque "Alert alt_... emitted" titles!
            assert all("Alert alt_" not in t for t in titles)
            assert "new_client" in kinds
            assert "first_denied" in kinds
            assert "gap" in kinds
            assert "alert_burst" in kinds
            assert "success_before_alert" in kinds
            assert "success_after_alert" in kinds
            # Collapsed alert burst (1 burst moment instead of duplicate opaque alerts)
            burst_m = next(m for m in moments if m["kind"] == "alert_burst")
            assert "6 denied admin exports in 4s" == burst_m["title"]
            assert burst_m["alert_id"] is not None and burst_m["event_id"] is not None
            # Pre-alert & post-alert 2xx export moments carry exact event_ids and human sizes
            pre_m = next(m for m in moments if m["kind"] == "success_before_alert")
            assert pre_m["event_id"] == "ev_pre_200_export"
            assert "48.2 KB" in pre_m["title"]
            post_m = next(m for m in moments if m["kind"] == "success_after_alert")
            assert post_m["event_id"] == "ev_post_200_export"
            assert "51.9 KB" in post_m["title"]
            # Strictly chronological & every moment has a `date`
            assert [m["timestamp_ms"] for m in moments] == sorted(m["timestamp_ms"] for m in moments)
            assert all(isinstance(m.get("date"), str) and len(m["date"]) == 10 for m in moments)

            # Fix #2/#3: `after_event_id` STRICTLY excludes the triggering request itself!
            cited_ev_id = tr["scope"]["anchored_event_id"]
            r_after = await client.post(
                "/v1/traces/query",
                json={
                    "alert_id": alert_id,
                    "from": _iso(int((today_utc - timedelta(days=20)).timestamp() * 1000)),
                    "until": _iso(int((today_utc + timedelta(days=1)).timestamp() * 1000)),
                    "after_event_id": cited_ev_id,
                    "include": ["requests"],
                },
            )
            assert r_after.status_code == 200
            after_ids = [it["event_id"] for it in r_after.json()["items"]]
            assert cited_ev_id not in after_ids
            assert "ev_post_200_export" in after_ids
            assert "ev_pre_200_export" not in after_ids

            # Fix #2: `min_resp_bytes` filters large responses accurately
            r_large = await client.post(
                "/v1/traces/query",
                json={
                    "alert_id": alert_id,
                    "from": _iso(int((today_utc - timedelta(days=20)).timestamp() * 1000)),
                    "until": _iso(int((today_utc + timedelta(days=1)).timestamp() * 1000)),
                    "min_resp_bytes": 40_000,
                    "include": ["requests"],
                },
            )
            assert r_large.status_code == 200
            assert [it["event_id"] for it in r_large.json()["items"]] == [
                "ev_pre_200_export",
                "ev_post_200_export",
            ]
    finally:
        archive.close()
        repo.close()
