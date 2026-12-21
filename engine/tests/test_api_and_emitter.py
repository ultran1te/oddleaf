"""Integration tests for FastAPI endpoints, UI, NDJSON persistence, and async webhooks."""

from __future__ import annotations

import asyncio
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import httpx
import pytest

from oddleaf_engine.api import create_app
from oddleaf_engine.detector import BehavioralDetector
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.schemas import ExtractedID

from .helpers import make_event


@pytest.mark.asyncio
async def test_api_end_to_end_ingest_query_ui_and_reset(tmp_path: Path) -> None:
    log_file = tmp_path / "alerts.ndjson"
    det = BehavioralDetector()
    em = AlertEmitter(log_path=log_file, webhook_urls=[], ring_buffer_size=100)
    app = create_app(auth_mode="dev-local", detector=det, emitter=em)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Health & live dark-mode inspection UI
        r_health = await client.get("/healthz")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "ok"
        assert r_health.json()["version"] == "0.7.0"

        r_health_alias = await client.get("/health")
        assert r_health_alias.status_code == 200
        assert r_health_alias.json()["version"] == "0.7.0"

        r_ui = await client.get("/")
        assert r_ui.status_code == 200
        ui_lower = r_ui.text.lower()
        assert "content-security-policy" in r_ui.headers
        if 'id="oddleaf-config"' in r_ui.text:
            assert "script-src 'self'" in r_ui.headers["content-security-policy"]
        else:
            assert "Build the Oddleaf console" in r_ui.text
            assert "<script" not in ui_lower
        # Ingest sequential ID enumeration batch -> should emit alert
        ts = 1_700_000_000_000
        events = [
            make_event(
                timestamp_ms=ts + i * 200,
                service="gitea",
                actor_id="tok:enum_test",
                route_template="/api/v1/repos/{str}/{str}/issues/{int}",
                extracted_ids=[ExtractedID(slot="path:6", value_hash=f"h_{i}", kind="int", numeric_value=i + 1)],
            ).model_dump(mode="json")
            for i in range(10)
        ]
        r_ingest = await client.post("/v1/ingest", json={"events": events})
        assert r_ingest.status_code == 200
        body = r_ingest.json()
        assert body["accepted"] == 10
        assert body["alerts_emitted"] >= 1

        # Query /v1/events with filter
        r_events = await client.get("/v1/events", params={"service": "gitea", "category": "id_enumeration"})
        assert r_events.status_code == 200
        ev_data = r_events.json()
        assert ev_data["count"] >= 1
        assert ev_data["events"][0]["actor_id"] == "tok:enum_test"

        # Query /v1/actors, /v1/clusters, /v1/stats
        r_actors = await client.get("/v1/actors", params={"service": "gitea"})
        assert r_actors.status_code == 200
        assert r_actors.json()["count"] == 1

        r_clusters = await client.get("/v1/clusters")
        assert r_clusters.status_code == 200

        r_stats = await client.get("/v1/stats")
        assert r_stats.status_code == 200
        stats = r_stats.json()
        assert stats["events_ingested"] == 10
        assert stats["alerts_emitted"] >= 1

        # NDJSON file written cleanly
        lines = log_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == body["alerts_emitted"]
        parsed = json.loads(lines[0])
        assert parsed["schema_version"] == "1.0"
        assert "id_enumeration" in parsed["categories"]

        # Reset clears state cleanly
        r_reset = await client.post("/v1/reset", params={"truncate_log": "true"})
        assert r_reset.status_code == 200
        r_stats_after = await client.get("/v1/stats")
        assert r_stats_after.json()["events_ingested"] == 0
        assert r_stats_after.json()["alerts_emitted"] == 0


@pytest.mark.asyncio
async def test_emitter_webhook_delivery_and_fail_open(tmp_path: Path) -> None:
    received: list[dict[str, object]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        log_file = tmp_path / "webhook_alerts.ndjson"
        det = BehavioralDetector()
        # Include BOTH a healthy webhook and a dead port to prove fail-open non-blocking fan-out
        em = AlertEmitter(
            log_path=log_file,
            webhook_urls=[f"http://127.0.0.1:{port}/webhook", "http://127.0.0.1:1/dead"],
            webhook_timeout_s=1.0,
        )
        await em.start()
        try:
            app = create_app(auth_mode="dev-local", detector=det, emitter=em)
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                ts = 1_700_000_000_000
                events = [
                    make_event(
                        timestamp_ms=ts + i * 200,
                        service="pocketbase",
                        actor_id="tok:wh_test",
                        route_template="/api/collections/users/records/{int}",
                        extracted_ids=[ExtractedID(slot="path:5", value_hash=f"u_{i}", kind="int", numeric_value=i + 1)],
                    ).model_dump(mode="json")
                    for i in range(9)
                ]
                resp = await client.post("/v1/ingest", json={"events": events})
                assert resp.status_code == 200
                assert resp.json()["alerts_emitted"] >= 1

            await em.flush_webhooks()
            await asyncio.sleep(0.05)

            assert len(received) >= 1
            assert received[0]["actor_id"] == "tok:wh_test"
            assert em.webhook_success >= 1
            assert em.webhook_errors >= 1  # from the dead endpoint, without stalling ingest!
        finally:
            await em.close()
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.asyncio
async def test_introspection_overview_profile_connections(tmp_path: Path) -> None:
    """Inspect profiles and enriched events without changing detection state."""
    det = BehavioralDetector()
    em = AlertEmitter(log_path=tmp_path / "introspection_alerts.ndjson", webhook_urls=[])
    app = create_app(auth_mode="dev-local", detector=det, emitter=em)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        ts = 1_700_000_000_000
        # 1. Seed 4 benign actors across gitea so peer clusters form + private IDs are owned
        benign_batch = []
        for idx, name in enumerate(("tok:alice", "tok:bob", "tok:carol", "tok:dave")):
            for step in range(14):
                t = ts + step * 2000 + idx * 100
                route = "/api/v1/user/repos" if step % 2 == 0 else "/api/v1/repos/{str}/{str}/issues/{int}"
                eids = (
                    [ExtractedID(slot="path:6", value_hash=f"{name}_id_{step % 3}", kind="int", numeric_value=100 * (idx + 1) + (step % 3))]
                    if "{int}" in route
                    else []
                )
                benign_batch.append(
                    make_event(
                        timestamp_ms=t,
                        service="gitea",
                        actor_id=name,
                        actor_type="api_token",
                        client_ip=f"10.0.1.{10 + idx}",
                        user_agent=f"OddleafClient/{idx + 1}.0",
                        route_template=route,
                        extracted_ids=eids,
                    ).model_dump(mode="json")
                )
        r_ben = await client.post("/v1/ingest", json={"events": benign_batch})
        assert r_ben.status_code == 200

        # 2. Step-0 recon + cross-actor IDOR + ID enumeration from attacker IP
        atk_events = [
            make_event(
                timestamp_ms=ts + 40_000,
                service="gitea",
                actor_id="ip:203.0.113.55",
                actor_type="anonymous",
                client_ip="203.0.113.55",
                user_agent="curl/8.4.0",
                route_template="/swagger.v1.json",
                is_doc_or_recon_path=True,
            ).model_dump(mode="json"),
        ]
        # Follow-up authenticated probing from same IP touching Alice & Bob's exclusive IDs
        for i, owner in enumerate(("tok:alice", "tok:alice", "tok:bob", "tok:bob")):
            atk_events.append(
                make_event(
                    timestamp_ms=ts + 42_000 + i * 400,
                    service="gitea",
                    actor_id="tok:intruder",
                    actor_type="api_token",
                    client_ip="203.0.113.55",
                    user_agent="python-requests/2.31",
                    route_template="/api/v1/repos/{str}/{str}/issues/{int}",
                    extracted_ids=[
                        ExtractedID(
                            slot="path:6",
                            value_hash=f"{owner}_id_{i % 2}",
                            kind="int",
                            numeric_value=500 + i,
                        )
                    ],
                ).model_dump(mode="json")
            )
        r_atk = await client.post("/v1/ingest", json={"events": atk_events})
        assert r_atk.status_code == 200
        assert r_atk.json()["alerts_emitted"] >= 1

        # Snapshot detector counters to assert introspection endpoints are 100% read-only
        before_events = det.events_processed
        before_alerts = det.alerts_generated

        # 3. GET /v1/overview
        r_ov = await client.get("/v1/overview")
        assert r_ov.status_code == 200
        ov = r_ov.json()
        assert ov["kpis"]["events_analyzed"] == before_events
        assert ov["kpis"]["active_profiles"] >= 5
        assert len(ov["time_series"]) >= 1
        assert len(ov["heatmap"]["cells"]) == 7 * 24
        assert ov["composition"]["by_actor_type"]

        # 4. GET /v1/events?enrich=true
        r_ev = await client.get("/v1/events", params={"enrich": "true"})
        assert r_ev.status_code == 200
        enriched_ev = r_ev.json()["events"][0]
        assert "headline" in enriched_ev
        assert len(enriched_ev["reasoning_steps"]) >= 1
        assert len(enriched_ev["signal_bars"]) == 8

        # 5. GET /v1/profiles/{service}/{actor_id}
        r_prof = await client.get("/v1/profiles/gitea/tok:alice")
        assert r_prof.status_code == 200
        prof = r_prof.json()
        assert prof["actor_id"] == "tok:alice"
        assert len(prof["vector_comparison"]) == 13
        assert len(prof["markov_transitions"]) >= 1
        assert "normal_summary" in prof
        assert prof["identity_context"]["seen_ips_count"] == 1

        r_missing = await client.get("/v1/profiles/gitea/tok:does_not_exist")
        assert r_missing.status_code == 404

        # 6. GET /v1/connections
        r_conn = await client.get("/v1/connections", params={"service": "gitea"})
        assert r_conn.status_code == 200
        conn = r_conn.json()
        assert len(conn["step0_bridges"]) >= 1
        assert conn["idor"]["summary"]["total_tracked_ids"] >= 1
        assert len(conn["idor"]["cross_actor_edges"]) >= 1
        assert len(conn["sequence_models"]) == 1
        assert conn["sequence_models"][0]["service"] == "gitea"

        # Confirm zero mutation of detector state across all read-only introspection calls
        assert det.events_processed == before_events
        assert det.alerts_generated == before_alerts


@pytest.mark.asyncio
async def test_v020_investigation_bundle_feedback_and_pyramid_connections(tmp_path: Path) -> None:
    """Verify v0.2.0 Investigation Workbench endpoints:
    - Rotated token resolution & unlink_token / unlink_ip / approve_expected / confirm_threat feedback
    - Inverted Pyramid multi-IP Sybil campaign snapshots in /v1/connections & /v1/profiles
    - Correlated request_timeline tags, operating regimes, and analyst exclusions
    """
    det = BehavioralDetector()
    em = AlertEmitter(log_path=tmp_path / "v020_alerts.ndjson", webhook_urls=[])
    app = create_app(auth_mode="dev-local", detector=det, emitter=em)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        ts = 1_710_000_000_000

        # 1. Seed 3 benign victim owners with private invoice IDs
        seed_events = []
        for idx, owner in enumerate(("tok:victim_a", "tok:victim_b", "tok:victim_c")):
            for step in range(12):
                seed_events.append(
                    make_event(
                        timestamp_ms=ts + step * 3000 + idx * 100,
                        service="billing",
                        actor_id=owner,
                        actor_type="api_token",
                        client_ip=f"10.10.{idx + 1}.5",
                        user_agent="Mozilla/5.0 Chrome/131.0",
                        header_fingerprint=f"hdr_owner_{idx}",
                        route_template="/api/v1/invoices/{int}",
                        extracted_ids=[
                            ExtractedID(
                                slot="path:4",
                                value_hash=f"inv_{owner}_{step % 4}",
                                kind="int",
                                numeric_value=1000 * (idx + 1) + (step % 4),
                            )
                        ],
                    ).model_dump(mode="json")
                )

        # 2. Seed a clean user with token rotation (tok:rot_1 -> tok:rot_2) on stable IP/UA/header
        for step in range(12):
            seed_events.append(
                make_event(
                    timestamp_ms=ts + 50_000 + step * 2500,
                    service="billing",
                    actor_id="tok:rot_1",
                    actor_type="api_token",
                    client_ip="10.20.1.9",
                    user_agent="Mozilla/5.0 Chrome/131.0",
                    header_fingerprint="hdr_rot_user",
                    route_template="/api/v1/invoices/{int}" if step % 2 == 0 else "/api/v1/profile",
                    extracted_ids=(
                        [ExtractedID(slot="path:4", value_hash="inv_rot_own_1", kind="int", numeric_value=9001)]
                        if step % 2 == 0
                        else []
                    ),
                ).model_dump(mode="json")
            )
        # Rotate token seamlessly on exact same client endpoint
        for step in range(4):
            seed_events.append(
                make_event(
                    timestamp_ms=ts + 100_000 + step * 2500,
                    service="billing",
                    actor_id="tok:rot_2",
                    actor_type="api_token",
                    client_ip="10.20.1.9",
                    user_agent="Mozilla/5.0 Chrome/131.0",
                    header_fingerprint="hdr_rot_user",
                    route_template="/api/v1/profile",
                ).model_dump(mode="json")
            )
        # Also send one suspicious event from an untrusted IP on tok:rot_2 so unlink_ip is exercisable
        seed_events.append(
            make_event(
                timestamp_ms=ts + 115_000,
                service="billing",
                actor_id="tok:rot_2",
                actor_type="api_token",
                client_ip="198.51.100.77",
                user_agent="python-requests/2.31",
                header_fingerprint="hdr_susp",
                route_template="/api/v1/admin/export",
                status_code=403,
            ).model_dump(mode="json")
        )

        # 3. Simulate a 5-subnet low-trust Sybil sweep targeting private victim invoices
        sybil_events = []
        victim_list = [
            ("tok:victim_a", 0), ("tok:victim_a", 1), ("tok:victim_a", 2),
            ("tok:victim_b", 0), ("tok:victim_b", 1), ("tok:victim_b", 2),
            ("tok:victim_c", 0), ("tok:victim_c", 1), ("tok:victim_c", 2),
            ("tok:victim_a", 3),
        ]
        for idx, (v_owner, rec_i) in enumerate(victim_list):
            bot_idx = idx % 5
            sybil_events.append(
                make_event(
                    timestamp_ms=ts + 130_000 + idx * 1200,
                    service="billing",
                    actor_id=f"tok:sybil_bot_{bot_idx}",
                    actor_type="api_token",
                    client_ip=f"185.220.{bot_idx + 1}.14",
                    user_agent="python-requests/2.31",
                    header_fingerprint="hdr_sybil_shared",
                    route_template="/api/v1/invoices/{int}",
                    extracted_ids=[
                        ExtractedID(
                            slot="path:4",
                            value_hash=f"inv_{v_owner}_{rec_i}",
                            kind="int",
                            numeric_value=7000 + idx,
                        )
                    ],
                ).model_dump(mode="json")
            )

        r_seed = await client.post("/v1/ingest", json={"events": seed_events + sybil_events})
        assert r_seed.status_code == 200
        assert r_seed.json()["alerts_emitted"] >= 1

        # Verify /v1/connections exposes Inverted Pyramid snapshots + linked_rotations_count
        r_conn = await client.get("/v1/connections", params={"service": "billing"})
        assert r_conn.status_code == 200
        conn = r_conn.json()
        assert conn["linked_rotations_count"] >= 1
        assert len(conn["pyramids"]) == 1
        pyr = conn["pyramids"][0]
        assert pyr["service"] == "billing"
        assert pyr["campaigns_detected"] >= 1
        assert len(pyr["hot_buckets"]) >= 1
        assert pyr["hot_buckets"][0]["low_trust_subnets"] >= 3
        assert len(pyr["hot_buckets"][0]["sample_actors"]) >= 1

        # Verify rotated token resolves cleanly to primary logical profile via GET /v1/profiles/...
        r_rot = await client.get("/v1/profiles/billing/tok:rot_2")
        assert r_rot.status_code == 200
        rot_prof = r_rot.json()
        assert rot_prof["actor_id"] == "tok:rot_1"
        assert rot_prof["requested_actor_id"] == "tok:rot_2"
        assert rot_prof["linked_tokens_count"] == 2
        assert len(rot_prof["regimes"]) >= 1
        assert "198.51.100.77" in rot_prof["identity_context"]["untrusted_ips"]
        assert len(rot_prof["request_timeline"]) >= 1
        assert any("Untrusted IP" in row["tags"] for row in rot_prof["request_timeline"])
        assert "correlation_summary" in rot_prof

        # Verify Sybil bot profile includes correlated Inverted Pyramid campaign + peer actors
        r_bot = await client.get("/v1/profiles/billing/tok:sybil_bot_0")
        assert r_bot.status_code == 200
        bot_prof = r_bot.json()
        assert len(bot_prof["pyramid_campaigns"]) >= 1
        assert len(bot_prof["pyramid_campaigns"][0]["peer_actors"]) >= 3
        assert len(bot_prof["idor_victims"]) >= 1

        # Exercise POST /v1/profiles/.../feedback: unlink_token
        r_ut = await client.post(
            "/v1/profiles/billing/tok:rot_1/feedback",
            json={"action": "unlink_token", "target_value": "tok:rot_2", "note": "Different user"},
        )
        assert r_ut.status_code == 200
        assert r_ut.json()["unlinked"] == "tok:rot_2"
        r_rot_after = await client.get("/v1/profiles/billing/tok:rot_1")
        assert r_rot_after.json()["linked_tokens_count"] == 1
        assert any(e["kind"] == "token" and e["value"] == "tok:rot_2" for e in r_rot_after.json()["unlinked_edges"])

        # Exercise unlink_ip
        r_uip = await client.post(
            "/v1/profiles/billing/tok:rot_1/feedback",
            json={"action": "unlink_ip", "target_value": "198.51.100.77", "note": "VPN noise"},
        )
        assert r_uip.status_code == 200
        assert r_uip.json()["unlinked"] == "198.51.100.77"
        r_ip_after = await client.get("/v1/profiles/billing/tok:rot_1")
        assert "198.51.100.77" not in r_ip_after.json()["identity_context"]["untrusted_ips"]

        # Exercise approve_expected (resets suspicion/risk and records verdict)
        r_app = await client.post(
            "/v1/profiles/billing/tok:rot_1/feedback",
            json={"action": "approve_expected", "note": "Expected CI traffic"},
        )
        assert r_app.status_code == 200
        assert r_app.json()["verdict"] == "benign_approved"
        r_app_prof = await client.get("/v1/profiles/billing/tok:rot_1")
        assert r_app_prof.json()["risk_score"] == 0.0
        assert r_app_prof.json()["verdict"]["verdict"] == "benign_approved"

        # Exercise confirm_threat on Sybil bot
        r_ct = await client.post(
            "/v1/profiles/billing/tok:sybil_bot_0/feedback",
            json={"action": "confirm_threat", "note": "Confirmed scraper botnet"},
        )
        assert r_ct.status_code == 200
        assert r_ct.json()["verdict"] == "confirmed_threat"
        r_bot_after = await client.get("/v1/profiles/billing/tok:sybil_bot_0")
        assert r_bot_after.json()["verdict"]["verdict"] == "confirmed_threat"

        # 404 on nonexistent profile
        r_404 = await client.post(
            "/v1/profiles/billing/tok:nonexistent/feedback",
            json={"action": "confirm_threat"},
        )
        assert r_404.status_code == 404
