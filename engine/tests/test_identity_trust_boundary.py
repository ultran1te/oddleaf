"""Trust-boundary regression tests for Oddleaf Identity Sources.

INVARIANT: An accepted HTTP 200/2xx response carrying ONLY legacy unsigned
`jwt_role` / `jwt_org_hash` / `jwt_sub_hash` (with NO verified `identity_evidence`)
MUST yield:
  1. ZERO verified principal/subject joins (`sub_to_profile` must NOT merge actors
     on bare unsigned `jwt_sub_hash`),
  2. ZERO staff exceptions (no 2xx/3xx promotion of `jwt_role`, and
     `is_learned_cross_tenant_staff` must NEVER grant a staff exemption),
  3. ZERO trusted tenant associations (no fallback to raw `jwt_org_hash` for
     verified signals, same-org IDOR exclusions, trace partitions, or policy),
  4. ZERO tenant-specific webhook deliveries.

Tested across all three ingestion / state paths:
  - Direct `/v1/ingest` (and `BehavioralDetector.process_event`),
  - Restored legacy snapshots (`oddleaf-priors-v1` and `oddleaf-priors-v2`),
  - Offline archive imports (`POST /v1/archive/import` and `TraceArchive.import_records`).
"""

from __future__ import annotations

import asyncio
import ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import httpx
import pytest

from tests.helpers import make_event
from oddleaf_engine.api import create_app
from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.policy import OddleafPolicy, policy_from_dict
from oddleaf_engine.repository import StateRepository
from oddleaf_engine.schemas import ExtractedID
from oddleaf_engine.trace_archive import TraceArchive
from oddleaf_engine.triggers import dry_run_trigger, match_trigger_when


def _seed_victim_records(det: BehavioralDetector, t0: int, service: str = "orders-api") -> list[str]:
    """Seed distinct customer-owned resource IDs so cross-actor reads are unambiguously foreign."""
    owned: list[str] = []
    for i in range(8):
        val_hash = f"cust_rec_{i:04d}"
        owned.append(val_hash)
        for j in range(3):
            det.process_event(
                make_event(
                    timestamp_ms=t0 + i * 20_000 + j * 4_000,
                    service=service,
                    actor_id=f"tok:victim_{i}",
                    client_ip=f"192.0.2.{10 + i}",
                    header_fingerprint=f"hdr:victim_{i}",
                    tls_fingerprint=f"tls:victim_{i}",
                    route_template="/api/v1/customers/{id}/invoices",
                    extracted_ids=[ExtractedID(slot="path:3", value_hash=val_hash, kind="uuid")],
                    status_code=200,
                    resp_bytes=1_400,
                )
            )
    return owned


def test_direct_event_legacy_unsigned_jwt_zero_joins_zero_staff_zero_tenant() -> None:
    """HTTP 200 carrying ONLY legacy unsigned jwt_sub_hash/jwt_role/jwt_org_hash yields:
    - ZERO `sub_to_profile` joins across rotated tokens behind a shared NAT,
    - ZERO same-org IDOR exclusions from raw `jwt_org_hash`,
    - ZERO staff exemptions from raw `jwt_role` (even from a trusted corporate CIDR),
    - ZERO `verified_role` / `tenant_org_hash` leakage on actors or emitted AlertEvents.
    """
    pol = policy_from_dict(
        {
            "trusted_cidrs": ["10.50.0.0/16"],
            "known_nat_ips": ["203.0.113.50"],
            "staff_roles": ["support"],
        }
    )
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0, policy=pol))
    t0 = 1_760_000_000_000
    owned = _seed_victim_records(det, t0, service="orders-api")

    # 1) Bare unsigned jwt_sub_hash MUST NOT join rotated tokens behind shared NAT
    ts = t0 + 500_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="orders-api",
            actor_id="tok:legacy_nat_v1",
            client_ip="203.0.113.50",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:nat_a",
            tls_fingerprint="tls:nat_a",
            route_template="/api/v1/customers/{id}/invoices",
            extracted_ids=[ExtractedID(slot="path:3", value_hash="shared_claim_rec", kind="uuid")],
            jwt_sub_hash="sub:unsigned_alice",
            jwt_role="support",
            jwt_org_hash="org:acme",
            status_code=200,
        )
    )
    ts += 5_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="orders-api",
            actor_id="tok:legacy_nat_v2",
            client_ip="203.0.113.50",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:nat_a",
            tls_fingerprint="tls:nat_a",
            route_template="/api/v1/customers/{id}/invoices",
            extracted_ids=[ExtractedID(slot="path:3", value_hash="shared_claim_rec", kind="uuid")],
            jwt_sub_hash="sub:unsigned_alice",
            jwt_role="support",
            jwt_org_hash="org:acme",
            status_code=200,
        )
    )
    svc = det.store.get_service("orders-api")
    a1 = svc.resolve_actor("tok:legacy_nat_v1")
    a2 = svc.resolve_actor("tok:legacy_nat_v2")
    assert a1 is not None and a2 is not None
    assert a1 is not a2, "Bare unsigned jwt_sub_hash MUST NOT merge profiles on 200 OK!"
    assert "sub:unsigned_alice" not in svc.sub_to_profile
    assert a1.verified_sub_hash is None
    assert a1.verified_role is None
    assert a1.verified_org_hash is None

    # 2) Same unsigned jwt_org_hash MUST NOT suppress cross-actor IDOR hits!
    ts += 5_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="orders-api",
            actor_id="tok:legacy_coworker",
            client_ip="203.0.113.50",
            user_agent="Mozilla/5.0 Firefox/132.0",
            header_fingerprint="hdr:coworker",
            tls_fingerprint="tls:coworker",
            route_template="/api/v1/customers/{id}/invoices",
            extracted_ids=[ExtractedID(slot="path:3", value_hash="shared_claim_rec", kind="uuid")],
            jwt_sub_hash="sub:unsigned_bob",
            jwt_org_hash="org:acme",
            status_code=200,
        )
    )
    cw = svc.resolve_actor("tok:legacy_coworker")
    assert cw is not None
    assert cw.verified_org_hash is None
    assert det.store.window_id_metrics(cw)["cross_actor_id_hits"] >= 1, (
        "Unsigned jwt_org_hash MUST NOT grant implicit same-org IDOR exclusion!"
    )

    # 3) Legacy unsigned jwt_role='support' from trusted corporate CIDR MUST get ZERO staff exemption!
    t_staff = ts + 60_000
    for i in range(12):
        det.process_event(
            make_event(
                timestamp_ms=t_staff + i * 25_000,
                service="orders-api",
                actor_id="tok:unsigned_staff",
                client_ip="10.50.1.25",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:office_chrome",
                tls_fingerprint="tls:office_chrome",
                route_template="/api/v1/tickets",
                jwt_sub_hash="sub:unsigned_staff",
                jwt_role="support",
                jwt_org_hash="org:internal",
                status_code=200,
            )
        )
    staff_actor = svc.resolve_actor("tok:unsigned_staff")
    assert staff_actor is not None
    assert staff_actor.verified_role is None
    assert staff_actor.verified_org_hash is None

    alerts = []
    for idx in range(6):
        al = det.process_event(
            make_event(
                timestamp_ms=t_staff + 400_000 + idx * 25_000,
                service="orders-api",
                actor_id="tok:unsigned_staff",
                client_ip="10.50.1.25",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:office_chrome",
                tls_fingerprint="tls:office_chrome",
                route_template="/api/v1/customers/{id}/invoices",
                extracted_ids=[ExtractedID(slot="path:3", value_hash=owned[idx], kind="uuid")],
                jwt_sub_hash="sub:unsigned_staff",
                jwt_role="support",
                jwt_org_hash="org:internal",
                status_code=200,
            )
        )
        if al is not None:
            alerts.append(al)

    assert len(alerts) >= 1, "Unsigned legacy jwt_role='support' MUST NOT suppress cross-tenant IDOR alerts!"
    assert any("idor_cross_actor" in a.categories for a in alerts)
    for al in alerts:
        assert al.signals.get("verified_role") is None, "Raw jwt_role must not populate signals.verified_role!"
        assert al.signals.get("tenant_org_hash") is None, "Raw jwt_org_hash must not populate signals.tenant_org_hash!"
        assert match_trigger_when({"tenant_org_hash": "org:internal"}, al) is False
        assert match_trigger_when({"has_tenant_org": True}, al) is False
        assert match_trigger_when({"verified_role": "support"}, al) is False


def test_learned_cross_tenant_staff_never_grants_staff_exemption() -> None:
    """`is_learned_cross_tenant_staff()` is strictly informational and MUST NEVER grant a staff exemption."""
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    t0 = 1_760_000_000_000
    owned = _seed_victim_records(det, t0, service="billing-api")

    # Build a veteran actor (>=60 clean baseline events over >=5h) with prior foreign reads
    for i in range(65):
        det.process_event(
            make_event(
                timestamp_ms=t0 + 200_000 + i * 300_000,
                service="billing-api",
                actor_id="tok:learned_vet",
                client_ip="10.50.2.10",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:vet_u",
                tls_fingerprint="tls:vet_u",
                route_template="/api/v1/tickets",
                status_code=200,
            )
        )
    svc = det.store.get_service("billing-api")
    vet = svc.resolve_actor("tok:learned_vet")
    assert vet is not None
    # Force high learned cross-tenant history so `is_learned_cross_tenant_staff` returns True
    vet.baseline_detail_id_reads = 20
    vet.baseline_foreign_id_reads = 12
    vet.analyst_approved_cross_tenant = True
    now_ms = t0 + 200_000 + 66 * 300_000
    assert vet.is_veteran(now_ms) is True
    assert vet.is_learned_cross_tenant_staff(now_ms) is True

    # Without verified per-event staff evidence, cross-tenant IDOR MUST STILL ALERT!
    alerts = []
    for idx in range(6):
        al = det.process_event(
            make_event(
                timestamp_ms=now_ms + idx * 25_000,
                service="billing-api",
                actor_id="tok:learned_vet",
                client_ip="10.50.2.10",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:vet_u",
                tls_fingerprint="tls:vet_u",
                route_template="/api/v1/customers/{id}/invoices",
                extracted_ids=[ExtractedID(slot="path:3", value_hash=owned[idx], kind="uuid")],
                status_code=200,
            )
        )
        if al is not None:
            alerts.append(al)

    assert len(alerts) >= 1, (
        "Learned cross-tenant behavior MUST NEVER silently grant staff exemptions without verified evidence!"
    )
    assert any("idor_cross_actor" in a.categories for a in alerts)


@pytest.mark.asyncio
async def test_direct_http_ingest_legacy_jwt_zero_tenant_trace_and_zero_webhook_deliveries(
    tmp_path: Path,
) -> None:
    """End-to-end `/v1/ingest` with ONLY legacy unsigned JWT claims MUST yield:
    - ZERO tenant associations in TraceArchive (tenant-scoped trace query returns 0),
    - ZERO tenant-specific trigger dry-run matches,
    - ZERO tenant-specific webhook deliveries to the sink.
    """
    received: list[bytes] = []

    class _Sink(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            received.append(self.rfile.read(length))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), _Sink)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    pol = OddleafPolicy(
        trusted_cidrs=(ipaddress.ip_network("10.50.0.0/16"),),
        staff_roles=frozenset({"support"}),
        connector_allowed_cidrs=(ipaddress.ip_network("127.0.0.1/32"),),
    )
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0, policy=pol))
    em = AlertEmitter(log_to_stdout=False, ring_buffer_size=200)
    repo = StateRepository(tmp_path / "trust.db")
    archive = TraceArchive(archive_dir=tmp_path / "trace", mode="local_archive")
    app = create_app(
        detector=det,
        emitter=em,
        repository=repo,
        trace_archive=archive,
        auth_mode="dev-local",
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            r_con = await client.post(
                "/v1/connectors",
                json={
                    "name": "Acme Tenant Sink",
                    "kind": "webhook",
                    "url": f"http://127.0.0.1:{port}/tenant-acme",
                    "hmac_secret": "whsec_tenant_acme",
                },
            )
            assert r_con.status_code == 200
            con_id = r_con.json()["id"]

            r_trg = await client.post(
                "/v1/triggers",
                json={
                    "name": "Tenant Acme Alerts",
                    "when": {
                        "service": "hr-api",
                        "tenant_org_hash": "org:acme",
                    },
                    "connector_ids": [con_id],
                },
            )
            assert r_trg.status_code == 200

            r_trg2 = await client.post(
                "/v1/triggers",
                json={
                    "name": "Any Tenant Alerts",
                    "when": {
                        "service": "hr-api",
                        "has_tenant_org": True,
                    },
                    "connector_ids": [con_id],
                },
            )
            assert r_trg2.status_code == 200

            # Ingest sequential ID scraping carrying ONLY legacy unsigned jwt_org_hash + jwt_role
            ts = 1_766_000_000_000
            batch = [
                make_event(
                    timestamp_ms=ts + i * 200,
                    service="hr-api",
                    actor_id="tok:legacy_scraper",
                    client_ip="198.51.100.44",
                    route_template="/api/v1/employees/{int}",
                    extracted_ids=[
                        ExtractedID(slot="path:4", value_hash=f"emp_{i}", kind="int", numeric_value=i + 1)
                    ],
                    jwt_sub_hash="sub:legacy_scraper",
                    jwt_role="support",
                    jwt_org_hash="org:acme",
                    status_code=200,
                ).model_dump(mode="json")
                for i in range(10)
            ]
            r_ing = await client.post("/v1/ingest", json={"events": batch})
            assert r_ing.status_code == 200
            assert r_ing.json()["alerts_emitted"] >= 1
            archive.flush()
            await asyncio.sleep(0.15)

            # ZERO tenant-specific webhook deliveries!
            assert len(received) == 0, "Unsigned jwt_org_hash MUST NEVER trigger tenant-specific webhook deliveries!"
            assert repo.list_deliveries(limit=50)["count"] == 0

            # ZERO dry-run matches on tenant predicates!
            r_dry = await client.post(
                "/v1/triggers/dry-run",
                json={"when": {"service": "hr-api", "tenant_org_hash": "org:acme"}},
            )
            assert r_dry.status_code == 200
            assert r_dry.json()["matched_count"] == 0

            # ZERO trace records partitioned under raw unsigned jwt_org_hash!
            r_tr = await client.post(
                "/v1/traces/query",
                json={"service": "hr-api", "tenant": "org:acme"},
            )
            assert r_tr.status_code == 200
            assert r_tr.json()["matching_count"] == 0
            assert r_tr.json()["context_total"] == 0

            # Alert signals MUST NOT carry unsigned jwt_org_hash or jwt_role as verified
            emitted_alerts = em.query_events(service="hr-api", limit=50)
            assert len(emitted_alerts) >= 1
            for al in emitted_alerts:
                assert al.signals.get("tenant_org_hash") is None
                assert al.signals.get("verified_role") is None
    finally:
        archive.close()
        repo.close()
        server.shutdown()


def test_restored_legacy_priors_v1_and_v2_snapshots_quarantine_unverified_identity() -> None:
    """Restoring a legacy `oddleaf-priors-v1` or `oddleaf-priors-v2` snapshot MUST NOT:
    - populate `sub_to_profile` from legacy unsigned `verified_sub_hash`,
    - restore legacy `verified_role` or `tenant_org_hash` as active trusted identity,
    - grant staff exceptions or tenant webhook matches after restart.
    """
    pol = policy_from_dict(
        {
            "trusted_cidrs": ["10.50.0.0/16"],
            "known_nat_ips": ["203.0.113.50"],
            "staff_roles": ["support"],
        }
    )
    t0 = 1_760_000_000_000

    # Legacy oddleaf-priors-v2 payload produced by older engine (no verified provenance)
    legacy_v2_payload = {
        "schema_version": "oddleaf-priors-v2",
        "engine_version": "0.7.0",
        "exported_at_ms": t0 + 18_000_000,
        "services": {
            "orders-api": {
                "actors": [
                    {
                        "actor_id": "tok:legacy_support_v1",
                        "actor_type": "api_token",
                        "first_seen_ms": t0,
                        "last_seen_ms": t0 + 17_000_000,
                        "total_events": 80,
                        "baseline_events": 80,
                        "alert_count": 0,
                        "baseline_ips": {"10.50.1.25": 80},
                        "baseline_subnets": {"10.50.1.0/24": 80},
                        "baseline_uas": {"Mozilla/5.0 Chrome/131.0": 80},
                        "baseline_ua_families": {"browser:chrome": 80},
                        "baseline_headers": {"hdr:legacy_s": 80},
                        "baseline_tls": {"tls:legacy_s": 80},
                        "linked_tokens": ["tok:legacy_support_v1"],
                        "verified_sub_hash": "sub:legacy_support",
                        "verified_role": "support",
                        "tenant_org_hash": "org:legacy_hq",
                        "baseline_detail_id_reads": 20,
                        "baseline_foreign_id_reads": 10,
                        "analyst_approved_cross_tenant": True,
                    }
                ]
            }
        },
    }

    det = BehavioralDetector(DetectorConfig(cooldown_ms=0, policy=pol))
    det.load_priors(legacy_v2_payload)
    svc = det.store.get_service("orders-api")

    # 1) Legacy unsigned sub_to_profile MUST NOT be restored!
    assert "sub:legacy_support" not in svc.sub_to_profile
    restored = svc.resolve_actor("tok:legacy_support_v1")
    assert restored is not None
    assert restored.verified_role is None, "Legacy v2 snapshot verified_role must be quarantined, not trusted!"
    assert restored.verified_org_hash is None, "Legacy v2 snapshot tenant_org_hash must be quarantined!"
    assert restored.verified_sub_hash is None, "Legacy v2 snapshot verified_sub_hash must be quarantined!"

    # 2) New token behind shared NAT carrying same bare jwt_sub_hash MUST NOT join restored profile
    det.process_event(
        make_event(
            timestamp_ms=t0 + 18_100_000,
            service="orders-api",
            actor_id="tok:legacy_support_v2",
            client_ip="203.0.113.50",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:legacy_s",
            tls_fingerprint="tls:legacy_s",
            route_template="/api/v1/tickets",
            jwt_sub_hash="sub:legacy_support",
            jwt_role="support",
            jwt_org_hash="org:legacy_hq",
            status_code=200,
        )
    )
    assert svc.resolve_actor("tok:legacy_support_v2") is not restored

    # 3) Cross-tenant IDOR from restored legacy actor MUST STILL ALERT (no staff exception!)
    owned = _seed_victim_records(det, t0 + 18_200_000, service="orders-api")
    alerts = []
    for idx in range(6):
        al = det.process_event(
            make_event(
                timestamp_ms=t0 + 18_600_000 + idx * 25_000,
                service="orders-api",
                actor_id="tok:legacy_support_v1",
                client_ip="10.50.1.25",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:legacy_s",
                tls_fingerprint="tls:legacy_s",
                route_template="/api/v1/customers/{id}/invoices",
                extracted_ids=[ExtractedID(slot="path:3", value_hash=owned[idx], kind="uuid")],
                jwt_sub_hash="sub:legacy_support",
                jwt_role="support",
                jwt_org_hash="org:legacy_hq",
                status_code=200,
            )
        )
        if al is not None:
            alerts.append(al)

    assert len(alerts) >= 1, "Restored legacy snapshot MUST NOT grant staff exemptions!"
    assert any("idor_cross_actor" in a.categories for a in alerts)
    assert dry_run_trigger({"tenant_org_hash": "org:legacy_hq"}, alerts)["matched_count"] == 0

    # 4) Legacy oddleaf-priors-v1 payload also loads cleanly with zero trusted identity state
    v1_payload = {
        "schema_version": "oddleaf-priors-v1",
        "engine_version": "0.6.0",
        "exported_at_ms": t0,
        "services": {
            "orders-api": {
                "markov": {"clean_total_events": 25, "known_routes": ["/api/v1/tickets"]},
            }
        },
    }
    det_v1 = BehavioralDetector(DetectorConfig(cooldown_ms=0, policy=pol))
    res_v1 = det_v1.load_priors(v1_payload)
    assert res_v1["loaded_services"] == 1
    assert det_v1.store.get_service("orders-api").sub_to_profile == {}


@pytest.mark.asyncio
async def test_offline_archive_import_legacy_jwt_zero_tenant_zero_policy_zero_delivery(
    tmp_path: Path,
) -> None:
    """Offline archive import carrying ONLY legacy unsigned JWT claims MUST yield:
    - ZERO trusted tenant association (`tenant == ""` in archive),
    - ZERO policy grants / detector state mutations / alerts,
    - ZERO webhook deliveries.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    em = AlertEmitter(log_to_stdout=False)
    repo = StateRepository(tmp_path / "import_trust.db")
    archive = TraceArchive(archive_dir=tmp_path / "trace_import", mode="local_archive")
    app = create_app(
        detector=det,
        emitter=em,
        repository=repo,
        trace_archive=archive,
        auth_mode="dev-local",
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            ts = 1_766_000_000_000
            legacy_events = [
                {
                    **make_event(
                        timestamp_ms=ts + i * 1_000,
                        service="orders-api",
                        actor_id=f"tok:hist_{i}",
                        client_ip="10.50.1.10",
                        route_template="/api/v1/customers/{id}/invoices",
                        status_code=200,
                        jwt_sub_hash="sub:hist_support",
                        jwt_role="support",
                        jwt_org_hash="org:hist_acme",
                    ).model_dump(mode="json"),
                    "event_id": f"evt_hist_{i}",
                    "source_id": "offline-ndjson",
                    "source_coord": f"dump.ndjson:{i}",
                }
                for i in range(4)
            ]
            r_imp = await client.post(
                "/v1/archive/import",
                json={"events": legacy_events, "dry_run": False},
            )
            assert r_imp.status_code == 200
            assert r_imp.json()["inserted"] == 4

            # ZERO detector mutations, ZERO alerts, ZERO deliveries
            assert det.events_processed == 0
            assert em.total_emitted == 0
            assert repo.list_deliveries(limit=50)["count"] == 0

            # Archived record MUST NOT trust raw unsigned jwt_org_hash as tenant!
            recs = archive.get_by_event_ids(["evt_hist_0"])
            assert "evt_hist_0" in recs
            assert recs["evt_hist_0"]["tenant"] == "", (
                "Offline archive import MUST NOT promote raw unsigned jwt_org_hash to trace tenant!"
            )

            # Tenant-scoped trace query for unsigned org returns 0
            r_tr = await client.post(
                "/v1/traces/query",
                json={"service": "orders-api", "tenant": "org:hist_acme"},
            )
            assert r_tr.status_code == 200
            assert r_tr.json()["matching_count"] == 0
    finally:
        archive.close()
        repo.close()
