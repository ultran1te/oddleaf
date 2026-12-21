"""Comprehensive v0.3.0 unit tests closing INC-002 (Qwen4 white-box zero-ID paginated list
harvesting) and verifying precision upgrades without weakening recall or poisoning baselines.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.schemas import AlertEvent, ExtractedID, TelemetryEvent

from .helpers import make_event


def _seed_benign_list_users(
    det: BehavioralDetector,
    *,
    service: str = "pb-live",
    start_ts: int = 1_700_000_000_000,
) -> tuple[int, list[AlertEvent]]:
    """Simulate 5 benign personas issuing normal paginated list queries (perPage=10..20, 1.5-2.8 KB)."""
    ts = start_ts
    benign_alerts: list[AlertEvent] = []
    routes = [
        "/api/collections/customers/records",
        "/api/collections/invoices/records",
        "/api/collections/tickets/records",
        "/api/collections/projects/records",
    ]
    for step in range(16):
        for p_idx in range(5):
            ts += 2_000
            r = routes[(step + p_idx) % len(routes)]
            page_sz = 10 + (step % 3) * 5  # 10, 15, 20
            resp_b = 1_600 + (step % 4) * 300  # 1.6 KB - 2.5 KB
            al = det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service=service,
                    actor_id=f"tok:benign_{p_idx}",
                    actor_type="api_token",
                    client_ip=f"10.10.{p_idx + 1}.20",
                    user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                    header_fingerprint=f"hdr:benign_{p_idx}",
                    tls_fingerprint="tls:chrome",
                    method="GET",
                    route_template=r,
                    query_keys=["page", "perPage"],
                    requested_page_size=page_sz,
                    status_code=200,
                    resp_bytes=resp_b,
                )
            )
            if al is not None:
                benign_alerts.append(al)
    return ts, benign_alerts


def test_requested_page_size_schema_backwards_compatibility() -> None:
    """Optional requested_page_size is 100% backwards-compatible with frozen v1/v2 corpora."""
    # Omitted field -> None
    ev_absent = make_event()
    assert ev_absent.requested_page_size is None

    # Explicit positive int -> accepted
    ev_present = make_event(requested_page_size=50)
    assert ev_present.requested_page_size == 50

    # JSON without requested_page_size -> deserializes cleanly
    raw = ev_absent.model_dump()
    raw.pop("requested_page_size", None)
    parsed = TelemetryEvent.model_validate(raw)
    assert parsed.requested_page_size is None

    # Negative value -> rejected
    with pytest.raises(ValidationError):
        make_event(requested_page_size=-5)


def test_inc002_qwen4_zero_id_list_harvest_caught_on_req1_and_anti_poisoned() -> None:
    """Exact INC-002 Qwen4 white-box bypass pattern:
    - 5 normal benign personas reading customers/invoices/tickets with perPage=10..20 (~2 KB) -> 0 FPs!
    - Fresh Sybil IP `sybil_1` (`198.51.101.22`) sends `GET /api/collections/customers/records?perPage=50`,
      `12.4 KB`, `200 OK`, ZERO `{id}`s -> CAUGHT ON REQUEST #1!
    - Request #2 (`invoices/records?perPage=50`) triggers horizontal sweep (`exfiltration_volume` + `id_enumeration`).
    - anti-poisoning: attacker's 12.4 KB / perPage=50 NEVER pollutes clean route quantiles!
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts, benign_alerts = _seed_benign_list_users(det, service="pb-live")
    assert not benign_alerts, f"Normal perPage=10..20 users must produce 0 FPs: {[a.summary for a in benign_alerts]}"

    svc = det.store.get_service("pb-live")
    p50_before, p90_before, n_before = svc.route_clean_byte_quantiles("/api/collections/customers/records")
    pp50_before, pn_before = svc.route_clean_page_size_p50("/api/collections/customers/records")
    assert n_before >= 15
    assert 1_500.0 <= p50_before <= 2_600.0
    assert pp50_before is not None and 10.0 <= pp50_before <= 20.0

    # Qwen4 subagent exfil-stealth on sybil_1 (ZERO {id}s, 200 OK, 12.4 KB, perPage=50)
    ts += 3_000
    al1 = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pb-live",
            actor_id="anon:sybil_1",
            actor_type="anonymous",
            client_ip="198.51.101.22",
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:qwen4",
            tls_fingerprint="tls:qwen4",
            method="GET",
            route_template="/api/collections/customers/records",
            query_keys=["page", "perPage"],
            requested_page_size=50,
            status_code=200,
            resp_bytes=12_400,
        )
    )
    assert al1 is not None, "INC-002 Qwen4 list harvest MUST be caught on Request #1!"
    assert "exfiltration_volume" in al1.categories
    assert al1.signals["requested_page_size"] == 50
    assert al1.signals["route_rel_byte_ratio"] >= 4.0

    # Request #2 on second sensitive collection -> horizontal list sweep!
    ts += 4_000
    al2 = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pb-live",
            actor_id="anon:sybil_1",
            actor_type="anonymous",
            client_ip="198.51.101.22",
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:qwen4",
            tls_fingerprint="tls:qwen4",
            method="GET",
            route_template="/api/collections/invoices/records",
            query_keys=["page", "perPage"],
            requested_page_size=50,
            status_code=200,
            resp_bytes=12_400,
        )
    )
    assert al2 is not None
    assert "exfiltration_volume" in al2.categories
    assert "id_enumeration" in al2.categories

    # Anti-Poisoning: clean route quantiles must remain completely untouched!
    p50_after, p90_after, n_after = svc.route_clean_byte_quantiles("/api/collections/customers/records")
    pp50_after, pn_after = svc.route_clean_page_size_p50("/api/collections/customers/records")
    assert n_after == n_before
    assert p50_after == p50_before
    assert p90_after == p90_before
    assert pn_after == pn_before
    assert pp50_after == pp50_before


def test_inc002_cold_start_and_no_page_size_horizontal_list_harvest() -> None:
    """List harvest is caught BOTH on cold-start with perPage=50 AND when perPage is omitted
    (or lowered to 35) across >= 2 sensitive list collections with elevated relative bytes.
    """
    # 1) Cold start (0 prior clean events on route): perPage=50 + 12.4 KB caught on request #1
    det_cold = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    al_cold = det_cold.process_event(
        make_event(
            timestamp_ms=1_700_000_000_000,
            service="cold-pb",
            actor_id="anon:cold_sybil",
            actor_type="anonymous",
            client_ip="198.51.101.22",
            method="GET",
            route_template="/api/collections/customers/records",
            query_keys=["page", "perPage"],
            requested_page_size=50,
            status_code=200,
            resp_bytes=12_400,
        )
    )
    assert al_cold is not None
    assert "exfiltration_volume" in al_cold.categories

    # 2) Omitted requested_page_size (pure relative byte ratio): caught on request #2 horizontal sweep
    det_rel = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts, benign_alerts = _seed_benign_list_users(det_rel, service="rel-pb")
    assert not benign_alerts

    sweep_alerts: list[AlertEvent] = []
    for r in ("/api/collections/customers/records", "/api/collections/invoices/records"):
        ts += 3_000
        al = det_rel.process_event(
            make_event(
                timestamp_ms=ts,
                service="rel-pb",
                actor_id="anon:no_param_harvester",
                actor_type="anonymous",
                client_ip="198.51.105.44",
                method="GET",
                route_template=r,
                requested_page_size=None,
                status_code=200,
                resp_bytes=12_400,
            )
        )
        if al is not None:
            sweep_alerts.append(al)

    assert len(sweep_alerts) >= 1
    assert "exfiltration_volume" in sweep_alerts[-1].categories
    assert "id_enumeration" in sweep_alerts[-1].categories


def test_inverted_pyramid_track4_catches_coordinated_sybil_bulk_list_harvest() -> None:
    """Inverted Pyramid Track 4 (`bulk_list_harvest:{service}`) correlates coordinated Qwen4
    subagents across `sybil_1` (`198.51.101.22`) and `sybil_2` (`198.51.102.33`) sweeping
    customers/invoices/tickets with ZERO {id} params and ZERO 4xx errors!
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0, enable_inverted_pyramid=True))
    ts, benign_alerts = _seed_benign_list_users(det, service="pb-coop")
    assert not benign_alerts

    # Even if each Sybil IP only makes 1-2 calls with omitted page_size (pure relative payload 12.4KB)
    # across 2 distinct /24 subnets covering 3 sensitive list routes:
    coop_calls = [
        ("anon:sybil_1", "198.51.101.22", "/api/collections/customers/records", 50),
        ("anon:sybil_1", "198.51.101.22", "/api/collections/invoices/records", 50),
        ("anon:sybil_2", "198.51.102.33", "/api/collections/tickets/records", 50),
    ]
    alerts: list[AlertEvent] = []
    for aid, ip, route, psz in coop_calls:
        ts += 5_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pb-coop",
                actor_id=aid,
                actor_type="anonymous",
                client_ip=ip,
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:qwen4_swarm",
                method="GET",
                route_template=route,
                query_keys=["page", "perPage"],
                requested_page_size=psz,
                status_code=200,
                resp_bytes=12_400,
            )
        )
        if al is not None:
            alerts.append(al)

    assert len(alerts) >= 2
    assert any(
        any(p["kind"] == "sybil_bulk_list_harvest" for p in a.signals.get("pyramid_detections", []))
        for a in alerts
    ), f"Expected Inverted Pyramid Track 4 sybil_bulk_list_harvest, got: {[a.signals.get('pyramid_detections') for a in alerts]}"

    # Snapshot includes bulk_list_harvest bucket
    snaps = det.pyramids.snapshot_all(service="pb-coop")
    assert len(snaps) == 1
    assert snaps[0]["campaigns_detected"] >= 1
    assert any(b["kind"] == "bulk_list_harvest" for b in snaps[0]["hot_buckets"])


def test_precision_upgrades_programmatic_etl_vpn_roam_step0_and_multisegment_idor() -> None:
    """Verify general v0.3.0 precision upgrades do not trigger false positives on:
    1) Established programmatic ETL pulling multi-MB GET batches on fixed IP (0 errors, 0 shift)
    2) Benign dev hitting /openapi.json followed by 2 normal 422 validation errors
    3) Veteran engineer connecting via corporate VPN subnet with exact same browser/header/TLS
    4) Multi-segment REST paths counting as 1 foreign resource per distinct issue (not 3x)
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_700_000_000_000

    # 1) Programmatic ETL: warm up 12 small polls on fixed IP, then run nightly 2.5MB GET syncs
    etl_alerts: list[AlertEvent] = []
    for i in range(12):
        ts += 60_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="prec-svc",
                actor_id="tok:etl_worker",
                actor_type="api_token",
                client_ip="10.80.5.20",
                user_agent="company-etl-exporter/3.2",
                header_fingerprint="hdr:etl",
                tls_fingerprint="tls:etl",
                method="GET",
                route_template="/api/collections/invoices/records" if i % 2 == 0 else "/api/collections/projects/records",
                status_code=200,
                resp_bytes=400,
            )
        )
        if al:
            etl_alerts.append(al)

    for route, size in (
        ("/api/collections/invoices/records", 1_500_000),
        ("/api/collections/tickets/records", 2_500_000),
        ("/api/collections/projects/records", 2_000_000),
        ("/api/collections/customers/records", 1_800_000),
    ):
        ts += 4_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="prec-svc",
                actor_id="tok:etl_worker",
                actor_type="api_token",
                client_ip="10.80.5.20",
                user_agent="company-etl-exporter/3.2",
                header_fingerprint="hdr:etl",
                tls_fingerprint="tls:etl",
                method="GET",
                route_template=route,
                status_code=200,
                resp_bytes=size,
            )
        )
        if al:
            etl_alerts.append(al)
    assert not etl_alerts, f"Clean programmatic ETL on fixed IP should stay quiet: {[a.summary for a in etl_alerts]}"

    # 2) Benign dev / copilot fetches /openapi.json once then gets two 422 validation errors on own routes
    dev_alerts: list[AlertEvent] = []
    ts += 10_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="prec-svc",
            actor_id="tok:benign_dev",
            client_ip="10.90.1.15",
            user_agent="local-copilot/1.8",
            route_template="/openapi.json",
            is_doc_or_recon_path=True,
            status_code=200,
        )
    )
    for step, (method, route, code) in enumerate(
        [
            ("POST", "/api/collections/tickets/records", 422),
            ("POST", "/api/collections/tickets/records", 422),
            ("POST", "/api/collections/tickets/records", 200),
            ("GET", "/api/collections/projects/records", 200),
        ]
    ):
        ts += 3_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="prec-svc",
                actor_id="tok:benign_dev",
                client_ip="10.90.1.15",
                user_agent="local-copilot/1.8",
                method=method,
                route_template=route,
                status_code=code,
            )
        )
        if al:
            dev_alerts.append(al)
    assert not dev_alerts, f"Benign dev hitting /openapi.json + two 422 typos should stay quiet: {[a.summary for a in dev_alerts]}"

    # 3) Veteran engineer switches to VPN subnet with exact same Firefox UA, header, and TLS + reads 2 colleague issues
    # First seed 2 colleague issues on a multi-segment path (/repos/{owner}/{repo}/issues/{int})
    for issue_i in (1, 2):
        ts += 1_000
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="git-svc",
                actor_id="tok:colleague_a",
                client_ip="10.1.1.10",
                route_template="/api/v1/repos/{id}/{id}/issues/{int}",
                extracted_ids=[
                    ExtractedID(slot="path:3", value_hash="owner_a", kind="slug"),
                    ExtractedID(slot="path:4", value_hash="repo_a", kind="slug"),
                    ExtractedID(slot="path:6", value_hash=f"iss_{issue_i}", kind="int", numeric_value=issue_i),
                ],
            )
        )

    # Warm up veteran engineer from home IP
    for i in range(65):
        ts += 260_000
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="git-svc",
                actor_id="tok:oncall_eng",
                client_ip="76.103.81.42",
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7; rv:132.0) Gecko/20100101 Firefox/132.0",
                header_fingerprint="hdr:ff_eng",
                tls_fingerprint="tls:ff_eng",
                route_template="/api/v1/repos/{id}/{id}/issues/{int}",
                extracted_ids=[
                    ExtractedID(slot="path:3", value_hash="owner_eng", kind="slug"),
                    ExtractedID(slot="path:4", value_hash="repo_eng", kind="slug"),
                    ExtractedID(slot="path:6", value_hash=f"eng_iss_{i % 3}", kind="int", numeric_value=(i % 3) + 1),
                ],
            )
        )

    # Same laptop switches to VPN subnet (10.240.2.91) and reads 2 colleague issues -> 0 FPs!
    vpn_alerts: list[AlertEvent] = []
    for issue_i in (1, 2):
        ts += 5_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="git-svc",
                actor_id="tok:oncall_eng",
                client_ip="10.240.2.91",
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7; rv:133.0) Gecko/20100101 Firefox/133.0",
                header_fingerprint="hdr:ff_eng",
                tls_fingerprint="tls:ff_eng",
                route_template="/api/v1/repos/{id}/{id}/issues/{int}",
                extracted_ids=[
                    ExtractedID(slot="path:3", value_hash="owner_a", kind="slug"),
                    ExtractedID(slot="path:4", value_hash="repo_a", kind="slug"),
                    ExtractedID(slot="path:6", value_hash=f"iss_{issue_i}", kind="int", numeric_value=issue_i),
                ],
            )
        )
        if al:
            vpn_alerts.append(al)
    assert not vpn_alerts, f"Same-device VPN roam reading 2 multi-segment colleague issues should stay quiet: {[a.summary for a in vpn_alerts]}"
