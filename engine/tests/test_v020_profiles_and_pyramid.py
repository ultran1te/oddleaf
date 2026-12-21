"""Comprehensive v0.2.0 unit tests for Multi-Modal Persistent Profiles, Decoupled Identity,
Sybil-Resistant Veteran Deploy Discounting, Doc-Kinematics Step-0, Non-Poisonable Exfil,
Inverted Behavior Pyramid, Replay ablation toggle, and Analyst Feedback.
"""

from __future__ import annotations

import json
from pathlib import Path

from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.replay import main as replay_main
from oddleaf_engine.schemas import AlertEvent, ExtractedID

from .helpers import make_event


def _warmup_profile(
    det: BehavioralDetector,
    *,
    service: str = "svc",
    actor_id: str = "tok:user1",
    actor_type: str = "api_token",
    client_ip: str = "10.10.1.5",
    user_agent: str = "Mozilla/5.0 Chrome/130",
    header_fp: str = "hdr:u1",
    tls_fp: str = "tls:u1",
    routes: list[str] | None = None,
    count: int = 30,
    start_ts: int = 1_700_000_000_000,
    step_ms: int = 4_000,
    resp_bytes: int = 1_800,
) -> tuple[int, list[AlertEvent]]:
    routes = routes or ["/api/v1/feed", "/api/v1/items/{int}", "/api/v1/profile"]
    ts = start_ts
    alerts: list[AlertEvent] = []
    for i in range(count):
        ts += step_ms
        r = routes[i % len(routes)]
        eids = (
            [
                ExtractedID(
                    slot="path:4",
                    value_hash=f"own_{actor_id}_{i % 3}",
                    kind="int",
                    numeric_value=(i % 3) + 1,
                )
            ]
            if "{int}" in r
            else []
        )
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service=service,
                actor_id=actor_id,
                actor_type=actor_type,
                client_ip=client_ip,
                user_agent=user_agent,
                header_fingerprint=header_fp,
                tls_fingerprint=tls_fp,
                route_template=r,
                extracted_ids=eids,
                resp_bytes=resp_bytes,
            )
        )
        if al is not None:
            alerts.append(al)
    return ts, alerts


def test_anti_poisoning_invariant_blocks_flagged_windows_from_baselines_regimes_and_veteran_tables() -> None:
    """Anti-Poisoning Invariant: flagged/high-suspicion windows MUST NEVER update
    clean baselines, clean operating regimes, or veteran transition adoption tables.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    # Build a veteran profile (>4h span, >=60 clean events)
    ts = 1_700_000_000_000
    ts, warm_alerts = _warmup_profile(
        det,
        service="svc",
        actor_id="tok:vet_clean",
        client_ip="10.20.1.10",
        count=65,
        start_ts=ts,
        step_ms=300_000,  # 5m apart -> >5h span
        resp_bytes=1_500,
    )
    assert not warm_alerts
    svc = det.store.get_service("svc")
    actor = svc.actors["tok:vet_clean"]
    assert actor.is_veteran(ts)

    pre_baseline_events = actor.baseline_events
    pre_regime_counts = [r.count for r in actor.regimes]
    pre_regime_centroids = [r.centroid.copy() for r in actor.regimes]
    pre_baseline_ips = dict(actor.baseline_ips)

    # Inject a blatant stolen-token + admin destructive attack wave
    attack_alerts: list[AlertEvent] = []
    for i in range(6):
        ts += 1_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="svc",
                actor_id="tok:vet_clean",
                client_ip="198.51.100.88",
                user_agent="python-requests/2.32",
                header_fingerprint="hdr:attacker",
                tls_fingerprint="tls:attacker",
                method="DELETE",
                route_template="/api/v1/admin/secrets",
                status_code=200,
                resp_bytes=250_000,
            )
        )
        if al is not None:
            attack_alerts.append(al)

    assert len(attack_alerts) >= 1
    assert actor.baseline_events == pre_baseline_events
    assert "198.51.100.88" not in actor.baseline_ips
    assert dict(actor.baseline_ips) == pre_baseline_ips
    assert "/api/v1/admin/secrets" not in actor.baseline_route_counts
    assert [r.count for r in actor.regimes] == pre_regime_counts
    for before, after in zip(pre_regime_centroids, [r.centroid for r in actor.regimes]):
        assert (before == after).all()
    assert "/api/v1/admin/secrets" not in svc.veteran_route_subnets
    assert not any(
        curr == "/api/v1/admin/secrets" for _, curr in svc.veteran_transition_profiles.keys()
    )


def test_multimodal_operating_regimes_dual_mode_quiet_and_out_of_envelope_drift_fires() -> None:
    """Dual-mode power user (slow human browsing + fast clean AI assistant bursts on same subnet)
    learns K<=3 clean operating regimes and stays quiet; genuine out-of-envelope drift fires.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_700_000_000_000
    benign_alerts: list[AlertEvent] = []

    # Mode 1: Calm human browsing (every 5s, GET reads, small responses)
    for i in range(25):
        ts += 5_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="dual-svc",
                actor_id="tok:power_ai",
                client_ip="10.30.1.15",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:chrome",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template="/api/v1/issues" if i % 2 == 0 else "/api/v1/repos",
                resp_bytes=2_000,
            )
        )
        if al is not None:
            benign_alerts.append(al)

    # Gap so window resets cleanly, then Mode 2: Personal AI assistant bursts on same laptop subnet
    # (clean 200 OK GET/POST calls on familiar workspace routes, faster cadence)
    ts += 360_000
    for cycle in range(6):
        ts += 15_000
        for step, (method, route) in enumerate(
            [
                ("GET", "/api/v1/repos"),
                ("GET", "/api/v1/issues"),
                ("POST", "/api/v1/issues"),
                ("GET", "/api/v1/repos"),
            ]
        ):
            ts += 420
            al = det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="dual-svc",
                    actor_id="tok:power_ai",
                    client_ip="10.30.1.15",
                    user_agent="Mozilla/5.0 Chrome/130",
                    header_fingerprint="hdr:chrome",
                    tls_fingerprint="tls:chrome",
                    method=method,
                    route_template=route,
                    resp_bytes=4_500,
                )
            )
            if al is not None:
                benign_alerts.append(al)

    assert not benign_alerts, f"Dual-mode benign user fired false alerts: {[a.summary for a in benign_alerts]}"
    actor = det.store.get_service("dual-svc").actors["tok:power_ai"]
    assert 1 <= len(actor.regimes) <= 3

    # Genuine out-of-envelope drift: sudden 403 error storm + novel endpoints + huge payloads + writes
    drift_alerts: list[AlertEvent] = []
    for i in range(12):
        ts += 180
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="dual-svc",
                actor_id="tok:power_ai",
                client_ip="10.30.1.15",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:chrome",
                tls_fingerprint="tls:chrome",
                method="POST",
                route_template=f"/api/v1/internal/drift_{i}",
                status_code=403 if i % 2 == 0 else 200,
                resp_bytes=160_000,
                extracted_ids=[ExtractedID(slot="path:4", value_hash=f"dr_{i}", kind="slug")],
            )
        )
        if al is not None:
            drift_alerts.append(al)

    assert any("vector_drift" in a.categories for a in drift_alerts)


def test_sybil_resistant_veteran_deploy_discounting() -> None:
    """30 fresh throwaway Sybil actors CANNOT spoof veteran deploy adoption, whereas
    >= 5 veteran profiles across >= 4 distinct /24 subnets cleanly discount a deploy shift.
    """
    det = BehavioralDetector()
    base_ts = 1_700_000_000_000
    svc_name = "deploy-svc"

    # Warm up 6 genuine veteran profiles on distinct /24 subnets over >4 hours
    vet_ts = base_ts
    for idx in range(6):
        end_ts, warm_al = _warmup_profile(
            det,
            service=svc_name,
            actor_id=f"tok:vet_{idx}",
            client_ip=f"10.40.{idx + 1}.10",
            routes=["/api/v1/home", "/api/v1/board"],
            count=65,
            start_ts=base_ts + idx * 1_000,
            step_ms=260_000,  # ~4.7 hours span
        )
        assert not warm_al
        vet_ts = max(vet_ts, end_ts)

    svc = det.store.get_service(svc_name)

    # 1) 30 fresh Sybil actors across 30 distinct subnets execute transition /api/v1/home -> /api/v1/admin/export
    sybil_ts = vet_ts + 5_000
    for s_idx in range(30):
        for r in ("/api/v1/home", "/api/v1/admin/export"):
            sybil_ts += 200
            det.process_event(
                make_event(
                    timestamp_ms=sybil_ts,
                    service=svc_name,
                    actor_id=f"tok:sybil_{s_idx}",
                    client_ip=f"198.18.{s_idx + 1}.5",
                    user_agent="sybil-bot/1.0",
                    header_fingerprint=f"hdr:syb_{s_idx}",
                    route_template=r,
                )
            )

    assert not det.store.is_veteran_adopted_transition(svc, "/api/v1/home", "/api/v1/admin/export")

    # Veteran actor jumping to /api/v1/admin/export with DELETE still fires (Sybil did NOT suppress!)
    sybil_ts += 2_000
    # Ensure last_route is /api/v1/home
    det.process_event(
        make_event(
            timestamp_ms=sybil_ts,
            service=svc_name,
            actor_id="tok:vet_0",
            client_ip="10.40.1.10",
            user_agent="Mozilla/5.0 Chrome/130",
            header_fingerprint="hdr:u1",
            tls_fingerprint="tls:u1",
            route_template="/api/v1/home",
        )
    )
    sybil_ts += 2_000
    sybil_attack_al = det.process_event(
        make_event(
            timestamp_ms=sybil_ts,
            service=svc_name,
            actor_id="tok:vet_0",
            client_ip="10.40.1.10",
            user_agent="Mozilla/5.0 Chrome/130",
            header_fingerprint="hdr:u1",
            tls_fingerprint="tls:u1",
            method="DELETE",
            route_template="/api/v1/admin/export",
        )
    )
    assert sybil_attack_al is not None
    assert "workflow_transition_anomaly" in sybil_attack_al.categories
    assert sybil_attack_al.signals["veteran_adopted_transition"] is False

    # 2) Genuine Day-8 product deploy: 5 veteran profiles across 5 distinct /24 subnets cleanly adopt
    #    /api/v1/home -> /api/v1/v2_dashboard
    dep_ts = sybil_ts + 5_000
    for idx in range(1, 6):
        dep_ts += 1_000
        det.process_event(
            make_event(
                timestamp_ms=dep_ts,
                service=svc_name,
                actor_id=f"tok:vet_{idx}",
                client_ip=f"10.40.{idx + 1}.10",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:u1",
                tls_fingerprint="tls:u1",
                route_template="/api/v1/home",
            )
        )
        dep_ts += 1_000
        det.process_event(
            make_event(
                timestamp_ms=dep_ts,
                service=svc_name,
                actor_id=f"tok:vet_{idx}",
                client_ip=f"10.40.{idx + 1}.10",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:u1",
                tls_fingerprint="tls:u1",
                route_template="/api/v1/v2_dashboard",
            )
        )

    assert det.store.is_veteran_adopted_transition(svc, "/api/v1/home", "/api/v1/v2_dashboard")

    # Next veteran adopting the deployed route stays completely quiet!
    dep_ts += 2_000
    det.process_event(
        make_event(
            timestamp_ms=dep_ts,
            service=svc_name,
            actor_id="tok:vet_0",
            client_ip="10.40.1.10",
            user_agent="Mozilla/5.0 Chrome/130",
            header_fingerprint="hdr:u1",
            tls_fingerprint="tls:u1",
            route_template="/api/v1/home",
        )
    )
    dep_ts += 2_000
    deploy_al = det.process_event(
        make_event(
            timestamp_ms=dep_ts,
            service=svc_name,
            actor_id="tok:vet_0",
            client_ip="10.40.1.10",
            user_agent="Mozilla/5.0 Chrome/130",
            header_fingerprint="hdr:u1",
            tls_fingerprint="tls:u1",
            route_template="/api/v1/v2_dashboard",
        )
    )
    assert deploy_al is None


def test_doc_kinematics_step0_benign_dev_quiet_vs_fast_spec_scrape_probing() -> None:
    """Normal developer reading /docs at human cadence and making normal own-workspace calls stays quiet;
    fast automated spec scraping followed by adversarial probing fires step0_recon_to_api.
    """
    det = BehavioralDetector()
    ts = 1_700_000_000_000

    # 1) Benign developer reads /docs slowly (35s dwell), then calls normal own-workspace endpoints (200 OK)
    benign_alerts: list[AlertEvent] = []
    al = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="docs-svc",
            actor_id="tok:dev_onboard",
            client_ip="10.50.1.10",
            route_template="/docs",
            is_doc_or_recon_path=True,
        )
    )
    if al:
        benign_alerts.append(al)

    ts += 35_000
    for route in ("/api/v1/projects", "/api/v1/profile", "/api/v1/projects"):
        ts += 6_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="docs-svc",
                actor_id="tok:dev_onboard",
                client_ip="10.50.1.10",
                route_template=route,
                status_code=200,
            )
        )
        if al:
            benign_alerts.append(al)

    assert not benign_alerts, f"Benign dev reading /docs should stay quiet: {benign_alerts}"

    # 2) Automated attacker rapidly scrapes specs (0.4s gap) then probes sensitive/403 endpoints immediately
    attacker_ip = "203.0.113.200"
    for doc_path in ("/openapi.json", "/swagger.v1.json", "/api-docs"):
        ts += 400
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="docs-svc",
                actor_id="anon:203_200",
                actor_type="anonymous",
                client_ip=attacker_ip,
                user_agent="python-requests/2.32",
                route_template=doc_path,
                is_doc_or_recon_path=True,
            )
        )

    probe_alerts: list[AlertEvent] = []
    for path, status in (
        ("/api/v1/admin/users", 403),
        ("/api/v1/admin/tokens", 403),
        ("/api/v1/internal/export", 200),
    ):
        ts += 800
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="docs-svc",
                actor_id="tok:attacker_probe",
                client_ip=attacker_ip,
                user_agent="python-requests/2.32",
                route_template=path,
                status_code=status,
            )
        )
        if al:
            probe_alerts.append(al)

    assert any("step0_recon_to_api" in a.categories for a in probe_alerts)
    assert any(a.signals["step0_fast_scrape"] is True for a in probe_alerts)


def test_non_poisonable_etl_bulk_reads_vs_real_slow_exfil_dump() -> None:
    """Habitual scheduled ETL api_token reading its established export route (>=8 clean hits
    spanning >=1h, same subnet, 0 errors, 0 foreign IDs) stays quiet, whereas a sudden slow
    exfiltration dump on a new route fires exfiltration_volume.
    """
    det = BehavioralDetector()
    ts = 1_700_000_000_000

    # Establish habitual ETL token over 3 hours (12 clean runs spaced 15m apart) on its export route
    etl_alerts: list[AlertEvent] = []
    for i in range(12):
        ts += 15 * 60 * 1000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="etl-svc",
                actor_id="tok:nightly_etl",
                actor_type="api_token",
                client_ip="10.60.1.50",
                user_agent="etl-worker/2.1",
                header_fingerprint="hdr:etl",
                tls_fingerprint="tls:etl",
                route_template="/api/v1/reports/daily",
                resp_bytes=80_000,
            )
        )
        if al:
            etl_alerts.append(al)

    # Burst of 5 consecutive 120KB pages on that SAME habitual route from the SAME subnet -> stays quiet!
    for _ in range(5):
        ts += 3_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="etl-svc",
                actor_id="tok:nightly_etl",
                actor_type="api_token",
                client_ip="10.60.1.50",
                user_agent="etl-worker/2.1",
                header_fingerprint="hdr:etl",
                tls_fingerprint="tls:etl",
                route_template="/api/v1/reports/daily",
                resp_bytes=120_000,
            )
        )
        if al:
            etl_alerts.append(al)

    assert not etl_alerts, f"Habitual clean ETL job should stay quiet: {[a.summary for a in etl_alerts]}"

    # Real slow exfil dump: a separate normal analyst token dumps 7x 85KB pages from a new route over 42s
    ts2, warm = _warmup_profile(
        det,
        service="etl-svc",
        actor_id="tok:insider_dump",
        client_ip="10.60.2.10",
        routes=["/api/v1/tickets", "/api/v1/tickets/{int}"],
        count=20,
        start_ts=ts + 10_000,
        step_ms=4_000,
        resp_bytes=1_500,
    )
    assert not warm

    dump_alerts: list[AlertEvent] = []
    for page in range(1, 8):
        ts2 += 6_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts2,
                service="etl-svc",
                actor_id="tok:insider_dump",
                client_ip="10.60.2.10",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:u1",
                tls_fingerprint="tls:u1",
                route_template="/api/v1/customers/export",
                resp_bytes=85_000,
            )
        )
        if al:
            dump_alerts.append(al)

    assert any("exfiltration_volume" in a.categories for a in dump_alerts)


def test_decoupled_rotating_jwt_continuity_and_shared_nat_non_merge_guard() -> None:
    """Rotating short-lived JWTs from one user's stable endpoint link cleanly into ONE logical
    profile, whereas >=3 concurrent distinct tokens behind a shared corporate NAT NEVER merge.
    """
    det = BehavioralDetector()
    ts = 1_700_000_000_000
    svc_name = "jwt-svc"

    # 1) Single user rotates JWT every 2 hours from their dedicated workstation IP
    for rot in range(4):
        tok_id = f"jwt:alice_v{rot}"
        for step in range(8):
            ts += 2_000
            det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service=svc_name,
                    actor_id=tok_id,
                    actor_type="session",
                    client_ip="10.70.1.42",
                    user_agent="Mozilla/5.0 Chrome/130",
                    header_fingerprint="hdr:alice_chrome",
                    route_template="/api/v1/items" if step % 2 == 0 else "/api/v1/profile",
                )
            )
        ts += 2 * 3600 * 1000  # 2h rotation gap (< 8h continuity TTL)

    svc = det.store.get_service(svc_name)
    primary = svc.resolve_actor("jwt:alice_v3")
    assert primary is not None
    assert primary.actor_id == "jwt:alice_v0"
    assert primary.linked_tokens == {"jwt:alice_v0", "jwt:alice_v1", "jwt:alice_v2", "jwt:alice_v3"}
    assert primary.total_events == 32
    assert svc.linked_rotations_count == 3

    # 2) Shared corporate NAT IP: 4 coworkers active concurrently within 5 minutes -> MUST NOT merge!
    nat_ts = ts + 10_000
    coworkers = ["jwt:corp_a", "jwt:corp_b", "jwt:corp_c", "jwt:corp_d"]
    for round_i in range(3):
        for cw in coworkers:
            nat_ts += 500
            det.process_event(
                make_event(
                    timestamp_ms=nat_ts,
                    service=svc_name,
                    actor_id=cw,
                    actor_type="session",
                    client_ip="192.0.2.100",
                    user_agent="Mozilla/5.0 Chrome/130",
                    header_fingerprint="hdr:corp_std",
                    route_template="/api/v1/items",
                )
            )

    # New coworker arriving on the active shared NAT must get their OWN profile, NOT merge!
    nat_ts += 1_000
    det.process_event(
        make_event(
            timestamp_ms=nat_ts,
            service=svc_name,
            actor_id="jwt:corp_e",
            actor_type="session",
            client_ip="192.0.2.100",
            user_agent="Mozilla/5.0 Chrome/130",
            header_fingerprint="hdr:corp_std",
            route_template="/api/v1/items",
        )
    )
    corp_e = svc.resolve_actor("jwt:corp_e")
    assert corp_e is not None
    assert corp_e.actor_id == "jwt:corp_e"
    assert "jwt:corp_e" not in svc.actors["jwt:corp_a"].linked_tokens


def test_inverted_pyramid_catches_sybil_botnet_and_multiday_drip_and_respects_toggle(
    tmp_path: Path,
) -> None:
    """Inverted Behavior Pyramid catches:
    - 4b pattern: 60-IP Sybil botnet where each fresh IP steals only 2 foreign records
    - 4a pattern: multi-day rotating-IP slow drip from 1 authenticated actor
    And stays completely off when `enable_inverted_pyramid=False` (including replay CLI flag).
    """
    def _run_sybil_scenario(enable_pyramid: bool) -> list[AlertEvent]:
        det = BehavioralDetector(
            DetectorConfig(enable_inverted_pyramid=enable_pyramid, cooldown_ms=0)
        )
        ts = 1_700_000_000_000
        # Seed 10 victim owners with 4 private invoice IDs each (40 private records)
        victim_records: list[tuple[str, str]] = []
        for v_idx in range(10):
            owner = f"tok:victim_{v_idx}"
            for r_idx in range(4):
                rec_id = f"inv_{v_idx}_{r_idx}"
                victim_records.append((owner, rec_id))
                ts += 2_000
                det.process_event(
                    make_event(
                        timestamp_ms=ts,
                        service="pb",
                        actor_id=owner,
                        client_ip=f"10.80.{v_idx}.5",
                        route_template="/api/collections/invoices/records/{id}",
                        extracted_ids=[ExtractedID(slot="path:5", value_hash=rec_id, kind="slug")],
                    )
                )

        # 20 fresh Sybil IPs on 20 distinct /24 subnets; each IP takes ONLY 2 foreign records (below per-actor IDOR!)
        bot_alerts: list[AlertEvent] = []
        for b_idx in range(20):
            for offset in range(2):
                _, rec_id = victim_records[(b_idx * 2 + offset) % len(victim_records)]
                ts += 15_000
                al = det.process_event(
                    make_event(
                        timestamp_ms=ts,
                        service="pb",
                        actor_id=f"anon:sybil_ip_{b_idx}",
                        actor_type="anonymous",
                        client_ip=f"198.51.{b_idx + 1}.77",
                        user_agent="python-requests/2.32",
                        header_fingerprint="hdr:botnet_shared",
                        route_template="/api/collections/invoices/records/{id}",
                        extracted_ids=[ExtractedID(slot="path:5", value_hash=rec_id, kind="slug")],
                    )
                )
                if al is not None:
                    bot_alerts.append(al)
        return bot_alerts

    # With pyramid enabled -> catches Sybil botnet!
    enabled_alerts = _run_sybil_scenario(enable_pyramid=True)
    assert len(enabled_alerts) >= 1
    assert any(
        any(p["kind"] == "sybil_foreign_sweep" for p in a.signals.get("pyramid_detections", []))
        for a in enabled_alerts
    )

    # With pyramid disabled -> 2 foreign records per fresh IP stays invisible (0 alerts)
    disabled_alerts = _run_sybil_scenario(enable_pyramid=False)
    assert len(disabled_alerts) == 0

    # 4a pattern: multi-day rotating-IP slow drip (1 authenticated token, 1 foreign record every 3 hours
    # from a new /24 subnet — completely outside any 5-minute window!)
    det_drip = BehavioralDetector(DetectorConfig(enable_inverted_pyramid=True, cooldown_ms=0))
    ts = 1_700_000_000_000
    for v_idx in range(6):
        ts += 2_000
        det_drip.process_event(
            make_event(
                timestamp_ms=ts,
                service="pb",
                actor_id=f"tok:owner_{v_idx}",
                client_ip=f"10.81.{v_idx}.10",
                route_template="/api/collections/invoices/records/{id}",
                extracted_ids=[ExtractedID(slot="path:5", value_hash=f"drip_rec_{v_idx}", kind="slug")],
            )
        )

    drip_alerts: list[AlertEvent] = []
    for hop in range(6):
        ts += 3 * 3600 * 1000  # 3 hours apart -> completely outside 5m sliding window!
        al = det_drip.process_event(
            make_event(
                timestamp_ms=ts,
                service="pb",
                actor_id="tok:slow_drip_attacker",
                actor_type="api_token",
                client_ip=f"203.0.{hop + 10}.44",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:drip",
                route_template="/api/collections/invoices/records/{id}",
                extracted_ids=[ExtractedID(slot="path:5", value_hash=f"drip_rec_{hop}", kind="slug")],
            )
        )
        if al is not None:
            drip_alerts.append(al)

    assert any(
        any(p["kind"] == "distributed_actor_drip" for p in a.signals.get("pyramid_detections", []))
        for a in drip_alerts
    )

    # Replay CLI `--disable-inverted-pyramid` flag & `enable_inverted_pyramid` in replay_stats.json
    in_file = tmp_path / "events.ndjson"
    ev = make_event(timestamp_ms=1_700_000_000_000, service="cli-svc", actor_id="tok:one")
    in_file.write_text(ev.model_dump_json() + "\n", encoding="utf-8")

    stats_on = tmp_path / "stats_on.json"
    stats_off = tmp_path / "stats_off.json"
    assert replay_main(["--input", str(in_file), "--stats-out", str(stats_on), "--quiet"]) == 0
    assert (
        replay_main(
            [
                "--input",
                str(in_file),
                "--stats-out",
                str(stats_off),
                "--disable-inverted-pyramid",
                "--quiet",
            ]
        )
        == 0
    )
    assert json.loads(stats_on.read_text(encoding="utf-8"))["enable_inverted_pyramid"] is True
    assert json.loads(stats_off.read_text(encoding="utf-8"))["enable_inverted_pyramid"] is False


def test_analyst_feedback_unlink_approve_and_confirm_threat() -> None:
    """Explicit analyst feedback actions (`unlink_token`, `unlink_ip`, `approve_expected`,
    `confirm_threat`) mutate investigation state cleanly.
    """
    det = BehavioralDetector()
    ts = 1_700_000_000_000

    # Create a profile with a linked rotated token and two IPs
    for step in range(8):
        ts += 2_000
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="fb-svc",
                actor_id="jwt:p_primary",
                actor_type="session",
                client_ip="10.90.1.10",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:fb",
                route_template="/api/v1/items",
            )
        )
    ts += 30 * 60 * 1000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="fb-svc",
            actor_id="jwt:p_rotated",
            actor_type="session",
            client_ip="10.90.1.10",
            user_agent="Mozilla/5.0 Chrome/130",
            header_fingerprint="hdr:fb",
            route_template="/api/v1/items",
        )
    )
    # Observe a second IP on the profile
    ts += 2_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="fb-svc",
            actor_id="jwt:p_primary",
            actor_type="session",
            client_ip="198.51.100.55",
            user_agent="Mozilla/5.0 Chrome/130",
            header_fingerprint="hdr:fb",
            route_template="/api/v1/items",
        )
    )

    svc = det.store.get_service("fb-svc")
    actor = svc.actors["jwt:p_primary"]
    assert "jwt:p_rotated" in actor.linked_tokens
    assert "198.51.100.55" in actor.seen_ips

    # 1) unlink_token
    res_tok = det.apply_analyst_feedback(
        service="fb-svc",
        actor_id="jwt:p_primary",
        action="unlink_token",
        target_value="jwt:p_rotated",
        note="Different device",
    )
    assert res_tok["status"] == "ok"
    assert "jwt:p_rotated" not in actor.linked_tokens
    assert "jwt:p_rotated" not in svc.token_to_profile

    # 2) unlink_ip
    res_ip = det.apply_analyst_feedback(
        service="fb-svc",
        actor_id="jwt:p_primary",
        action="unlink_ip",
        target_value="198.51.100.55",
        note="Unrelated egress proxy",
    )
    assert res_ip["status"] == "ok"
    assert "198.51.100.55" not in actor.seen_ips
    assert "198.51.100.55" not in actor.baseline_ips

    # 3) approve_expected resets suspicion & registers clean regime explicitly
    actor.suspicion = 62.0
    actor.last_risk_score = 71.0
    res_app = det.apply_analyst_feedback(
        service="fb-svc",
        actor_id="jwt:p_primary",
        action="approve_expected",
        note="Approved scheduled workflow",
    )
    assert res_app["verdict"] == "benign_approved"
    assert actor.suspicion == 0.0
    assert actor.last_risk_score == 0.0
    assert len(actor.regimes) >= 1

    # 4) confirm_threat records confirmed_threat verdict
    res_thr = det.apply_analyst_feedback(
        service="fb-svc",
        actor_id="jwt:p_primary",
        action="confirm_threat",
        note="Verified credential theft",
    )
    assert res_thr["verdict"] == "confirmed_threat"
    assert det.profile_verdicts[("fb-svc", "jwt:p_primary")]["verdict"] == "confirmed_threat"
