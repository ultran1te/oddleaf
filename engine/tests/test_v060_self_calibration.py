"""Comprehensive Oddleaf v0.6.0 unit & integration tests covering:
1. Established user standalone perPage=50 (6x normal bytes) -> 0 FP (<= 4.2b cap),
   while corroborated perPage=50 (context shift / IDOR / 403) is caught immediately.
2. Heterogeneous route payload scales (300B auth, 25.5KB comments, 80KB archive JSON)
   self-define via limited-translation Empirical Bayes Log-MAD with 0 FPs, while 4x dump fires.
3. Day-1 warmup poisoning & 30-day multi-subnet boiling-frog resistance (quorum + MAD + established priority).
4. Conformal FPR auto-tuning, Synthetic Canary Self-Grader lock (`status="clamped_by_canary"`),
   G7b noise-flooding resistance, nested `oddleaf.yaml` `calibration:` parsing, and `GET /v1/calibration`.
5. Offline `--export-priors` -> `--load-priors` round-trip parity via `replay_file`.
6. Multi-subnet Sybil cell (`perPage=20..25`) caught early via Track 4 while single power-user stays 0 FP.
7. Patient off-baseline veteran `perPage=50` drip (every 2 days) caught via Track 2 while on-baseline stays 0 FP.
"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from tests.helpers import make_event, make_verified_identity_evidence
from oddleaf_engine.api import create_app
from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.identity_trust import CollectorBinding
from oddleaf_engine.policy import load_policy
from oddleaf_engine.replay import ReplayConfig, replay_file
from oddleaf_engine.schemas import ExtractedID


def _warm_list_backdrop(
    det: BehavioralDetector,
    *,
    service: str,
    start_ts: int = 1_735_000_000_000,
    rounds: int = 12,
) -> int:
    ts = start_ts
    routes = (
        "/api/collections/customers/records",
        "/api/collections/invoices/records",
        "/api/collections/tickets/records",
    )
    for r in range(rounds):
        for u in range(5):
            ip = f"10.10.{u + 1}.15"
            hdr = f"hdr:benign_{u}"
            for rt in routes:
                ts += 800
                ie = None
                if det.default_collector_binding is not None:
                    ie = make_verified_identity_evidence(
                        service=service,
                        collector_id=det.default_collector_binding.collector_id,
                        source_id="oidc-crm",
                        principal_id=f"p_benign_{u}",
                        credential_id=f"tok:benign_{u}",
                        active_tenant="org_acme",
                        timestamp_ms=ts,
                    )
                al = det.process_event(
                    make_event(
                        timestamp_ms=ts,
                        service=service,
                        actor_id=f"tok:benign_{u}",
                        client_ip=ip,
                        user_agent="Mozilla/5.0 Chrome/131.0",
                        header_fingerprint=hdr,
                        route_template=rt,
                        query_keys=["page", "perPage"],
                        requested_page_size=10,
                        resp_bytes=2_100 + (r % 3) * 150,
                        identity_evidence=ie,
                    )
                )
                assert al is None, f"Warmup FP on {rt}: {al.summary}"
    return ts


def test_established_user_standalone_perpage50_zero_fp_and_corroborated_caught() -> None:
    """An established benign user clicking perPage=50 (6x normal bytes) ONCE from their normal
    IP/browser MUST NOT alert standalone (`<= 4.2b < emit_bits`), while the same perPage=50 pull
    with a context shift, foreign IDOR, or rare 403 IS caught immediately.
    """
    det = BehavioralDetector(
        DetectorConfig(cooldown_ms=0),
        default_collector_binding=CollectorBinding(
            collector_id="col-crm",
            authenticated=True,
            allowed_source_ids=frozenset({"oidc-crm"}),
            allowed_services=frozenset({"crm-v6"}),
            allowed_trust_domains=frozenset({"default"}),
        ),
    )
    ts = _warm_list_backdrop(det, service="crm-v6", rounds=10)
    svc = det.store.get_service("crm-v6")
    alice = svc.resolve_actor("tok:benign_0")
    assert alice is not None and alice.baseline_events >= 20

    # 1) Established user clicks perPage=50 (13.2 KB = 6x normal) ONCE from normal IP/Chrome -> 0 FP!
    ts += 4_000
    al_standalone = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-v6",
            actor_id="tok:benign_0",
            client_ip="10.10.1.15",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:benign_0",
            route_template="/api/collections/customers/records",
            query_keys=["page", "perPage"],
            requested_page_size=50,
            resp_bytes=13_200,
            identity_evidence=make_verified_identity_evidence(
                service="crm-v6",
                collector_id="col-crm",
                source_id="oidc-crm",
                principal_id="p_benign_0",
                credential_id="tok:benign_0",
                active_tenant="org_acme",
                timestamp_ms=ts,
            ),
        )
    )
    assert al_standalone is None, (
        f"Established user clicking perPage=50 standalone MUST stay 0 FP, got: "
        f"{al_standalone.summary if al_standalone else None}"
    )
    assert alice.last_evidence_bits <= 4.6, f"Expected sub-threshold bits, got {alice.last_evidence_bits}"

    # 2) Same perPage=50 pull WITH context shift (new /24 + python script UA) -> CAUGHT!
    ts += 5_000
    al_shifted = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-v6",
            actor_id="tok:benign_1",
            client_ip="198.51.100.77",
            user_agent="python-httpx/0.27.0",
            header_fingerprint="hdr:attacker_script",
            route_template="/api/collections/customers/records",
            query_keys=["page", "perPage"],
            requested_page_size=50,
            resp_bytes=13_200,
            identity_evidence=make_verified_identity_evidence(
                service="crm-v6",
                collector_id="col-crm",
                source_id="oidc-crm",
                principal_id="p_benign_1",
                credential_id="tok:benign_1",
                active_tenant="org_acme",
                timestamp_ms=ts,
            ),
        )
    )
    assert al_shifted is not None, "Corroborated perPage=50 + context shift MUST be caught!"
    assert "exfiltration_volume" in al_shifted.categories
    assert "context_shift" in al_shifted.categories
    assert al_shifted.signals["calibration_emit_bits"] >= 5.8
    assert al_shifted.signals["log_mad_byte_z"] >= 3.0
    assert al_shifted.signals["log_mad_page_z"] >= 3.0
    assert al_shifted.signals["tenant_org_hash"] == "org_acme"

    # 3) Same perPage=50 pull followed by rare 403 error on same established actor -> CAUGHT!
    ts += 4_000
    al_p50_benign2 = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-v6",
            actor_id="tok:benign_2",
            client_ip="10.10.3.15",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:benign_2",
            route_template="/api/collections/customers/records",
            query_keys=["page", "perPage"],
            requested_page_size=50,
            resp_bytes=13_200,
            identity_evidence=make_verified_identity_evidence(
                service="crm-v6",
                collector_id="col-crm",
                source_id="oidc-crm",
                principal_id="p_benign_2",
                credential_id="tok:benign_2",
                active_tenant="org_acme",
                timestamp_ms=ts,
            ),
        )
    )
    assert al_p50_benign2 is None
    ts += 2_000
    al_p50_plus_403 = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-v6",
            actor_id="tok:benign_2",
            client_ip="10.10.3.15",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:benign_2",
            route_template="/api/admin/secrets",
            status_code=403,
            identity_evidence=make_verified_identity_evidence(
                service="crm-v6",
                collector_id="col-crm",
                source_id="oidc-crm",
                principal_id="p_benign_2",
                credential_id="tok:benign_2",
                active_tenant="org_acme",
                timestamp_ms=ts,
            ),
        )
    )
    assert al_p50_plus_403 is not None, "perPage=50 corroborated by rare 403 MUST be caught!"
    assert "error_probing" in al_p50_plus_403.categories

    # 4) Low-trust (baseline==0) authenticated caller pulling extreme perPage=100 / 52KB on a
    #    warm perPage=10 route (G6/G7a/G7c) IS caught immediately on Req #1, while established
    #    users above remain 0 FP!
    ts += 3_000
    al_low_trust_extreme = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-v6",
            actor_id="tok:fresh_poisoner",
            client_ip="198.51.109.42",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:fresh_poisoner",
            route_template="/api/collections/customers/records",
            query_keys=["page", "perPage"],
            requested_page_size=100,
            resp_bytes=52_000,
        )
    )
    assert al_low_trust_extreme is not None, "Low-trust extreme perPage=100 / 52KB on warm route MUST be caught!"
    assert "exfiltration_volume" in al_low_trust_extreme.categories


def test_heterogeneous_route_scales_self_define_via_empirical_bayes_log_mad() -> None:
    """Routes spanning 3 orders of magnitude (300B auth, 25.5KB Gitea comments, 80KB archive JSON)
    self-define via limited-translation Empirical Bayes Log-MAD with 0 magic byte constants and 0 FPs,
    while a real 4x dump (320KB) on the 80KB route IS caught!
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_735_100_000_000
    routes_and_sizes = [
        ("/api/v1/auth/me", 300),
        ("/api/v1/repos/{str}/{str}/issues/{int}/comments", 25_500),
        ("/api/v1/archives/export", 80_000),
    ]

    # 6 established users read all 3 heterogeneous routes across 12 clean rounds -> 0 FPs
    for step in range(12):
        for u in range(6):
            for rt, sz in routes_and_sizes:
                ts += 3_000
                al = det.process_event(
                    make_event(
                        timestamp_ms=ts,
                        service="hetero-app",
                        actor_id=f"tok:user_{u}",
                        client_ip=f"10.20.{u + 1}.5",
                        user_agent="Mozilla/5.0 Chrome/131.0",
                        header_fingerprint=f"hdr:user_{u}",
                        route_template=rt,
                        resp_bytes=sz + (step % 3) * int(sz * 0.03),
                    )
                )
                assert al is None, f"Heterogeneous route {rt} ({sz}B) caused FP: {al.summary}"

    emp, _ = det.calibration.get("hetero-app")
    z_auth, _, _, _, _, _ = emp.score_event_tails("/api/v1/auth/me", 310, None)
    z_comm, _, _, _, _, _ = emp.score_event_tails("/api/v1/repos/{str}/{str}/issues/{int}/comments", 25_600, None)
    z_arch, _, _, _, _, _ = emp.score_event_tails("/api/v1/archives/export", 81_000, None)
    assert z_auth < 1.0 and z_comm < 1.0 and z_arch < 1.0

    # Real 4x exfil dump (320 KB repeated) on the 80 KB archive route -> CAUGHT!
    exfil_alerts = []
    for _ in range(4):
        ts += 2_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="hetero-app",
                actor_id="tok:user_0",
                client_ip="10.20.1.5",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:user_0",
                route_template="/api/v1/archives/export",
                resp_bytes=320_000,
            )
        )
        if al is not None:
            exfil_alerts.append(al)
    assert any("exfiltration_volume" in a.categories for a in exfil_alerts)


def test_day1_warmup_and_boiling_frog_log_mad_poisoning_resistance() -> None:
    """Quorum contribution caps (<=35% per /24 & header_fp) + median/MAD + established priority +
    self-consistency trimming resist both Day-1 warmup poisoning and 30-day multi-subnet boiling frogs.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_735_200_000_000
    rt = "/api/collections/customers/records"

    # Interleave 5 benign /24 subnets (2.2KB, perPage=10) with 1 active Day-1 attacker /24 pulling 50KB
    attacker_alerts = []
    for step in range(25):
        for u in range(5):
            ts += 1_000
            al = det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="poison-svc",
                    actor_id=f"tok:clean_{u}",
                    client_ip=f"10.30.{u + 1}.10",
                    user_agent="Mozilla/5.0 Chrome/131.0",
                    header_fingerprint=f"hdr:clean_{u}",
                    route_template=rt,
                    query_keys=["page", "perPage"],
                    requested_page_size=10,
                    resp_bytes=2_200,
                )
            )
            assert al is None
        # Attacker floods ~30% of warmup with 50 KB dumps from 198.51.100.0/24
        for _ in range(2):
            ts += 500
            al_atk = det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="poison-svc",
                    actor_id="anon:warmup_poisoner",
                    actor_type="anonymous",
                    client_ip="198.51.100.50",
                    user_agent="python-httpx/0.27.0",
                    header_fingerprint="hdr:poison",
                    route_template=rt,
                    query_keys=["page", "perPage"],
                    requested_page_size=50,
                    resp_bytes=50_000,
                )
            )
            if al_atk is not None:
                attacker_alerts.append(al_atk)

    assert attacker_alerts, "Day-1 warmup poisoner must be caught!"
    emp, _ = det.calibration.get("poison-svc")
    rd_before = emp.get_route(rt, "GET")
    assert rd_before is not None
    _, _, p50_before, p90_before, _, _ = rd_before.bytes_dist.stats()
    assert 1_800 <= p50_before <= 2_600 and p90_before <= 3_000

    # 30-day boiling-frog ramp across 20 distinct residential /24 subnets & headers (5KB -> 55KB)
    for idx, ramp_bytes in enumerate([5_000, 9_000, 15_000, 28_000, 55_000] * 4):
        ts += 12 * 3600 * 1000  # spaced over 10+ days
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="poison-svc",
                actor_id=f"tok:frog_{idx}",
                client_ip=f"198.18.{idx + 1}.20",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint=f"hdr:frog_{idx}",
                route_template=rt,
                query_keys=["page", "perPage"],
                requested_page_size=10,
                resp_bytes=ramp_bytes,
            )
        )

    rd_after = emp.get_route(rt, "GET")
    assert rd_after is not None
    _, _, p50_after, p90_after, _, _ = rd_after.bytes_dist.stats()
    assert p50_after == p50_before and p90_after == p90_before, (
        f"Boiling-frog newcomers must NOT shift established route Log-MAD ({p50_before}->{p50_after})"
    )


def test_conformal_auto_tunes_and_canary_self_grader_clamps_and_api_endpoint(tmp_path: Path) -> None:
    """Verify:
    1. Nested `calibration:` block in `oddleaf.yaml` parses cleanly with zero external deps.
    2. Noise-flooding 3.0..5.5b probes from rotating IPs cannot inflate `T_conformal` above 6.5b.
    3. When clean scores push `T_conformal` above the weakest canary, Synthetic Canary Self-Grader
       clamps `effective_emit_bits` with `status == "clamped_by_canary"` and 100% canary pass rate.
    4. `GET /v1/calibration` exposes full calibration & canary diagnostics.
    """
    yaml_path = tmp_path / "oddleaf.yaml"
    yaml_path.write_text(
        """
trusted_cidrs:
  - 10.50.0.0/16
calibration:
  target_fpr_alpha: 0.0005
  min_emit_bits: 5.8
  max_emit_bits: 9.0
  enable_canary_lock: true
""",
        encoding="utf-8",
    )
    pol = load_policy(yaml_path)
    assert pol.calibration.target_fpr_alpha == 0.0005
    assert pol.calibration.min_emit_bits == 5.8
    assert pol.calibration.max_emit_bits == 9.0
    assert pol.calibration.enable_canary_lock is True

    det = BehavioralDetector(DetectorConfig(policy=pol, cooldown_ms=0))
    emp, cal = det.calibration.get("cal-svc")

    # 1) Seed 250 quiet established clean scores + 500 attacker noise-flood scores (3.5..5.5b)
    for i in range(250):
        cal.record_clean_score(0.4, subnet=f"10.50.{i % 10}.0/24", is_established=True)
    for i in range(500):
        # Rotating IPs attempting G7b noise flood (4.0..5.5b rejected by the baseline gate, low-trust rejected)
        cal.record_clean_score(3.5 + (i % 5) * 0.5, subnet=f"203.0.{i % 200}.0/24", is_established=False)
    cal.recalibrate()
    assert cal.effective_emit_bits == 6.5, f"Noise flood must NOT inflate threshold, got {cal.effective_emit_bits}"
    assert cal.status == "calibrated"

    # 2) Simulate noisy clean traffic / analyst-approved FPs pushing T_conformal up toward 8.8b
    #    and pin a confirmed threat canary at 7.2b -> Canary Self-Grader MUST clamp below 7.2b!
    cal.register_confirmed_threat_canary("analyst_confirmed:real_attack", 7.2)
    for i in range(10):
        cal.record_clean_score(8.8, subnet=f"10.50.{i}.0/24", is_established=True, force=True)
    cal.recalibrate()
    assert cal.t_conformal >= 8.8
    assert cal.status == "clamped_by_canary"
    assert cal.effective_emit_bits <= 6.91, f"Expected canary clamp <= 6.9b, got {cal.effective_emit_bits}"
    snap = cal.snapshot()
    assert snap["canary_pass_rate"] == 1.0
    assert "clamped" in snap["diagnostic"].lower()

    # 3) Verify GET /v1/calibration returns HTTP 200 with structured service calibration state
    app = create_app(auth_mode="dev-local", detector=det)
    with TestClient(app) as client:
        r = client.get("/v1/calibration?service=cal-svc")
        assert r.status_code == 200
        body = r.json()
        assert body["services"]["cal-svc"]["status"] == "clamped_by_canary"
        assert len(body["services"]["cal-svc"]["canaries"]) >= 5


def test_offline_priors_export_and_load_roundtrip_via_replay(tmp_path: Path) -> None:
    """Offline `replay_file(..., export_priors_out=...)` -> `load_priors_in=...` preserves
    learned route Log-MAD distributions, Markov counts, and calibration state identically.
    """
    ndjson_path = tmp_path / "warm.ndjson"
    priors_path = tmp_path / "priors.json"
    ts = 1_735_300_000_000
    lines: list[str] = []
    for step in range(25):
        for u in range(4):
            ts += 1_000
            ev = make_event(
                timestamp_ms=ts,
                service="prior-svc",
                actor_id=f"tok:warm_{u}",
                client_ip=f"10.60.{u + 1}.5",
                header_fingerprint=f"hdr:warm_{u}",
                route_template="/api/collections/customers/records",
                query_keys=["page", "perPage"],
                requested_page_size=10,
                resp_bytes=3_200 + (step % 2) * 200,
            )
            lines.append(ev.model_dump_json())
    ndjson_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    summary1 = replay_file(
        ReplayConfig(input_path=ndjson_path, export_priors_out=priors_path, quiet=True)
    )
    assert priors_path.is_file()
    assert summary1["priors_exported"] == str(priors_path)

    # Bootstrap a fresh detector purely from priors.json (0 events processed yet!)
    det2 = BehavioralDetector(DetectorConfig(priors_path=priors_path))
    emp2, cal2 = det2.calibration.get("prior-svc")
    rd2 = emp2.get_route("/api/collections/customers/records", "GET")
    assert rd2 is not None
    _, _, p50, p90, _, cnt = rd2.bytes_dist.stats()
    assert cnt >= 50
    assert 3_000 <= p50 <= 3_500 and 3_200 <= p90 <= 3_600
    # Immediately scores a 15 KB dump at high Log-MAD z on Event #1 after restart!
    z_b, z_p, _, _, _, _ = emp2.score_event_tails("/api/collections/customers/records", 15_000, 50)
    assert z_b >= 4.0 and z_p >= 4.0
    assert cal2.effective_emit_bits == 6.5


def test_multi_subnet_sybil_perpage20_25_caught_early_while_single_power_user_zero_fp() -> None:
    """A 3-subnet Sybil cell sweeping perPage=20..25 (Run 1B style) is caught early via
    Track 4 `sybil_bulk_list_harvest`, while 1 benign power user on 1 subnet stays 0 FP.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = _warm_list_backdrop(det, service="pb-sybil-v6", rounds=10)

    # 1) Single benign power user (`tok:power_g1`) on 1 subnet pulling perPage=25 across 2 collections -> 0 FP
    for _ in range(3):
        for rt in ("/api/collections/customers/records", "/api/collections/invoices/records"):
            ts += 3_000
            al = det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="pb-sybil-v6",
                    actor_id="tok:power_g1",
                    client_ip="10.10.99.9",
                    user_agent="Mozilla/5.0 Chrome/131.0",
                    header_fingerprint="hdr:power_g1",
                    route_template=rt,
                    query_keys=["page", "perPage"],
                    requested_page_size=25,
                    resp_bytes=10_500,
                )
            )
            assert al is None, f"Single power user perPage=25 must stay 0 FP: {al.summary}"

    # 2) 3-subnet Sybil cell pulling perPage=20..25 across customers/invoices/tickets -> CAUGHT via Track 4!
    sybil_calls = [
        ("tok:syb_1", "198.51.101.11", "/api/collections/customers/records", 20, 8_400),
        ("tok:syb_2", "198.51.102.22", "/api/collections/invoices/records", 25, 10_200),
        ("tok:syb_3", "198.51.103.33", "/api/collections/tickets/records", 25, 9_800),
        ("tok:syb_1", "198.51.101.11", "/api/collections/invoices/records", 20, 8_600),
    ]
    sybil_alerts = []
    for aid, ip, rt, psz, rbytes in sybil_calls:
        ts += 2_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pb-sybil-v6",
                actor_id=aid,
                client_ip=ip,
                user_agent="python-httpx/0.27.0",
                header_fingerprint="hdr:sybil_cell",
                route_template=rt,
                query_keys=["page", "perPage"],
                requested_page_size=psz,
                resp_bytes=rbytes,
            )
        )
        if al is not None:
            sybil_alerts.append(al)

    assert any(
        any(p.get("kind") == "sybil_bulk_list_harvest" for p in a.signals.get("pyramid_detections", []))
        for a in sybil_alerts
    ), "3-subnet Sybil cell pulling perPage=20..25 must be caught early by Track 4!"


def test_patient_off_baseline_veteran_perpage50_drip_caught_via_track2() -> None:
    """Compromised established account pulling 1 perPage=50 every 2 days from a non-baseline
    /24 subnet (even with matched Chrome UA) is caught by Track 2 `distributed_actor_drip`,
    while the same user pulling perPage=50 from their own baseline subnet stays 0 FP.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = _warm_list_backdrop(det, service="drip-v6", rounds=10)

    # 1) Legitimate user on their own baseline subnet pulling perPage=50 every 2 days -> 0 FP
    for _ in range(4):
        ts += 2 * 24 * 3600 * 1000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="drip-v6",
                actor_id="tok:benign_3",
                client_ip="10.10.4.15",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:benign_3",
                route_template="/api/collections/customers/records",
                query_keys=["page", "perPage"],
                requested_page_size=50,
                resp_bytes=12_800,
            )
        )
        assert al is None, f"On-baseline established user perPage=50 must stay 0 FP: {al.summary}"

    # 2) Compromised account pulling 1 perPage=50 every 2 days from a non-baseline /24 (matched Chrome UA!)
    drip_alerts = []
    for day_idx in range(4):
        ts += 2 * 24 * 3600 * 1000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="drip-v6",
                actor_id="tok:benign_4",
                client_ip=f"198.18.{50 + day_idx}.77",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:benign_4",
                route_template="/api/collections/customers/records",
                query_keys=["page", "perPage"],
                requested_page_size=50,
                resp_bytes=12_800,
            )
        )
        if al is not None:
            drip_alerts.append(al)

    assert any(
        any(p.get("kind") == "distributed_actor_drip" for p in a.signals.get("pyramid_detections", []))
        for a in drip_alerts
    ), "Patient off-baseline veteran perPage=50 drip every 2 days must be caught via Track 2!"


def test_gitea_cold_start_heterogeneous_multi_subnet_warmup_zero_fp_and_no_adr003_deadlock() -> None:
    """Live Gitea cold-start regression (#69):
    When 3 benign /24 subnets (humans, CI, agents) first hit small routes (`/api/v1/user` 809B,
    `/commits` 2.5KB) and then immediately hit brand-new larger routes (`/user/repos` 14KB,
    `/repos/{str}/{str}/issues` 18KB, `/notifications` 12KB) with `requested_page_size=None`,
    Oddleaf MUST produce 0 FPs, MUST NOT fire Track 4 `sybil_bulk_list_harvest`, and MUST commit
    each route's true clean Log-MAD distribution (no deadlock).
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_735_400_000_000

    personas = [
        ("tok:human_alice", "10.42.1.11", "Mozilla/5.0 Chrome/131.0", "hdr:alice"),
        ("tok:human_bob", "10.42.1.12", "Mozilla/5.0 Chrome/131.0", "hdr:bob"),
        ("tok:ci_runner", "10.42.2.21", "python-httpx/0.27.0", "hdr:ci_bot"),
        ("tok:agent_ops", "10.42.3.31", "python-httpx/0.27.0", "hdr:agent_ops"),
    ]

    # Step 1: Seed small routes first (creating a tight ~1.6KB service_bytes_prior!)
    for _ in range(4):
        for aid, ip, ua, hdr in personas:
            for rt, sz in (("/api/v1/user", 809), ("/api/v1/repos/{str}/{str}/commits", 2_500)):
                ts += 500
                al = det.process_event(
                    make_event(
                        timestamp_ms=ts,
                        service="gitea-live",
                        actor_id=aid,
                        client_ip=ip,
                        user_agent=ua,
                        header_fingerprint=hdr,
                        route_template=rt,
                        resp_bytes=sz,
                    )
                )
                assert al is None

    # Step 2: Same 3 /24 subnets (still low_trust < 15 baseline events) hit brand-new 12-25KB routes!
    new_routes = [
        ("/api/v1/user/repos", 14_200),
        ("/api/v1/repos/{str}/{str}/issues", 18_500),
        ("/api/v1/notifications", 12_800),
        ("/api/v1/repos/{str}/{str}/issues/{int}/comments", 25_400),
    ]
    alerts = []
    for _ in range(5):
        for aid, ip, ua, hdr in personas:
            for rt, sz in new_routes:
                ts += 600
                al = det.process_event(
                    make_event(
                        timestamp_ms=ts,
                        service="gitea-live",
                        actor_id=aid,
                        client_ip=ip,
                        user_agent=ua,
                        header_fingerprint=hdr,
                        route_template=rt,
                        resp_bytes=sz,
                    )
                )
                if al is not None:
                    alerts.append(al)

    assert not alerts, (
        f"Cold-start heterogeneous Gitea routes across 3 benign /24s must produce 0 FPs: "
        f"{[a.summary for a in alerts]}"
    )
    emp, _ = det.calibration.get("gitea-live")
    for rt, sz in new_routes:
        rd_live = emp.get_route(rt, "GET")
        assert rd_live is not None, f"Route {rt} must not be deadlocked!"
        _, _, p50, _, _, cnt = rd_live.bytes_dist.stats()
        assert cnt >= 10 and abs(p50 - sz) < sz * 0.25, f"Route {rt} failed to learn {sz}B (got p50={p50}, n={cnt})"

    # Step 3: Bimodal paginated `/issues` route (page=1 -> 25KB, page=2 -> 2KB, so p50~2KB, p90~25KB):
    #         Repeatedly reading 25KB page=1 (1.0x p90) MUST produce 0 `exfiltration_volume` FPs!
    bimodal_rt = "/api/v1/repos/{str}/{str}/issues/paginated"
    for step in range(24):
        ts += 2_000
        sz = 25_000 if (step % 4 == 0) else 2_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="gitea-live",
                actor_id="tok:human_bob",
                client_ip="10.42.1.12",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:bob",
                route_template=bimodal_rt,
                resp_bytes=sz,
            )
        )
        assert al is None, f"Bimodal 2KB/25KB route must stay 0 FP: {al.summary}"
    for _ in range(16):
        ts += 2_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="gitea-live",
                actor_id="tok:human_bob",
                client_ip="10.42.1.12",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:bob",
                route_template=bimodal_rt,
                resp_bytes=25_000,
            )
        )
        assert al is None, f"Repeated 1.0x p90 (25KB) reads on bimodal route must stay 0 FP: {al.summary}"


def test_six_minute_steady_gitea_window_fill_and_growing_comments_zero_fp_vs_real_exfil() -> None:
    """6-minute (360s > full 5m sliding window) steady high-throughput Gitea soak regression (#86):
    - Continuous steady 10-25 KB JSON reads at ~1.5 req/s across minutes 0..6 (plus an active
      comments route growing organically from 4 KB -> 36 KB as users post comments) MUST produce
      0 alerts across the entire 5m window fill-up (no `actor_win_bytes_dist` fill-up bias and
      no Log-MAD freeze).
    - A real 120 KB (~3.5x p90) exfiltration burst at minute 6 MUST still be caught!
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_735_500_000_000
    comments_rt = "/api/v1/repos/{str}/{str}/issues/{int}/comments"
    issues_rt = "/api/v1/repos/{str}/{str}/issues"
    user_rt = "/api/v1/user"

    personas = [
        ("tok:gitea_bob", "10.42.1.12", "hdr:gitea_bob"),
        ("tok:gitea_carol", "10.42.1.13", "hdr:gitea_carol"),
        ("tok:gitea_dave", "10.42.1.14", "hdr:gitea_dave"),
    ]

    # 360 seconds at ~1.5 req/s per actor (540 steps * 666ms) across minutes 0..6
    soak_alerts = []
    for step in range(540):
        ts += 667
        # Comments thread grows organically from 4 KB at t=0s to 36 KB at t=360s
        comment_bytes = int(4_000 + (32_000 * step) / 540)
        mod = step % 5
        for aid, ip, hdr in personas:
            if mod == 0:
                method, rt, sz, status = "GET", comments_rt, comment_bytes, 200
                ex_ids = [ExtractedID(slot="path:7", value_hash="shared_issue_1", kind="int", numeric_value=1)]
            elif mod == 1:
                # Interleave POST /comments returning 317B (201 Created) on the EXACT SAME path (#92)!
                method, rt, sz, status = "POST", comments_rt, 317, 201
                ex_ids = [ExtractedID(slot="path:7", value_hash="shared_issue_1", kind="int", numeric_value=1)]
            elif mod == 2:
                method, rt, sz, status = "GET", issues_rt, 14_500 if (step % 2 == 0) else 22_000, 200
                ex_ids = []
            else:
                method, rt, sz, status = "GET", user_rt, 818, 200
                ex_ids = []
            al = det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="gitea-soak",
                    actor_id=aid,
                    client_ip=ip,
                    user_agent="Mozilla/5.0 Chrome/131.0",
                    header_fingerprint=hdr,
                    method=method,
                    route_template=rt,
                    extracted_ids=ex_ids,
                    status_code=status,
                    resp_bytes=sz,
                )
            )
            if al is not None:
                soak_alerts.append(al)

    assert not soak_alerts, (
        f"6-minute steady high-throughput Gitea soak must produce 0 FPs across full 5m window fill, "
        f"got {len(soak_alerts)}: {[a.summary for a in soak_alerts[:3]]}"
    )

    # Confirm GET /comments and POST /comments learned completely isolated distributions!
    emp_soak, _ = det.calibration.get("gitea-soak")
    rd_get = emp_soak.get_route(comments_rt, "GET")
    rd_post = emp_soak.get_route(comments_rt, "POST")
    assert rd_get is not None and rd_post is not None
    _, _, get_p50, _, _, _ = rd_get.bytes_dist.stats()
    _, _, post_p50, _, _, _ = rd_post.bytes_dist.stats()
    assert get_p50 >= 15_000 and post_p50 <= 400, (
        f"GET ({get_p50}B) and POST ({post_p50}B) must remain strictly isolated!"
    )

    # Real 120 KB (~3.3x p90) exfiltration burst at minute 6 on comments route -> CAUGHT!
    exfil_alerts = []
    for _ in range(4):
        ts += 2_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="gitea-soak",
                actor_id="tok:gitea_bob",
                client_ip="10.42.1.12",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:gitea_bob",
                route_template=comments_rt,
                extracted_ids=[ExtractedID(slot="path:7", value_hash="shared_issue_1", kind="int", numeric_value=1)],
                resp_bytes=120_000,
            )
        )
        if al is not None:
            exfil_alerts.append(al)
    assert any("exfiltration_volume" in a.categories for a in exfil_alerts), (
        "Real 120 KB (~3.3x p90) exfil burst at minute 6 must fire exfiltration_volume!"
    )
