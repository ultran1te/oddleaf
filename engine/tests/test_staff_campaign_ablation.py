"""Stage 2B tests: correlated campaign evidence deduplication & staff-aware triage vs misuse.

Verifies:
1. Single `PyramidDetection` never double-counts `pyramid_secondary` bits into `evidence_bits`
   (secondary categories remain 0-bit category annotations only).
2. Benign human-cadence verified staff triage (both office `trusted_cidrs` and familiar
   remote/shared NAT context) emits ZERO false H/C alerts and does NOT pollute
   `sybil_foreign_sweep`, while an unverified non-staff actor on the EXACT SAME shared NAT IP
   performing cross-tenant IDOR IS still caught (never inferring authorization from NAT alone).
3. Independently labeled staff-account misuse is 100% DETECTED across all 3 vectors:
   (a) hijacked staff token from a novel IP/client (`context_shift` + `idor_cross_actor`),
   (b) staff token running fast scripted cross-tenant scraping (`script:` UA or rapid `<2s` IAT),
   (c) staff token performing 403 admin probing or bulk exfiltration.
"""

from __future__ import annotations

import ipaddress
import uuid

from tests.helpers import make_verified_identity_evidence
from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.evidence import EventEvaluationContext, evaluate_evidence
from oddleaf_engine.identity_trust import CollectorBinding, IdentitySourceRecord, SourceRegistry
from oddleaf_engine.inverted_pyramid import PyramidDetection
from oddleaf_engine.policy import IdentityStaffRule, OddleafPolicy
from oddleaf_engine.schemas import ExtractedID, TelemetryEvent


def _make_iam_detector(pol: OddleafPolicy) -> BehavioralDetector:
    reg = SourceRegistry()
    reg.register(
        IdentitySourceRecord(
            id="oidc-iam",
            name="Cloud IAM OIDC",
            source_kind="oidc_jwt",
            services=("cloud-iam",),
            trust_domain="default",
            mode="active",
            enabled=True,
        )
    )
    binding = CollectorBinding(
        collector_id="col-iam",
        authenticated=True,
        allowed_source_ids=frozenset({"oidc-iam"}),
        allowed_services=frozenset({"cloud-iam"}),
        allowed_trust_domains=frozenset({"default"}),
    )
    return BehavioralDetector(
        DetectorConfig(policy=pol),
        source_registry=reg,
        default_collector_binding=binding,
    )


def _ev(
    *,
    ts_ms: int,
    service: str = "cloud-iam",
    actor_id: str,
    client_ip: str,
    route_template: str,
    method: str = "GET",
    status_code: int = 200,
    resp_bytes: int = 1200,
    user_agent: str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0.0.0",
    header_fp: str = "hdr:staff001",
    tls_fp: str = "tls:staff001",
    jwt_role: str | None = None,
    jwt_sub_hash: str | None = None,
    jwt_org_hash: str | None = None,
    extracted_ids: list[ExtractedID] | None = None,
    requested_page_size: int | None = None,
) -> TelemetryEvent:
    ie = None
    if jwt_role or jwt_sub_hash or jwt_org_hash:
        ie = make_verified_identity_evidence(
            service=service,
            collector_id="col-iam",
            source_id="oidc-iam",
            principal_id=f"p_{jwt_sub_hash or actor_id}",
            credential_id=actor_id,
            roles=[jwt_role] if jwt_role else [],
            role_namespace="realm_access",
            active_tenant=jwt_org_hash,
            timestamp_ms=ts_ms,
        )
    return TelemetryEvent(
        schema_version="1.0",
        event_id=f"evt_{uuid.uuid4().hex[:12]}",
        timestamp_ms=ts_ms,
        service=service,
        actor_id=actor_id,
        actor_type="api_token",
        method=method,
        route_template=route_template,
        status_code=status_code,
        req_bytes=220,
        resp_bytes=resp_bytes,
        latency_ms=18.0,
        client_ip=client_ip,
        user_agent=user_agent,
        header_fingerprint=header_fp,
        tls_fingerprint=tls_fp,
        extracted_ids=extracted_ids or [],
        requested_page_size=requested_page_size,
        identity_evidence=ie,
    )


def _seed_customer_records(det: BehavioralDetector, t0: int, n_customers: int = 10) -> list[str]:
    """Seed distinct customer-owned account IDs so cross-actor reads are unambiguously foreign."""
    owned_hashes: list[str] = []
    for i in range(n_customers):
        val_hash = f"acct_hash_{i:04d}"
        owned_hashes.append(val_hash)
        # Each customer accesses their own account 3 times to establish clear exclusive ownership
        for j in range(3):
            det.process_event(
                _ev(
                    ts_ms=t0 + i * 30_000 + j * 5_000,
                    actor_id=f"tok:cust_{i}",
                    client_ip=f"192.0.2.{10 + i}",
                    route_template="/api/iam/accounts/{id}",
                    header_fp=f"hdr:cust{i:02d}",
                    tls_fp=f"tls:cust{i:02d}",
                    jwt_role="member",
                    jwt_sub_hash=f"sub:cust_{i}",
                    jwt_org_hash=f"org:cust_{i}",
                    extracted_ids=[ExtractedID(slot="path:id", kind="uuid", value_hash=val_hash)],
                )
            )
    return owned_hashes


def test_single_pyramid_detection_never_double_counts_secondary_bits() -> None:
    """One PyramidDetection contributes ONE pyramid bit score (<=8.5b); pyramid_secondary is 0.0b."""
    t0 = 1_760_000_000_000
    ev = _ev(
        ts_ms=t0,
        actor_id="tok:suspect",
        client_ip="203.0.113.10",
        route_template="/api/iam/accounts/{id}",
    )
    pdet = PyramidDetection(
        kind="sybil_foreign_sweep",
        tier=2,
        tier_name="7d-campaign",
        bucket_key="foreign_sweep:/api/iam/accounts/{id}[path:id]",
        route_template="/api/iam/accounts/{id}",
        points=75.0,
        categories=("idor_cross_actor", "id_enumeration"),
        summary="Coordinated multi-IP foreign sweep on /api/iam/accounts/{id}",
        stats={"low_trust_subnets": 4, "distinct_target_ids": 10},
    )
    ctx = EventEvaluationContext(
        event=ev,
        now_ms=t0,
        subnet="203.0.113.0/24",
        ua_family="browser:chrome",
        blast_radius=1.0,
        route_is_high_sensitivity=False,
        is_recon=False,
        is_provision_event=False,
        is_sensitive_list_route=False,
        is_trusted_ip=False,
        is_staff_cohort=False,
        is_veteran=False,
        is_low_trust=True,
        freshly_provisioned=False,
        provisioned_had_registration=False,
        provisioned_inherited_4xx=0,
        probation_weight=0.0,
        in_clean_onboarding_cohort=False,
        is_spa_parallel_mount=False,
        baseline_events=15,
        baseline_mean_bytes=1200.0,
        baseline_median_iat=20.0,
        baseline_4xx_rate=0.0,
        baseline_id_ratio=0.1,
        is_unseen_route_for_actor=False,
        same_subnet_as_baseline=True,
        n_baseline_subnets=1,
        n_baseline_ips=1,
        ip_in_baseline=True,
        n_baseline_ua_families=1,
        uaf_in_baseline=True,
        ua_in_baseline=True,
        n_baseline_headers=1,
        header_in_baseline=True,
        n_baseline_tls=1,
        tls_in_baseline=True,
        distinct_recent_subnets=1,
        route_rarity_bits=2.0,
        veteran_adopted_tx=False,
        eff_markov_surp=1.0,
        rolling_markov_surp=1.0,
        markov_obs=5,
        self_dist=0.1,
        self_regime_z=0.5,
        peer_dist=0.5,
        has_mature_cluster=False,
        has_bursty_clean_regime=False,
        seq_model_ready=False,
        seq_obs=0,
        seq_rolling_surp=0.0,
        seq_zscore=0.0,
        seq_mean=0.0,
        clean_p50_bytes=1200.0,
        clean_p90_bytes=2000.0,
        clean_b_n=20,
        clean_p50_page=None,
        clean_p90_page=None,
        clean_p_n=0,
        rel_byte_ratio=1.0,
        byte_vs_p90=0.6,
        page_size_ratio=0.0,
        win_len=5,
        win_4xx=0,
        win_auth_err=0,
        eff_4xx_rate=0.0,
        max_4xx=0,
        max_auth_err=0,
        win_resp_bytes=6000,
        large_resp_count=0,
        large_resp_bytes_sum=0,
        recent_10s_count=1,
        recent_60s_count=2,
        recent_median_iat=None,
        max_slot_distinct=1,
        max_slot_key="path:id",
        id_novelty_rate=0.2,
        max_monotonic_run=0,
        monotonic_slot_key=None,
        cross_id_hits=0,
        cross_owners=0,
        has_current_cross_hit=False,
        zero_detail_reads_in_window=False,
        non_onboarding_sensitive_routes=0,
        elevated_bulk_routes_in_window=0,
        sensitive_list_bytes_all=0,
        is_new_sensitive_route_in_window=False,
        is_strong_bulk_pull=False,
        recon_info={"linked": False, "fast_scrape": False, "recon_paths": [], "post_recon_unique_routes": 0},
        pyramid_detections=[pdet],
    )

    decision = evaluate_evidence(ctx, decayed_window_bits=0.0)
    assert decision.emit is True
    assert "pyramid" in decision.channel_bits
    assert "pyramid_secondary" not in decision.channel_bits
    assert decision.channel_bits["pyramid"] <= 8.5
    assert decision.instant_bits == decision.channel_bits["pyramid"]
    # Single uncorroborated pyramid detection stays below HIGH (11.0b) — zero self-inflation!
    assert decision.total_bits <= 8.5
    assert decision.severity in ("low", "medium")
    # Secondary category preserved as 0-bit annotation
    assert "idor_cross_actor" in decision.categories
    assert "id_enumeration" in decision.categories
    sec_terms = [t for t in decision.terms if t.channel == "pyramid_secondary"]
    assert all(t.bits == 0.0 for t in sec_terms)


def test_benign_verified_staff_office_and_familiar_nat_quiet_while_nonstaff_on_same_nat_caught() -> None:
    """Office + familiar-NAT verified staff produce 0 alerts; non-staff on SAME NAT IP IS caught."""
    pol = OddleafPolicy(
        mode="enforce",
        trusted_cidrs=(ipaddress.ip_network("10.77.0.0/16"),),
        known_nat_ips=frozenset({"198.51.100.77"}),
        identity_staff_rules=(
            IdentityStaffRule(
                id="rule-iam-support",
                name="Verified IAM Support",
                source_id="oidc-iam",
                service="cloud-iam",
                namespace="realm_access",
                role="iam_support",
                allowed_context="familiar_client",
                require_auth_confirmed=True,
                enabled=True,
            ),
        ),
    )
    det = _make_iam_detector(pol)
    t0 = 1_760_000_000_000
    owned = _seed_customer_records(det, t0, n_customers=10)

    # Establish familiar baseline for BOTH office staff (10.77.200.10) and remote NAT staff (198.51.100.77)
    t_base = t0 + 600_000
    for i in range(12):
        det.process_event(
            _ev(
                ts_ms=t_base + i * 25_000,
                actor_id="tok:staff_office",
                client_ip="10.77.200.10",
                route_template="/api/iam/tickets",
                header_fp="hdr:office_staff",
                tls_fp="tls:office_staff",
                jwt_role="iam_support",
                jwt_sub_hash="sub:staff_office",
                jwt_org_hash="org:internal",
            )
        )
        det.process_event(
            _ev(
                ts_ms=t_base + i * 25_000 + 2_000,
                actor_id="tok:staff_nat",
                client_ip="198.51.100.77",
                route_template="/api/iam/tickets",
                header_fp="hdr:nat_staff",
                tls_fp="tls:nat_staff",
                jwt_role="iam_support",
                jwt_sub_hash="sub:staff_nat",
                jwt_org_hash="org:internal",
            )
        )

    # Human-cadence cross-tenant triage by BOTH verified staff accounts (25s IAT, 0 4xx, browser UA)
    t_triage = t_base + 500_000
    staff_alerts = []
    for idx in range(6):
        a1 = det.process_event(
            _ev(
                ts_ms=t_triage + idx * 25_000,
                actor_id="tok:staff_office",
                client_ip="10.77.200.10",
                route_template="/api/iam/accounts/{id}",
                header_fp="hdr:office_staff",
                tls_fp="tls:office_staff",
                jwt_role="iam_support",
                jwt_sub_hash="sub:staff_office",
                jwt_org_hash="org:internal",
                extracted_ids=[ExtractedID(slot="path:id", kind="uuid", value_hash=owned[idx])],
            )
        )
        a2 = det.process_event(
            _ev(
                ts_ms=t_triage + idx * 25_000 + 3_000,
                actor_id="tok:staff_nat",
                client_ip="198.51.100.77",
                route_template="/api/iam/accounts/{id}",
                header_fp="hdr:nat_staff",
                tls_fp="tls:nat_staff",
                jwt_role="iam_support",
                jwt_sub_hash="sub:staff_nat",
                jwt_org_hash="org:internal",
                extracted_ids=[ExtractedID(slot="path:id", kind="uuid", value_hash=owned[idx + 2])],
            )
        )
        if a1 is not None:
            staff_alerts.append(a1)
        if a2 is not None:
            staff_alerts.append(a2)

    assert staff_alerts == [], f"Expected 0 benign staff alerts, got: {staff_alerts}"
    # Confirm clean staff triage did NOT pollute sybil_foreign_sweep buckets
    pyr = det.pyramids.get("cloud-iam")
    assert all(
        "foreign_sweep" not in bkey
        for tier in pyr.tiers
        for bkey in tier.keys()
    )

    # CRITICAL: Unverified NON-STAFF actor on the EXACT SAME shared NAT IP (198.51.100.77)
    # doing cross-tenant IDOR MUST STILL BE CAUGHT (never trust NAT alone!)
    t_nat_atk = t_triage + 400_000
    for i in range(10):
        det.process_event(
            _ev(
                ts_ms=t_nat_atk + i * 20_000,
                actor_id="tok:nat_regular_user",
                client_ip="198.51.100.77",
                route_template="/api/iam/tickets",
                header_fp="hdr:nat_member",
                tls_fp="tls:nat_member",
                jwt_role="member",
                jwt_sub_hash="sub:nat_member",
                jwt_org_hash="org:cust_99",
            )
        )
    nat_idor_alerts = []
    for idx in range(6):
        al = det.process_event(
            _ev(
                ts_ms=t_nat_atk + 300_000 + idx * 25_000,
                actor_id="tok:nat_regular_user",
                client_ip="198.51.100.77",
                route_template="/api/iam/accounts/{id}",
                header_fp="hdr:nat_member",
                tls_fp="tls:nat_member",
                jwt_role="member",
                jwt_sub_hash="sub:nat_member",
                jwt_org_hash="org:cust_99",
                extracted_ids=[ExtractedID(slot="path:id", kind="uuid", value_hash=owned[idx])],
            )
        )
        if al is not None:
            nat_idor_alerts.append(al)

    assert len(nat_idor_alerts) >= 1
    assert any("idor_cross_actor" in a.categories for a in nat_idor_alerts)


def test_staff_account_misuse_100pct_detected_across_all_three_vectors() -> None:
    """Staff-account misuse MUST be caught for: (a) hijacked token, (b) fast/scripted scrape, (c) 403/exfil."""
    pol = OddleafPolicy(
        mode="enforce",
        trusted_cidrs=(ipaddress.ip_network("10.77.0.0/16"),),
        known_nat_ips=frozenset({"198.51.100.77"}),
        identity_staff_rules=(
            IdentityStaffRule(
                id="rule-iam-support",
                name="Verified IAM Support",
                source_id="oidc-iam",
                service="cloud-iam",
                namespace="realm_access",
                role="iam_support",
                allowed_context="familiar_client",
                require_auth_confirmed=True,
                enabled=True,
            ),
        ),
    )

    def _warm_staff(det: BehavioralDetector, t0: int, actor_id: str, ip: str) -> list[str]:
        owned = _seed_customer_records(det, t0, n_customers=10)
        for i in range(18):
            det.process_event(
                _ev(
                    ts_ms=t0 + 400_000 + i * 25_000,
                    actor_id=actor_id,
                    client_ip=ip,
                    route_template="/api/iam/tickets",
                    header_fp="hdr:legit_staff",
                    tls_fp="tls:legit_staff",
                    jwt_role="iam_support",
                    jwt_sub_hash=f"sub:{actor_id}",
                    jwt_org_hash="org:internal",
                )
            )
        return owned

    # (a) Hijacked staff token replayed from novel external IP + novel client fingerprint
    det_a = _make_iam_detector(pol)
    t0 = 1_760_100_000_000
    owned_a = _warm_staff(det_a, t0, "tok:staff_hijack", "10.77.200.10")
    hijack_alerts = []
    for idx in range(5):
        al = det_a.process_event(
            _ev(
                ts_ms=t0 + 1_200_000 + idx * 25_000,
                actor_id="tok:staff_hijack",
                client_ip="203.0.113.99",
                user_agent="curl/8.7.1",
                header_fp="hdr:attacker99",
                tls_fp="tls:attacker99",
                route_template="/api/iam/accounts/{id}",
                jwt_role="iam_support",
                jwt_sub_hash="sub:tok:staff_hijack",
                jwt_org_hash="org:internal",
                extracted_ids=[ExtractedID(slot="path:id", kind="uuid", value_hash=owned_a[idx])],
            )
        )
        if al is not None:
            hijack_alerts.append(al)
    assert len(hijack_alerts) >= 1
    assert any("context_shift" in a.categories for a in hijack_alerts)
    assert any("idor_cross_actor" in a.categories for a in hijack_alerts)

    # (b1) Staff token from office CIDR running scripted UA cross-tenant scrape
    det_b1 = _make_iam_detector(pol)
    owned_b1 = _warm_staff(det_b1, t0, "tok:staff_script_ua", "10.77.200.10")
    script_alerts = []
    for idx in range(5):
        al = det_b1.process_event(
            _ev(
                ts_ms=t0 + 1_200_000 + idx * 20_000,
                actor_id="tok:staff_script_ua",
                client_ip="10.77.200.10",
                user_agent="python-requests/2.32.3",
                header_fp="hdr:legit_staff",
                tls_fp="tls:legit_staff",
                route_template="/api/iam/accounts/{id}",
                jwt_role="iam_support",
                jwt_sub_hash="sub:tok:staff_script_ua",
                jwt_org_hash="org:internal",
                extracted_ids=[ExtractedID(slot="path:id", kind="uuid", value_hash=owned_b1[idx])],
            )
        )
        if al is not None:
            script_alerts.append(al)
    assert len(script_alerts) >= 1
    assert any("idor_cross_actor" in a.categories for a in script_alerts)

    # (b2) Staff token from office CIDR with SAME browser UA scraping rapidly (1.0s IAT < 2s)
    det_b2 = _make_iam_detector(pol)
    owned_b2 = _warm_staff(det_b2, t0, "tok:staff_fast_scrape", "10.77.200.10")
    fast_alerts = []
    for idx in range(6):
        al = det_b2.process_event(
            _ev(
                ts_ms=t0 + 1_200_000 + idx * 1_000,
                actor_id="tok:staff_fast_scrape",
                client_ip="10.77.200.10",
                header_fp="hdr:legit_staff",
                tls_fp="tls:legit_staff",
                route_template="/api/iam/accounts/{id}",
                jwt_role="iam_support",
                jwt_sub_hash="sub:tok:staff_fast_scrape",
                jwt_org_hash="org:internal",
                extracted_ids=[ExtractedID(slot="path:id", kind="uuid", value_hash=owned_b2[idx])],
            )
        )
        if al is not None:
            fast_alerts.append(al)
    assert len(fast_alerts) >= 1
    assert any("idor_cross_actor" in a.categories for a in fast_alerts)

    # (c1) Staff token from office CIDR doing 403 admin probing
    det_c1 = _make_iam_detector(pol)
    _warm_staff(det_c1, t0, "tok:staff_admin_probe", "10.77.200.10")
    probe_alerts = []
    for idx in range(6):
        al = det_c1.process_event(
            _ev(
                ts_ms=t0 + 1_200_000 + idx * 2_000,
                actor_id="tok:staff_admin_probe",
                client_ip="10.77.200.10",
                route_template=f"/api/iam/admin/secrets/{idx}",
                status_code=403,
                resp_bytes=180,
                header_fp="hdr:legit_staff",
                tls_fp="tls:legit_staff",
                jwt_role="iam_support",
                jwt_sub_hash="sub:tok:staff_admin_probe",
                jwt_org_hash="org:internal",
            )
        )
        if al is not None:
            probe_alerts.append(al)
    assert len(probe_alerts) >= 1
    assert any("error_probing" in a.categories for a in probe_alerts)

    # (c2) Staff token from office CIDR doing bulk exfiltration
    det_c2 = _make_iam_detector(pol)
    _warm_staff(det_c2, t0, "tok:staff_bulk_exfil", "10.77.200.10")
    exfil_alerts = []
    for idx in range(5):
        al = det_c2.process_event(
            _ev(
                ts_ms=t0 + 1_200_000 + idx * 20_000,
                actor_id="tok:staff_bulk_exfil",
                client_ip="10.77.200.10",
                route_template="/api/iam/accounts/export",
                resp_bytes=600_000,
                requested_page_size=500,
                header_fp="hdr:legit_staff",
                tls_fp="tls:legit_staff",
                jwt_role="iam_support",
                jwt_sub_hash="sub:tok:staff_bulk_exfil",
                jwt_org_hash="org:internal",
            )
        )
        if al is not None:
            exfil_alerts.append(al)
    assert len(exfil_alerts) >= 1
    assert any("exfiltration_volume" in a.categories for a in exfil_alerts)
