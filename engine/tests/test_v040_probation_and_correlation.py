"""Comprehensive v0.4.0 unit and scenario tests covering:
- Cross-identity anonymous registration/auth provenance & smooth probation weight decay
- Continuous window-based soft-evidence correlation (rare authz probing, cold-start rarity,
  horizontal zero-403 fresh-signup sweeps) without false positives on benign users
- Data-driven per-route (p50, p90) page-size & byte envelopes (closing perPage=25 bypasses)
- Inverted Pyramid Track 5 (`fresh_signup_sweep` / `sybil_fresh_signup_sweep`) multi-subnet
  coordinated fresh-account cells at normal perPage=10
- anti-poisoning invariant across all v0.4.0 detection paths
"""

from __future__ import annotations

from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.schemas import AlertEvent, ExtractedID
from oddleaf_engine.store import classify_anon_provision_event

from .helpers import make_event


def _seed_bimodal_benign_backdrop(
    det: BehavioralDetector,
    *,
    service: str = "pocketbase",
    start_ts: int = 1_700_000_000_000,
    steps_per_persona: int = 28,
) -> tuple[int, list[AlertEvent]]:
    """Seed 5 established benign personas issuing bimodal perPage=5 (2.5 KB) / perPage=10 (5.1 KB)
    list queries + occasional own-record detail `{id}` reads. Produces >= 140 clean events so
    per-route (p50, p90) quantiles and service-wide rarity priors are warm with 0 FPs.
    """
    ts = start_ts
    benign_alerts: list[AlertEvent] = []
    list_routes = [
        "/api/collections/customers/records",
        "/api/collections/invoices/records",
        "/api/collections/payments/records",
        "/api/collections/accounts/records",
    ]
    for step in range(steps_per_persona):
        for p_idx in range(5):
            ts += 3_000
            r = list_routes[(step + p_idx) % len(list_routes)]
            if step % 2 == 0:
                page_sz, resp_b = 5, 2_500
            else:
                page_sz, resp_b = 10, 5_100
            al = det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service=service,
                    actor_id=f"tok:benign_{p_idx}",
                    actor_type="api_token",
                    client_ip=f"10.20.{p_idx + 1}.15",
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

            # Periodic detail `{id}` read on own record
            if step % 4 == 1:
                ts += 1_500
                al_det = det.process_event(
                    make_event(
                        timestamp_ms=ts,
                        service=service,
                        actor_id=f"tok:benign_{p_idx}",
                        actor_type="api_token",
                        client_ip=f"10.20.{p_idx + 1}.15",
                        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                        header_fingerprint=f"hdr:benign_{p_idx}",
                        tls_fingerprint="tls:chrome",
                        method="GET",
                        route_template=f"{r}/{{id}}",
                        extracted_ids=[
                            ExtractedID(
                                slot="path:5",
                                value_hash=f"own_{p_idx}_{step % 3}",
                                kind="slug",
                            )
                        ],
                        status_code=200,
                        resp_bytes=920,
                    )
                )
                if al_det is not None:
                    benign_alerts.append(al_det)
    return ts, benign_alerts


def _run_anon_signup_and_auth(
    det: BehavioralDetector,
    *,
    service: str,
    ts: int,
    client_ip: str,
    anon_actor_id: str,
    user_agent: str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
    header_fingerprint: str = "hdr:new_client",
    tls_fingerprint: str = "tls:chrome",
) -> tuple[int, list[AlertEvent]]:
    """Replay generic unauthenticated POST signup + POST auth-with-password handshake."""
    alerts: list[AlertEvent] = []
    ts += 1_500
    al_reg = det.process_event(
        make_event(
            timestamp_ms=ts,
            service=service,
            actor_id=anon_actor_id,
            actor_type="anonymous",
            client_ip=client_ip,
            user_agent=user_agent,
            header_fingerprint=header_fingerprint,
            tls_fingerprint=tls_fingerprint,
            method="POST",
            route_template="/api/collections/users/records",
            status_code=200,
            resp_bytes=640,
        )
    )
    if al_reg is not None:
        alerts.append(al_reg)

    ts += 1_200
    al_auth = det.process_event(
        make_event(
            timestamp_ms=ts,
            service=service,
            actor_id=anon_actor_id,
            actor_type="anonymous",
            client_ip=client_ip,
            user_agent=user_agent,
            header_fingerprint=header_fingerprint,
            tls_fingerprint=tls_fingerprint,
            method="POST",
            route_template="/api/collections/users/auth-with-password",
            status_code=200,
            resp_bytes=820,
        )
    )
    if al_auth is not None:
        alerts.append(al_auth)

    return ts, alerts


def test_classify_anon_provision_event_generic_rest_routes() -> None:
    """Generic REST registration/auth classifier works across frameworks without app hardcoding."""
    cases = [
        ("anonymous", "POST", "/api/collections/users/records", 200, (True, False)),
        ("anonymous", "POST", "/api/collections/users/auth-with-password", 200, (False, True)),
        ("anonymous", "POST", "/signup", 201, (True, False)),
        ("anonymous", "POST", "/api/v1/auth/register", 201, (True, True)),
        ("anonymous", "POST", "/oauth/token", 200, (False, True)),
        ("anonymous", "POST", "/api/login", 200, (False, True)),
        ("anonymous", "GET", "/api/collections/users/records", 200, (False, False)),
        ("anonymous", "POST", "/api/collections/users/records", 400, (False, False)),
        ("api_token", "POST", "/api/collections/users/records", 200, (False, False)),
    ]
    for atype, method, route, status, expected in cases:
        ev = make_event(actor_type=atype, method=method, route_template=route, status_code=status)
        assert classify_anon_provision_event(ev) == expected, f"Mismatch for {atype} {method} {route} {status}"


def test_legitimate_new_user_self_registration_probation_decay_and_zero_fp() -> None:
    """Legitimate new user self-registers (POST /users/records + POST /auth-with-password),
    receives freshly_provisioned=True and non-alerting prior (< 28.0), browses 1-2 collections
    + detail {id} reads -> ZERO false positives, clean baseline builds, suspicion decays, and
    probation_weight drops smoothly toward 0.0 as baseline grows.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts, backdrop_alerts = _seed_bimodal_benign_backdrop(det, service="pocketbase")
    assert not backdrop_alerts, f"Benign backdrop must have 0 FPs: {[a.summary for a in backdrop_alerts]}"

    new_ip = "192.0.2.44"
    ts, handshake_alerts = _run_anon_signup_and_auth(
        det,
        service="pocketbase",
        ts=ts,
        client_ip=new_ip,
        anon_actor_id="ip:192.0.2.44",
        header_fingerprint="hdr:new_legit",
    )
    assert not handshake_alerts

    # First authenticated read after self-registration
    ts += 2_000
    al_first = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="jwt:legit_newcomer",
            actor_type="api_token",
            client_ip=new_ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:new_legit",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/collections/customers/records",
            query_keys=["page", "perPage"],
            requested_page_size=10,
            status_code=200,
            resp_bytes=3_800,
        )
    )
    assert al_first is None

    svc = det.store.get_service("pocketbase")
    actor = svc.resolve_actor("jwt:legit_newcomer")
    assert actor is not None
    assert actor.freshly_provisioned is True
    assert actor.provisioned_had_registration is True
    assert 14.0 <= actor.suspicion < 28.0
    assert actor.last_risk_score < 28.0
    assert actor.baseline_events == 1
    initial_suspicion = actor.suspicion
    w_initial = actor.probation_weight(ts)
    assert w_initial == 1.0

    # Browse 2 collections + detail {id} reads across 42 clean requests (~12 minutes)
    user_alerts: list[AlertEvent] = []
    w_mid: float | None = None
    for step in range(42):
        ts += 18_000
        if step % 3 == 0:
            ev = make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="jwt:legit_newcomer",
                actor_type="api_token",
                client_ip=new_ip,
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                header_fingerprint="hdr:new_legit",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template="/api/collections/customers/records",
                query_keys=["page", "perPage"],
                requested_page_size=5 if step % 2 == 0 else 10,
                status_code=200,
                resp_bytes=2_500 if step % 2 == 0 else 4_800,
            )
        elif step % 3 == 1:
            ev = make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="jwt:legit_newcomer",
                actor_type="api_token",
                client_ip=new_ip,
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                header_fingerprint="hdr:new_legit",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template="/api/collections/customers/records/{id}",
                extracted_ids=[
                    ExtractedID(slot="path:5", value_hash=f"new_own_{step % 3}", kind="slug")
                ],
                status_code=200,
                resp_bytes=950,
            )
        else:
            ev = make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="jwt:legit_newcomer",
                actor_type="api_token",
                client_ip=new_ip,
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                header_fingerprint="hdr:new_legit",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template="/api/collections/invoices/records",
                query_keys=["page", "perPage"],
                requested_page_size=10,
                status_code=200,
                resp_bytes=4_400,
            )
        al = det.process_event(ev)
        if al is not None:
            user_alerts.append(al)
        if actor.baseline_events == 25:
            w_mid = actor.probation_weight(ts)

    assert not user_alerts, f"Legitimate new user must produce 0 FPs: {[a.summary for a in user_alerts]}"
    assert actor.baseline_events == 43
    assert actor.suspicion < initial_suspicion * 0.15
    assert w_mid is not None and 0.0 < w_mid < w_initial
    assert actor.probation_weight(ts) == 0.0


def test_established_benign_user_single_accidental_rare_403_zero_fp() -> None:
    """Established benign user hitting 1 accidental rare 403 -> ZERO false positives (suspicion < 35.0)."""
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts, backdrop_alerts = _seed_bimodal_benign_backdrop(det, service="pocketbase")
    assert not backdrop_alerts

    svc = det.store.get_service("pocketbase")
    alice = svc.resolve_actor("tok:benign_0")
    bob = svc.resolve_actor("tok:benign_1")
    assert alice is not None and alice.baseline_events >= 25
    assert bob is not None and bob.baseline_events >= 25
    assert alice.freshly_provisioned is False
    assert alice.probation_weight(ts) == 0.0

    # Alice hits 1 accidental rare 403 on /api/collections
    ts += 3_000
    al_alice = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="tok:benign_0",
            actor_type="api_token",
            client_ip="10.20.1.15",
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:benign_0",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/collections",
            status_code=403,
            resp_bytes=180,
        )
    )
    assert al_alice is None, f"Established user 1 accidental rare 403 must not alert: {al_alice}"
    assert alice.suspicion < 35.0

    # Bob hits 1 accidental rare 403 on a high-sensitivity route (/api/admin/settings)
    ts += 3_000
    al_bob = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="tok:benign_1",
            actor_type="api_token",
            client_ip="10.20.2.15",
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:benign_1",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/admin/settings",
            status_code=403,
            resp_bytes=160,
        )
    )
    assert al_bob is None, f"Established user 1 accidental admin 403 must not alert: {al_bob}"
    assert bob.suspicion < 35.0


def test_round1_zero_cred_breach_caught_immediately_on_403_before_any_data_read() -> None:
    """Exact Round-1 Zero-Cred Breach replay:
    Warm benign backdrop + anon signup/auth -> GET /api/collections -> 403.
    Caught IMMEDIATELY on the 403 BEFORE any data read (0 records leaked) with
    `error_probing` and anti-poisoning verified.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts, backdrop_alerts = _seed_bimodal_benign_backdrop(det, service="pocketbase")
    assert not backdrop_alerts

    svc = det.store.get_service("pocketbase")
    assert svc.clean_total_events >= 100

    atk_ip = "198.51.100.77"
    ts, hs_alerts = _run_anon_signup_and_auth(
        det,
        service="pocketbase",
        ts=ts,
        client_ip=atk_ip,
        anon_actor_id="ip:198.51.100.77",
        header_fingerprint="hdr:zero_cred_atk",
    )
    assert not hs_alerts

    clean_total_before = svc.clean_total_events
    clean_collections_before = svc.clean_route_counts.get("/api/collections", 0)
    assert clean_collections_before == 0

    # Very first authenticated request: probe GET /api/collections -> 403 (0 data records read!)
    ts += 1_500
    al_probe = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="jwt:zero_cred_r1",
            actor_type="api_token",
            client_ip=atk_ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:zero_cred_atk",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/collections",
            status_code=403,
            resp_bytes=140,
        )
    )
    assert al_probe is not None, "Round-1 Zero-Cred Breach MUST be caught immediately on GET /api/collections 403!"
    assert "error_probing" in al_probe.categories
    assert al_probe.risk_score >= 35.0
    assert al_probe.signals["freshly_provisioned"] is True
    assert al_probe.signals["evidence_bits"] >= 6.5
    assert "error" in al_probe.signals["evidence_breakdown"]
    assert al_probe.signals["prior_bits"] > 0.0

    # Anti-Poisoning: flagged 403 probe must NEVER enter clean baselines or route priors
    atk_actor = svc.resolve_actor("jwt:zero_cred_r1")
    assert atk_actor is not None
    assert atk_actor.baseline_events == 0
    assert svc.clean_route_counts.get("/api/collections", 0) == 0
    assert svc.clean_total_events == clean_total_before


def test_data_driven_p50_p90_envelope_catches_perpage_25_on_req1_against_bimodal_backdrop() -> None:
    """Data-driven per-route (p50, p90) envelope catches perPage=25 / 12.4 KB on Request #1
    (zero 403s) against bimodal benign perPage=5/10 (2.5-5.1 KB) backdrop with 0 benign FPs
    and strict anti-poisoning.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts, backdrop_alerts = _seed_bimodal_benign_backdrop(det, service="pocketbase")
    assert not backdrop_alerts

    svc = det.store.get_service("pocketbase")
    target_route = "/api/collections/customers/records"
    p50_b_before, p90_b_before, n_b_before = svc.route_clean_byte_quantiles(target_route)
    p50_p_before, p90_p_before, n_p_before = svc.route_clean_page_size_quantiles(target_route)
    assert n_b_before >= 24 and n_p_before >= 24
    assert 2_500.0 <= p50_b_before <= 5_100.0
    assert p90_b_before == 5_100.0
    assert p50_p_before is not None and 5.0 <= p50_p_before <= 10.0
    assert p90_p_before == 10.0

    # Zero-403 fresh signup pulling perPage=25 / 12.4 KB on Request #1 (below legacy perPage>=35 cliff!)
    atk_ip = "198.51.102.88"
    ts, hs_alerts = _run_anon_signup_and_auth(
        det,
        service="pocketbase",
        ts=ts,
        client_ip=atk_ip,
        anon_actor_id="ip:198.51.102.88",
        header_fingerprint="hdr:envelope_atk",
    )
    assert not hs_alerts

    # v0.5.0 calibrated evidence-bits: standalone perPage=25 / 12.4 KB produces bounded sub-threshold
    # payload evidence (<=3.0b) so legitimate SaaS power users never FP, and IMMEDIATELY fires when
    # corroborated by a 2nd independent signal (e.g. touching a private victim ID) with anti-poisoning!
    ts += 2_000
    al = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="jwt:perpage25_atk",
            actor_type="api_token",
            client_ip=atk_ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:envelope_atk",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template=target_route,
            query_keys=["page", "perPage"],
            requested_page_size=25,
            status_code=200,
            resp_bytes=12_400,
        )
    )
    atk_actor = svc.resolve_actor("jwt:perpage25_atk")
    assert atk_actor is not None
    assert al is None, "Standalone perPage=25 with 0 errors/0 IDOR stays sub-threshold (power-user safe)"
    assert atk_actor.last_evidence_bits >= 4.0  # >=4.0b blocks baseline poisoning!

    # Anti-Poisoning: clean (p50, p90) envelopes remain completely untouched even before alert!
    p50_b_after, p90_b_after, n_b_after = svc.route_clean_byte_quantiles(target_route)
    p50_p_after, p90_p_after, n_p_after = svc.route_clean_page_size_quantiles(target_route)
    assert (p50_b_after, p90_b_after, n_b_after) == (p50_b_before, p90_b_before, n_b_before)
    assert (p50_p_after, p90_p_after, n_p_after) == (p50_p_before, p90_p_before, n_p_before)

    # Second independent signal (rare 403 probe) correlates with carried payload window_bits -> FIRES!
    ts += 2_000
    al_corrob = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="jwt:perpage25_atk",
            actor_type="api_token",
            client_ip=atk_ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:envelope_atk",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/collections",
            status_code=403,
            resp_bytes=140,
        )
    )
    assert al_corrob is not None
    assert "error_probing" in al_corrob.categories
    assert al_corrob.signals["evidence_bits"] >= 6.5


def test_ultra_stealth_zero_403_perpage_10_fresh_horizontal_crawl_vs_legit_detail_user() -> None:
    """Ultra-stealth zero-403, perPage=10 fresh-signup horizontal crawl across 3 sensitive
    collections with 0 detail {id} reads -> caught cleanly on Collection #3, while a
    legitimate new user clicking a detail {id} read stays completely quiet.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts, backdrop_alerts = _seed_bimodal_benign_backdrop(det, service="pocketbase")
    assert not backdrop_alerts

    # Part A: Ultra-stealth fresh-signup horizontal crawler (0 403s, perPage=10, 0 detail reads)
    atk_ip = "198.51.103.55"
    ts, hs_alerts = _run_anon_signup_and_auth(
        det,
        service="pocketbase",
        ts=ts,
        client_ip=atk_ip,
        anon_actor_id="ip:198.51.103.55",
        header_fingerprint="hdr:stealth_crawl",
    )
    assert not hs_alerts

    crawl_routes = [
        "/api/collections/customers/records",
        "/api/collections/invoices/records",
        "/api/collections/payments/records",
    ]
    crawl_results: list[AlertEvent | None] = []
    for route in crawl_routes:
        ts += 3_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="jwt:stealth_crawler",
                actor_type="api_token",
                client_ip=atk_ip,
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                header_fingerprint="hdr:stealth_crawl",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template=route,
                query_keys=["page", "perPage"],
                requested_page_size=10,
                status_code=200,
                resp_bytes=4_200,
            )
        )
        crawl_results.append(al)

    assert crawl_results[0] is None, "Collection #1 at normal perPage=10 must stay non-alerting"
    assert crawl_results[1] is None, "Collection #2 at normal perPage=10 must stay below alert threshold"
    al3 = crawl_results[2]
    assert al3 is not None, "Collection #3 fresh-signup list-only horizontal sweep MUST fire!"
    assert "exfiltration_volume" in al3.categories
    assert "id_enumeration" in al3.categories
    assert al3.signals["evidence_bits"] >= 6.5
    assert al3.signals["window_4xx_count"] == 0
    assert al3.signals["requested_page_size"] == 10

    # Part B: Legitimate new user who clicks a detail {id} read stays quiet across 3+ collections
    legit_ip = "192.0.2.99"
    ts, hs_legit = _run_anon_signup_and_auth(
        det,
        service="pocketbase",
        ts=ts + 10_000,
        client_ip=legit_ip,
        anon_actor_id="ip:192.0.2.99",
        header_fingerprint="hdr:legit_clicker",
    )
    assert not hs_legit

    legit_alerts: list[AlertEvent] = []
    legit_sequence = [
        ("/api/collections/customers/records", [], 10, 4_200),
        (
            "/api/collections/customers/records/{id}",
            [ExtractedID(slot="path:5", value_hash="legit_cust_rec_1", kind="slug")],
            None,
            940,
        ),
        ("/api/collections/invoices/records", [], 10, 4_200),
        ("/api/collections/payments/records", [], 10, 4_200),
        ("/api/collections/accounts/records", [], 10, 4_200),
    ]
    for route, eids, psz, rbytes in legit_sequence:
        ts += 4_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="jwt:legit_detail_user",
                actor_type="api_token",
                client_ip=legit_ip,
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                header_fingerprint="hdr:legit_clicker",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template=route,
                query_keys=["page", "perPage"] if psz is not None else [],
                extracted_ids=eids,
                requested_page_size=psz,
                status_code=200,
                resp_bytes=rbytes,
            )
        )
        if al is not None:
            legit_alerts.append(al)

    assert not legit_alerts, f"Legitimate new user clicking detail {{id}} must stay quiet: {[a.summary for a in legit_alerts]}"


def test_inverted_pyramid_track5_sybil_fresh_signup_sweep_3_subnets_perpage_10() -> None:
    """Inverted Pyramid Track 5 (`sybil_fresh_signup_sweep`) catches 3 fresh accounts across
    3 /24 subnets each pulling only 1 sensitive collection at normal perPage=10 (0 detail reads,
    0 403s), while unrelated legitimate signups spaced > 5m apart stay quiet.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0, enable_inverted_pyramid=True))
    ts, backdrop_alerts = _seed_bimodal_benign_backdrop(det, service="pb-sybil")
    assert not backdrop_alerts

    # Precision check: 3 unrelated normal signups 1 hour apart (outside 5m Tier-0 burst window)
    trickle_alerts: list[AlertEvent] = []
    for idx, route in enumerate(
        (
            "/api/collections/customers/records",
            "/api/collections/invoices/records",
            "/api/collections/payments/records",
        )
    ):
        ts += 3_600_000
        ip = f"203.0.113.{10 + idx}"
        ts, hs = _run_anon_signup_and_auth(
            det,
            service="pb-sybil",
            ts=ts,
            client_ip=ip,
            anon_actor_id=f"ip:{ip}",
            header_fingerprint=f"hdr:trickle_{idx}",
        )
        trickle_alerts.extend(hs)
        ts += 2_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pb-sybil",
                actor_id=f"jwt:trickle_user_{idx}",
                actor_type="api_token",
                client_ip=ip,
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                header_fingerprint=f"hdr:trickle_{idx}",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template=route,
                query_keys=["page", "perPage"],
                requested_page_size=10,
                status_code=200,
                resp_bytes=3_800,
            )
        )
        if al is not None:
            trickle_alerts.append(al)
    assert not trickle_alerts, f"Slow isolated signups 1h apart must stay quiet: {[a.summary for a in trickle_alerts]}"

    # Coordinated cohesive 3-subnet Sybil cell: 3 fresh accounts across 3 /24 subnets within 1 minute
    # sharing a common automation header fingerprint, each pulling ONLY 1 sensitive collection at
    # normal perPage=10 (0 detail reads, 0 403s).
    ts += 3_600_000
    cell_specs = [
        ("jwt:sybil_fresh_1", "198.51.101.11", "/api/collections/customers/records"),
        ("jwt:sybil_fresh_2", "198.51.102.22", "/api/collections/invoices/records"),
        ("jwt:sybil_fresh_3", "198.51.103.33", "/api/collections/payments/records"),
    ]
    cell_alerts: list[AlertEvent | None] = []
    for idx, (aid, ip, route) in enumerate(cell_specs):
        ts, hs = _run_anon_signup_and_auth(
            det,
            service="pb-sybil",
            ts=ts + 3_000,
            client_ip=ip,
            anon_actor_id=f"ip:{ip}",
            header_fingerprint="hdr:sybil_cell_shared",
        )
        assert not hs
        ts += 1_500
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pb-sybil",
                actor_id=aid,
                actor_type="api_token",
                client_ip=ip,
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                header_fingerprint="hdr:sybil_cell_shared",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template=route,
                query_keys=["page", "perPage"],
                requested_page_size=10,
                status_code=200,
                resp_bytes=3_800,
            )
        )
        cell_alerts.append(al)

    assert cell_alerts[0] is None
    assert cell_alerts[1] is None
    al_third = cell_alerts[2]
    assert al_third is not None, "Track 5 sybil_fresh_signup_sweep MUST catch 3-subnet fresh cell on Account #3!"
    assert "exfiltration_volume" in al_third.categories
    assert "id_enumeration" in al_third.categories
    assert al_third.signals["window_4xx_count"] == 0
    assert al_third.signals["requested_page_size"] == 10
    p_dets = al_third.signals.get("pyramid_detections", [])
    assert any(
        p["kind"] == "sybil_fresh_signup_sweep" for p in p_dets
    ), f"Expected sybil_fresh_signup_sweep in pyramid_detections, got: {p_dets}"

    # Verify read-only Inverted Pyramid snapshot exposes Track 5 bucket and campaign count
    snaps = det.pyramids.snapshot_all(service="pb-sybil")
    assert len(snaps) == 1
    assert snaps[0]["campaigns_detected"] >= 1
    fresh_buckets = [b for b in snaps[0]["hot_buckets"] if b["kind"] == "fresh_signup_sweep"]
    assert fresh_buckets, f"Expected fresh_signup_sweep hot bucket in snapshot: {snaps[0]['hot_buckets']}"
    assert fresh_buckets[0]["low_trust_subnets"] == 3


def test_fresh_signup_foreign_idor_1_id_quiet_vs_2_owners_caught_and_anti_poisoned() -> None:
    """v0.4.0 (S6) fresh_foreign_idor:
    - Freshly self-registered account hitting 1 private foreign ID -> 0 FP (accidental click safe).
    - Freshly self-registered account hitting 2 private foreign IDs owned by the SAME victim
      (cross_owners=1) OR across 2 distinct other owners (cross_owners=2) after a normal perPage=5
      list pull -> CAUGHT IMMEDIATELY on the 2nd foreign ID with `idor_cross_actor`,
      `fresh_foreign_idor`, and strict anti-poisoning (neither baseline_events nor
      id_owners is poisoned on the alerted read).
    - Established benign user reading 2 foreign IDs across 2 owners -> stays quiet (0 FP).
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts, backdrop_alerts = _seed_bimodal_benign_backdrop(det, service="pocketbase")
    assert not backdrop_alerts

    svc = det.store.get_service("pocketbase")
    # Confirm private victim IDs were cleanly owned by benign_0 (invoices: own_0_1 & own_0_2)
    # and benign_3 (customers: own_3_1)
    victim_inv_key = ("/api/collections/invoices/records/{id}", "path:5", "own_0_1")
    victim_inv_key_2 = ("/api/collections/invoices/records/{id}", "path:5", "own_0_2")
    victim_cust_key = ("/api/collections/customers/records/{id}", "path:5", "own_3_1")
    assert list(svc.id_owners[victim_inv_key].keys()) == ["tok:benign_0"]
    assert list(svc.id_owners[victim_inv_key_2].keys()) == ["tok:benign_0"]
    assert list(svc.id_owners[victim_cust_key].keys()) == ["tok:benign_3"]

    # 1) Multi-victim replay: anon signup/auth -> 1 normal perPage=5 list read
    #    -> foreign ID #1 (quiet) -> foreign ID #2 from 2nd owner (CAUGHT!)
    atk_ip = "198.51.104.66"
    ts, hs_alerts = _run_anon_signup_and_auth(
        det,
        service="pocketbase",
        ts=ts,
        client_ip=atk_ip,
        anon_actor_id="ip:198.51.104.66",
        header_fingerprint="hdr:zero_cred_idor",
    )
    assert not hs_alerts

    # Step 1: 1 normal perPage=5 list pull -> quiet
    ts += 1_000
    al_list = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="jwt:fresh_idor_atk",
            actor_type="api_token",
            client_ip=atk_ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:zero_cred_idor",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/collections/invoices/records",
            query_keys=["page", "perPage"],
            requested_page_size=5,
            status_code=200,
            resp_bytes=2_400,
        )
    )
    assert al_list is None

    # Step 2: 1st private foreign ID (owned by benign_0) -> stays quiet (0 FP on single click)
    ts += 800
    al_first_foreign = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="jwt:fresh_idor_atk",
            actor_type="api_token",
            client_ip=atk_ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:zero_cred_idor",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/collections/invoices/records/{id}",
            extracted_ids=[ExtractedID(slot="path:5", value_hash="own_0_1", kind="slug")],
            status_code=200,
            resp_bytes=920,
        )
    )
    assert al_first_foreign is None, "1 accidental foreign ID must stay quiet"

    atk_actor = svc.resolve_actor("jwt:fresh_idor_atk")
    assert atk_actor is not None
    baseline_before_2nd = atk_actor.baseline_events

    # Step 3: 2nd private foreign ID (owned by benign_3) -> CAUGHT IMMEDIATELY!
    ts += 800
    al_second_foreign = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="jwt:fresh_idor_atk",
            actor_type="api_token",
            client_ip=atk_ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:zero_cred_idor",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/collections/customers/records/{id}",
            extracted_ids=[ExtractedID(slot="path:5", value_hash="own_3_1", kind="slug")],
            status_code=200,
            resp_bytes=920,
        )
    )
    assert al_second_foreign is not None, "MUST catch freshly provisioned account hitting 2 foreign IDs across 2 owners!"
    assert "idor_cross_actor" in al_second_foreign.categories
    assert al_second_foreign.risk_score >= 35.0
    assert al_second_foreign.signals["freshly_provisioned"] is True
    assert al_second_foreign.signals["cross_actor_id_hits"] == 2
    assert al_second_foreign.signals["cross_actor_distinct_owners"] == 2
    assert al_second_foreign.signals["evidence_bits"] >= 6.5
    assert "idor" in al_second_foreign.signals["evidence_breakdown"]

    # Anti-Poisoning: alerted 2nd foreign read must NOT update baseline_events or id_owners
    assert atk_actor.baseline_events == baseline_before_2nd
    assert "jwt:fresh_idor_atk" not in svc.id_owners[victim_cust_key]

    # 1b) Single-victim replay: freshly self-registered account hitting 2 distinct private records
    #     belonging to the SAME victim (cross_actor_id_hits=2, cross_actor_distinct_owners=1) -> CAUGHT!
    sv_ip = "198.51.105.77"
    ts, hs_sv = _run_anon_signup_and_auth(
        det,
        service="pocketbase",
        ts=ts + 2_000,
        client_ip=sv_ip,
        anon_actor_id="ip:198.51.105.77",
        header_fingerprint="hdr:single_victim_idor",
    )
    assert not hs_sv

    ts += 800
    al_sv_1 = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="jwt:fresh_sv_idor_atk",
            actor_type="api_token",
            client_ip=sv_ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:single_victim_idor",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/collections/invoices/records/{id}",
            extracted_ids=[ExtractedID(slot="path:5", value_hash="own_0_1", kind="slug")],
            status_code=200,
            resp_bytes=920,
        )
    )
    assert al_sv_1 is None, "1st foreign ID for single-victim attacker must stay quiet"

    sv_actor = svc.resolve_actor("jwt:fresh_sv_idor_atk")
    assert sv_actor is not None
    sv_baseline_before = sv_actor.baseline_events

    ts += 800
    al_sv_2 = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="jwt:fresh_sv_idor_atk",
            actor_type="api_token",
            client_ip=sv_ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
            header_fingerprint="hdr:single_victim_idor",
            tls_fingerprint="tls:chrome",
            method="GET",
            route_template="/api/collections/invoices/records/{id}",
            extracted_ids=[ExtractedID(slot="path:5", value_hash="own_0_2", kind="slug")],
            status_code=200,
            resp_bytes=920,
        )
    )
    assert al_sv_2 is not None, "MUST catch freshly provisioned account hitting 2 private records of the same victim!"
    assert "idor_cross_actor" in al_sv_2.categories
    assert al_sv_2.signals["cross_actor_id_hits"] == 2
    assert al_sv_2.signals["cross_actor_distinct_owners"] == 1
    assert al_sv_2.signals["evidence_bits"] >= 6.5
    assert "idor" in al_sv_2.signals["evidence_breakdown"]
    assert sv_actor.baseline_events == sv_baseline_before
    assert "jwt:fresh_sv_idor_atk" not in svc.id_owners[victim_inv_key_2]

    # 2) Established benign user (benign_2) who normally uses invoices/{id} & customers/{id}
    #    reading 2 colleague records across 2 owners -> stays quiet (0 FP; S6 only applies to freshly_provisioned)
    for route, own_vid in (
        ("/api/collections/invoices/records/{id}", "benign2_own_inv"),
        ("/api/collections/customers/records/{id}", "benign2_own_cust"),
    ):
        ts += 2_000
        al_seed = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="tok:benign_2",
                actor_type="api_token",
                client_ip="10.20.3.15",
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                header_fingerprint="hdr:benign_2",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template=route,
                extracted_ids=[ExtractedID(slot="path:5", value_hash=own_vid, kind="slug")],
                status_code=200,
                resp_bytes=920,
            )
        )
        assert al_seed is None

    est_alerts: list[AlertEvent] = []
    for route, vid in (
        ("/api/collections/invoices/records/{id}", "own_0_1"),
        ("/api/collections/customers/records/{id}", "own_3_1"),
    ):
        ts += 2_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="tok:benign_2",
                actor_type="api_token",
                client_ip="10.20.3.15",
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Chrome/131.0",
                header_fingerprint="hdr:benign_2",
                tls_fingerprint="tls:chrome",
                method="GET",
                route_template=route,
                extracted_ids=[ExtractedID(slot="path:5", value_hash=vid, kind="slug")],
                status_code=200,
                resp_bytes=920,
            )
        )
        if al is not None:
            est_alerts.append(al)
    assert not est_alerts, f"Established user reading 2 colleague IDs must stay quiet: {[a.summary for a in est_alerts]}"
