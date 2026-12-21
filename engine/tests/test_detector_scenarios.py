"""End-to-end detector tests covering all 10 anomaly categories AND low-FPR benign traffic."""

from __future__ import annotations

import numpy as np

from oddleaf_engine.detector import BehavioralDetector, DetectorConfig, compute_blast_radius
from oddleaf_engine.schemas import AlertEvent, ExtractedID

from .helpers import make_event


def _warmup_benign_actor(
    det: BehavioralDetector,
    *,
    service: str = "app",
    actor_id: str = "tok:alice",
    actor_type: str = "api_token",
    client_ip: str = "10.0.0.10",
    user_agent: str = "Mozilla/5.0 Chrome/130",
    header_fp: str = "hdr:alice",
    tls_fp: str = "tls:alice",
    routes: list[str] | None = None,
    count: int = 30,
    start_ts: int = 1_700_000_000_000,
    step_ms: int = 4000,
    resp_bytes: int = 2000,
) -> tuple[int, list[AlertEvent]]:
    routes = routes or ["/api/v1/items", "/api/v1/items/{int}", "/api/v1/profile"]
    ts = start_ts
    alerts: list[AlertEvent] = []
    for i in range(count):
        ts += step_ms
        r = routes[i % len(routes)]
        eids = (
            [
                ExtractedID(
                    slot="path:3",
                    value_hash=f"own_{actor_id}_{i % 3}",
                    kind="int",
                    numeric_value=(i % 3) + 1,
                )
            ]
            if "{int}" in r
            else []
        )
        ev = make_event(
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
        al = det.process_event(ev)
        if al is not None:
            alerts.append(al)
    return ts, alerts


def test_benign_human_bot_agent_traffic_has_zero_false_positives() -> None:
    """Simulate 8 realistic benign actors (4 noisy humans, 2 rhythmic bots, 2 bursty AI agents)
    including pagination, shared repos, and occasional 404s -> expect ZERO false positives.
    """
    det = BehavioralDetector()
    rng = np.random.default_rng(2026)
    base_ts = 1_700_000_000_000
    all_alerts: list[AlertEvent] = []

    # 4 Human personas with log-normal pacing, pagination, occasional 404, revisiting their own 4 items
    human_routes = [
        "/api/v1/repos",
        "/api/v1/repos/{str}/{str}",
        "/api/v1/repos/{str}/{str}/issues",
        "/api/v1/repos/{str}/{str}/issues/{int}",
        "/api/v1/user",
    ]
    for h_idx in range(4):
        ts = base_ts + h_idx * 500
        for step in range(45):
            iat = int(np.clip(rng.lognormal(mean=1.4, sigma=0.6), 0.7, 15.0) * 1000)
            ts += iat
            r = human_routes[step % len(human_routes)]
            eids: list[ExtractedID] = []
            qkeys: list[str] = []
            if r.endswith("/issues"):
                qkeys = ["page", "limit"]
                eids = [
                    ExtractedID(slot="query:page", value_hash=f"p_{(step % 6) + 1}", kind="int", numeric_value=(step % 6) + 1)
                ]
            elif r.endswith("/{int}"):
                # Revisit own 4 issues (non-sequential)
                issue_num = [10, 42, 17, 10, 42, 88][step % 6] + h_idx * 100
                eids = [
                    ExtractedID(slot="path:6", value_hash=f"iss_{issue_num}", kind="int", numeric_value=issue_num)
                ]
            elif r == "/api/v1/repos/{str}/{str}":
                # Shared org repo touched by all 4 humans
                eids = [ExtractedID(slot="path:4", value_hash="shared_core_repo", kind="slug")]

            # Occasional benign 404 (4% rate)
            status = 404 if step == 22 else 200
            ev = make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id=f"tok:human_{h_idx}",
                client_ip=f"10.1.0.{h_idx + 1}",
                user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
                header_fingerprint=f"hdr:h_{h_idx}",
                method="GET",
                route_template=r,
                query_keys=qkeys,
                extracted_ids=eids,
                status_code=status,
                resp_bytes=int(rng.integers(900, 6000)),
            )
            al = det.process_event(ev)
            if al:
                all_alerts.append(al)

    # 2 Programmatic CI/webhook bots: steady rhythmic polling
    for b_idx in range(2):
        ts = base_ts
        for step in range(50):
            ts += 3000
            ev = make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id=f"tok:ci_bot_{b_idx}",
                client_ip=f"10.2.0.{b_idx + 1}",
                user_agent="oddleaf-ci/1.0",
                header_fingerprint="hdr:ci",
                method="GET",
                route_template="/api/v1/repos/{str}/{str}/commits",
                extracted_ids=[ExtractedID(slot="path:4", value_hash=f"ci_repo_{b_idx}", kind="slug")],
                resp_bytes=1800,
            )
            al = det.process_event(ev)
            if al:
                all_alerts.append(al)

    # 2 Benign AI Agents: think pause (6-10s) -> burst of 3-4 focused tool calls in own workspace
    for a_idx in range(2):
        ts = base_ts
        for cycle in range(10):
            ts += int(rng.integers(6000, 10000))
            for call_i, r in enumerate(
                ["/api/v1/repos", "/api/v1/repos/{str}/{str}/issues", "/api/v1/repos/{str}/{str}/issues/{int}"]
            ):
                ts += 350
                eids = (
                    [
                        ExtractedID(
                            slot="path:6",
                            value_hash=f"agent_{a_idx}_iss_{cycle % 3}",
                            kind="int",
                            numeric_value=500 + a_idx * 50 + (cycle % 3),
                        )
                    ]
                    if r.endswith("/{int}")
                    else []
                )
                ev = make_event(
                    timestamp_ms=ts,
                    service="gitea",
                    actor_id=f"tok:agent_{a_idx}",
                    client_ip=f"10.3.0.{a_idx + 1}",
                    user_agent="oddleaf-mlx-agent/1.0",
                    header_fingerprint="hdr:agent",
                    method="GET",
                    route_template=r,
                    extracted_ids=eids,
                    resp_bytes=3200,
                )
                al = det.process_event(ev)
                if al:
                    all_alerts.append(al)

    assert len(all_alerts) == 0, f"Unexpected benign alerts: {[a.summary for a in all_alerts]}"
    assert len(det.clusters.all_clusters(service="gitea")) >= 2


def test_id_enumeration_sequential_and_random() -> None:
    # 1) Sequential numeric scraping (cold-start capable!)
    det = BehavioralDetector()
    ts = 1_700_000_000_000
    seq_alerts: list[AlertEvent] = []
    for num in range(100, 112):
        ts += 250
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id="tok:scraper_seq",
                route_template="/api/v1/repos/{str}/{str}/issues/{int}",
                extracted_ids=[ExtractedID(slot="path:6", value_hash=f"h_{num}", kind="int", numeric_value=num)],
            )
        )
        if al:
            seq_alerts.append(al)
    assert any("id_enumeration" in a.categories for a in seq_alerts)
    assert any(a.signals["max_monotonic_run"] >= 6 for a in seq_alerts)

    # 2) Random high-cardinality slug/UUID scraping (e.g. PocketBase 15-char IDs)
    rand_alerts: list[AlertEvent] = []
    for idx in range(20):
        ts += 200
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="tok:scraper_rand",
                route_template="/api/collections/{str}/records/{id}",
                extracted_ids=[ExtractedID(slot="path:5", value_hash=f"rand_rec_{idx:04x}", kind="slug")],
            )
        )
        if al:
            rand_alerts.append(al)
    assert any("id_enumeration" in a.categories for a in rand_alerts)
    assert any(a.signals["distinct_ids_window"] >= 15 for a in rand_alerts)


def test_idor_cross_actor_and_collaborative_resource_guard() -> None:
    det = BehavioralDetector()
    ts = 1_700_000_000_000

    # Victim actors A, C, D touch their own private records during normal warmup
    for owner, rec_ids in (
        ("tok:victim_a", ["inv_a1", "inv_a2", "inv_a3", "inv_a4", "inv_a5", "inv_a6"]),
        ("tok:victim_c", ["inv_c1", "inv_c2"]),
        ("tok:victim_d", ["inv_d1"]),
    ):
        for rid in rec_ids:
            ts += 2000
            det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="pocketbase",
                    actor_id=owner,
                    route_template="/api/collections/invoices/records/{id}",
                    extracted_ids=[ExtractedID(slot="path:5", value_hash=rid, kind="slug")],
                )
            )

    # Also create a genuinely shared/public project touched by 3 distinct actors
    for member in ("tok:victim_a", "tok:victim_c", "tok:victim_d"):
        ts += 2000
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id=member,
                route_template="/api/collections/projects/records/{id}",
                extracted_ids=[ExtractedID(slot="path:5", value_hash="proj_shared", kind="slug")],
            )
        )

    # 1) Collaborative benign user reading 2 records touched earlier by 1 colleague -> NO false IDOR!
    collab_alerts: list[AlertEvent] = []
    for target in ("inv_a1", "inv_a2"):
        ts += 2000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="tok:colleague_benign",
                route_template="/api/collections/invoices/records/{id}",
                extracted_ids=[ExtractedID(slot="path:5", value_hash=target, kind="slug")],
            )
        )
        if al:
            collab_alerts.append(al)
    assert not collab_alerts, f"Collaborative 2-ID read should not fire IDOR: {collab_alerts}"

    # 2) Benign actor touching a shared (>=3 owner) project must NOT trigger IDOR
    ts += 2000
    shared_al = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="tok:actor_b",
            route_template="/api/collections/projects/records/{id}",
            extracted_ids=[ExtractedID(slot="path:5", value_hash="proj_shared", kind="slug")],
        )
    )
    assert shared_al is None

    # 3) Standalone multi-owner IDOR: attacker B probes >= 4 foreign IDs across >= 2 owners -> FIRES!
    idor_alerts: list[AlertEvent] = []
    for target in ("inv_a3", "inv_c1", "inv_d1", "inv_a4"):
        ts += 1000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="tok:actor_b",
                route_template="/api/collections/invoices/records/{id}",
                extracted_ids=[ExtractedID(slot="path:5", value_hash=target, kind="slug")],
            )
        )
        if al:
            idor_alerts.append(al)
    assert any("idor_cross_actor" in a.categories for a in idor_alerts)
    assert any(a.signals["cross_actor_id_hits"] >= 4 for a in idor_alerts)

    # 4) Standalone single-owner IDOR: probing >= 6 foreign IDs from 1 victim -> FIRES!
    single_owner_alerts: list[AlertEvent] = []
    for target in ("inv_a1", "inv_a2", "inv_a3", "inv_a4", "inv_a5", "inv_a6"):
        ts += 900
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="tok:single_victim_scraper",
                route_template="/api/collections/invoices/records/{id}",
                extracted_ids=[ExtractedID(slot="path:5", value_hash=target, kind="slug")],
            )
        )
        if al:
            single_owner_alerts.append(al)
    assert any("idor_cross_actor" in a.categories for a in single_owner_alerts)

    # 5) Corroborated IDOR (Step-0 recon + just 2 foreign IDs) -> FIRES promptly!
    recon_ip = "198.51.100.42"
    ts += 1000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="pocketbase",
            actor_id="anon:recon_idor",
            actor_type="anonymous",
            client_ip=recon_ip,
            route_template="/openapi.json",
            is_doc_or_recon_path=True,
        )
    )
    corr_alerts: list[AlertEvent] = []
    for target in ("inv_c1", "inv_c2"):
        ts += 1000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="tok:corroborated_idor",
                client_ip=recon_ip,
                route_template="/api/collections/invoices/records/{id}",
                extracted_ids=[ExtractedID(slot="path:5", value_hash=target, kind="slug")],
            )
        )
        if al:
            corr_alerts.append(al)
    assert any("idor_cross_actor" in a.categories for a in corr_alerts)


def test_step0_recon_to_api_links_preauth_docs_to_subsequent_probing() -> None:
    det = BehavioralDetector()
    ts = 1_700_000_000_000
    attacker_ip = "203.0.113.77"

    # Unauthenticated Step-0 doc scraping from attacker IP
    for doc_path in ("/swagger.v1.json", "/api/swagger", "/docs"):
        ts += 500
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id="anon:203011377",
                actor_type="anonymous",
                client_ip=attacker_ip,
                route_template=doc_path,
                is_doc_or_recon_path=True,
            )
        )

    # Followed 5 seconds later by authenticated probing using a leaked token from the SAME IP
    alerts: list[AlertEvent] = []
    for api_path in ("/api/v1/admin/users", "/api/v1/orgs", "/api/v1/repos/search"):
        ts += 1500
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id="tok:leaked_key",
                actor_type="api_token",
                client_ip=attacker_ip,
                route_template=api_path,
                status_code=200,
            )
        )
        if al:
            alerts.append(al)

    assert any("step0_recon_to_api" in a.categories for a in alerts)
    assert any(a.signals["step0_recon_linked"] is True for a in alerts)


def test_context_shift_fires_on_stolen_token_and_ignores_benign_ip_roam() -> None:
    det = BehavioralDetector()
    ts, warm_alerts = _warmup_benign_actor(
        det,
        service="gitea",
        actor_id="tok:ci_deploy",
        client_ip="10.0.5.10",
        user_agent="oddleaf-ci/1.0",
        header_fp="hdr:ci_v1",
        routes=["/api/v1/repos/{str}/{str}/commits", "/api/v1/version"],
        count=20,
    )
    assert not warm_alerts

    # Benign roam: ONLY IP changes, same UA/header/TLS, same normal route -> stays quiet
    ts += 4000
    roam_al = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="gitea",
            actor_id="tok:ci_deploy",
            client_ip="10.0.5.11",
            user_agent="oddleaf-ci/1.0",
            header_fingerprint="hdr:ci_v1",
            tls_fingerprint="tls:alice",
            route_template="/api/v1/version",
        )
    )
    assert roam_al is None

    # Stolen token: NEW IP + NEW UA (python-requests) + sensitive admin route -> fires immediately!
    ts += 4000
    hijack_al = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="gitea",
            actor_id="tok:ci_deploy",
            client_ip="198.51.100.99",
            user_agent="python-requests/2.32.3",
            header_fingerprint="hdr:pyreq",
            route_template="/api/v1/admin/users",
        )
    )
    assert hijack_al is not None
    assert "context_shift" in hijack_al.categories
    assert "new_ip" in hijack_al.signals["context_shift_flags"]
    assert "new_user_agent" in hijack_al.signals["context_shift_flags"]

    # Baseline poisoning guard: attacker IP must NOT have entered trusted baseline_ips
    actor = det.store.get_service("gitea").actors["tok:ci_deploy"]
    assert "198.51.100.99" not in actor.baseline_ips


def test_workflow_transition_anomaly_and_blast_radius() -> None:
    det = BehavioralDetector()
    ts, _ = _warmup_benign_actor(
        det,
        service="svc",
        actor_id="tok:reader",
        routes=["/api/v1/catalog", "/api/v1/catalog/{int}"],
        count=30,
    )
    # Seed a few other known routes in service so Markov vocabulary is realistic
    for r in ("/api/v1/orders", "/api/v1/billing", "/api/v1/reports", "/api/v1/settings", "/api/v1/admin/tokens"):
        det.store.get_service("svc").known_routes.add(r)

    # Actor jumps straight from /api/v1/catalog to DELETE /api/v1/admin/tokens
    ts += 3000
    al = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="svc",
            actor_id="tok:reader",
            client_ip="10.0.0.10",
            user_agent="Mozilla/5.0 Chrome/130",
            header_fingerprint="hdr:alice",
            method="DELETE",
            route_template="/api/v1/admin/tokens",
        )
    )
    assert al is not None
    assert "workflow_transition_anomaly" in al.categories
    assert al.signals["blast_radius_multiplier"] >= 2.0
    assert compute_blast_radius(
        make_event(method="DELETE", route_template="/api/v1/admin/tokens")
    ) > compute_blast_radius(make_event(method="GET", route_template="/api/v1/items"))


def test_vector_drift_and_sequence_surprisal() -> None:
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_700_000_000_000
    # Warm up service sequence model (>= 150 steps) and actor baselines with steady GET browsing
    for idx in range(5):
        aid = f"tok:u{idx}"
        ts, warm_al = _warmup_benign_actor(
            det,
            service="svc",
            actor_id=aid,
            client_ip=f"10.0.0.{21 + idx}",
            routes=["/api/v1/feed", "/api/v1/posts/{int}"],
            count=35,
            start_ts=ts,
            step_ms=4000,
            resp_bytes=1200,
        )
        assert not warm_al

    # Suddenly tok:u0 switches to rapid-fire writes + 403s + huge responses + novel routes/IDs
    alerts: list[AlertEvent] = []
    for i in range(12):
        ts += 150
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="svc",
                actor_id="tok:u0",
                client_ip="10.0.0.21",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:alice",
                tls_fingerprint="tls:alice",
                method="POST",
                route_template=f"/api/v1/internal/op_{i}",
                status_code=403 if i % 2 == 0 else 200,
                resp_bytes=180_000,
                extracted_ids=[ExtractedID(slot="path:4", value_hash=f"nov_{i}", kind="slug")],
            )
        )
        if al:
            alerts.append(al)

    cats_seen = {c for a in alerts for c in a.categories}
    assert "vector_drift" in cats_seen
    assert "sequence_surprisal" in cats_seen


def test_sequence_surprisal_suppresses_benign_branch_spike_and_caps_standalone() -> None:
    """Valid multi-branch workflows with occasional single-event branch switches must NOT
    trigger false-positive sequence_surprisal, and standalone sequence_surprisal without
    Layer-1/2 corroboration must never escalate to high/critical.
    """
    det = BehavioralDetector()
    ts = 1_700_000_000_000

    # Warm up 5 actors (>= 175 service steps) on primary routes
    for idx in range(5):
        ts, warm_al = _warmup_benign_actor(
            det,
            service="branch-svc",
            actor_id=f"tok:branch_{idx}",
            client_ip=f"10.9.0.{idx + 1}",
            routes=["/api/v1/home", "/api/v1/projects", "/api/v1/projects/{int}"],
            count=36,
            start_ts=ts,
            step_ms=3500,
            resp_bytes=2000,
        )
        assert not warm_al

    # Actor makes a single valid branch switch to a rarely visited benign route, then resumes normal browsing
    branch_alerts: list[AlertEvent] = []
    ts += 3500
    al_one = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="branch-svc",
            actor_id="tok:branch_0",
            client_ip="10.9.0.1",
            user_agent="Mozilla/5.0 Chrome/130",
            header_fingerprint="hdr:alice",
            tls_fingerprint="tls:alice",
            method="GET",
            route_template="/api/v1/notifications",
            resp_bytes=1800,
        )
    )
    if al_one:
        branch_alerts.append(al_one)

    for r in ("/api/v1/home", "/api/v1/projects", "/api/v1/home"):
        ts += 3500
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="branch-svc",
                actor_id="tok:branch_0",
                client_ip="10.9.0.1",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:alice",
                tls_fingerprint="tls:alice",
                method="GET",
                route_template=r,
                resp_bytes=2000,
            )
        )
        if al:
            branch_alerts.append(al)

    assert not branch_alerts, f"Single benign branch switch should stay quiet: {branch_alerts}"

    # Even if an actor hits 6 consecutive unseen benign GET routes (no errors, no high blast radius,
    # no ID scraping, no context shift), standalone sequence_surprisal must NEVER escalate to high/critical!
    standalone_alerts: list[AlertEvent] = []
    for i in range(6):
        ts += 3500
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="branch-svc",
                actor_id="tok:branch_1",
                client_ip="10.9.0.2",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:alice",
                tls_fingerprint="tls:alice",
                method="GET",
                route_template=f"/api/v1/misc_view_{i}",
                status_code=200,
                resp_bytes=2000,
            )
        )
        if al:
            standalone_alerts.append(al)

    for al in standalone_alerts:
        if al.categories == ["sequence_surprisal"]:
            assert al.severity == "low", f"Standalone L3 must be capped at low, got {al.severity} ({al.risk_score})"
            assert al.risk_score <= 45.0


def test_exfiltration_volume_slow_bulk_dump() -> None:
    det = BehavioralDetector()
    ts, warm = _warmup_benign_actor(
        det,
        service="pocketbase",
        actor_id="tok:analyst",
        routes=["/api/collections/tickets/records", "/api/collections/tickets/records/{id}"],
        count=20,
        step_ms=5000,
        resp_bytes=1_800,
    )
    assert not warm

    # Slow, low-rate bulk pagination dump (every 6 seconds, 85KB each -> 510KB total)
    alerts: list[AlertEvent] = []
    for page in range(1, 8):
        ts += 6000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="tok:analyst",
                client_ip="10.0.0.10",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:alice",
                route_template="/api/collections/customers/records",
                query_keys=["page", "perPage"],
                extracted_ids=[ExtractedID(slot="query:page", value_hash=f"pg_{page}", kind="int", numeric_value=page)],
                resp_bytes=85_000,
            )
        )
        if al:
            alerts.append(al)

    assert any("exfiltration_volume" in a.categories for a in alerts)


def test_error_probing_and_cadence_anomaly() -> None:
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts, warm = _warmup_benign_actor(
        det,
        service="app",
        actor_id="tok:human_slow",
        routes=["/api/v1/notes", "/api/v1/notes/{int}"],
        count=25,
        step_ms=4000,
    )
    assert not warm

    # Sudden rapid-fire automated burst + 403 errors
    alerts: list[AlertEvent] = []
    for i in range(14):
        ts += 80  # 80ms cadence vs 4000ms baseline (50x speedup)
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="app",
                actor_id="tok:human_slow",
                client_ip="10.0.0.10",
                user_agent="Mozilla/5.0 Chrome/130",
                header_fingerprint="hdr:alice",
                route_template="/api/v1/notes",
                status_code=403 if i < 8 else 200,
            )
        )
        if al:
            alerts.append(al)

    cats = {c for a in alerts for c in a.categories}
    assert "error_probing" in cats
    assert "cadence_anomaly" in cats


def test_alert_cooldown_suppresses_duplicates_until_expiry() -> None:
    det = BehavioralDetector(DetectorConfig(cooldown_ms=10_000))
    ts = 1_700_000_000_000
    emitted: list[AlertEvent] = []
    for num in range(1, 20):
        ts += 200  # total 3.8s, inside 10s cooldown
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="app",
                actor_id="tok:spammer",
                route_template="/api/v1/items/{int}",
                extracted_ids=[ExtractedID(slot="path:3", value_hash=f"n_{num}", kind="int", numeric_value=num)],
            )
        )
        if al:
            emitted.append(al)

    # Should emit on initial detection (and optionally once on severity escalation), NOT on every single request
    assert 1 <= len(emitted) <= 3
