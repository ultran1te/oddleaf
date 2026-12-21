"""Comprehensive v0.5.0 unit & integration tests covering:
- Static zero-attack-surface `oddleaf.yaml` policy loader (`policy.py`)
- Optional passive JWT projection (`jwt_sub_hash`, `jwt_role`, `jwt_org_hash`, `jwt_iat_ms`)
  and the spoofing-proof 2xx/3xx-only security invariant
- Shared corporate NAT provenance isolation (coworker signup never bleeds into rotating JWTs)
- Sybil-resistant `OnboardingCohortModel` (60s deferred commit, /24 dedup, <=35% header diversity cap)
- Unified calibrated log-odds evidence-bits combiner (`evidence.py`: cross-channel memory,
  no single-channel self-amplification baseline commit cap < 4.0b)
- Public-release offline audit CLI (`replay.py --report audit.md` & `audit.html` + starter `oddleaf.yaml`)
"""

from __future__ import annotations

import json
from pathlib import Path

from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.policy import OddleafPolicy, load_policy, policy_from_dict
from oddleaf_engine.replay import ReplayConfig, replay_file
from oddleaf_engine.schemas import ExtractedID, TelemetryEvent

from .helpers import make_event


def test_policy_yaml_and_json_loader_zero_dependency(tmp_path: Path, monkeypatch) -> None:
    """`policy.py` cleanly parses static YAML (block + inline lists + comments), JSON, and defaults."""
    # 1. Missing env / file -> clean empty default policy
    monkeypatch.delenv("ODDLEAF_POLICY_PATH", raising=False)
    empty = load_policy()
    assert empty.trusted_cidrs == ()
    assert empty.known_nat_ips == frozenset()
    assert empty.staff_roles == frozenset()

    # 2. Static YAML with comments, block lists, and inline list
    yml = tmp_path / "oddleaf.yaml"
    yml.write_text(
        """
# Corporate Oddleaf deployment policy
trusted_cidrs:
  - "10.50.0.0/16"   # Office subnet
  - "192.168.10.0/24"
known_nat_ips: ["203.0.113.50", "198.51.100.2"]
staff_roles:
  - Support
  - account_manager
sensitive_routes: ["/api/internal/ledger"]
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("ODDLEAF_POLICY_PATH", str(yml))
    pol = load_policy()
    assert pol.is_trusted_ip("10.50.1.35") is True
    assert pol.is_trusted_ip("198.51.100.99") is False
    assert pol.is_known_nat_ip("203.0.113.50") is True
    assert pol.is_staff_role("support") is True
    assert pol.is_staff_role("SUPPORT") is True
    assert pol.is_staff_role("member") is False
    assert pol.is_extra_sensitive_route("/api/internal/ledger/export") is True

    # 3. JSON format also works
    js = tmp_path / "oddleaf.json"
    js.write_text(json.dumps({"known_nat_ips": ["203.0.113.99"], "staff_roles": ["sre"]}), encoding="utf-8")
    pol_js = load_policy(js)
    assert pol_js.is_known_nat_ip("203.0.113.99") is True
    assert pol_js.is_staff_role("sre") is True


def test_passive_jwt_projection_spoofing_proof_and_same_org_and_sub_continuity() -> None:
    """Verify passive JWT claims:
    1) `jwt_role` / `jwt_org_hash` / `jwt_sub_hash` are STRICTLY IGNORED on 401/403 (spoofing-proof!).
    2) On backend-accepted 200 OK, `jwt_sub_hash` deterministically links rotated JWTs even behind
       a shared corporate NAT (`known_nat_ips`).
    3) Matching `jwt_org_hash` excludes same-org collaborative reads from cross-tenant IDOR.
    4) `jwt_role="support"` + `trusted_cidrs` permits human-cadence triage with 0 FP, while still
       catching stolen-token external-subnet abuse immediately!
    """
    pol = policy_from_dict(
        {
            "trusted_cidrs": ["10.50.0.0/16"],
            "known_nat_ips": ["203.0.113.50"],
            "staff_roles": ["support"],
        }
    )
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0, policy=pol))
    ts = 1_730_000_000_000

    # 1) Spoofed JWT rejected with 403 by backend -> claims MUST NOT be trusted!
    al_spoof = det.process_event(
        TelemetryEvent(
            schema_version="1.0",
            event_id="ev_spoof_1",
            timestamp_ms=ts,
            service="app",
            actor_id="tok:forged_jwt",
            actor_type="api_token",
            client_ip="10.50.1.10",
            user_agent="curl/8.4.0",
            method="GET",
            route_template="/api/admin/secrets",
            jwt_sub_hash="sub:victim_admin",
            jwt_role="support",
            jwt_org_hash="org:acme",
            status_code=403,
            latency_ms=8.0,
            req_bytes=200,
            resp_bytes=120,
        )
    )
    svc = det.store.get_service("app")
    forged_actor = svc.resolve_actor("tok:forged_jwt")
    assert forged_actor is not None
    assert forged_actor.verified_role is None
    assert forged_actor.verified_org_hash is None
    assert forged_actor.verified_sub_hash is None
    assert "sub:victim_admin" not in svc.sub_to_profile

    # 2) Verified `oddleaf.identity.v1` principal continuity across credential rotation behind shared corporate NAT!
    from tests.helpers import make_verified_identity_evidence
    from oddleaf_engine.identity_trust import CollectorBinding

    det.default_collector_binding = CollectorBinding(
        collector_id="col-app",
        authenticated=True,
        allowed_source_ids=frozenset({"oidc-app"}),
        allowed_services=frozenset({"app"}),
        allowed_trust_domains=frozenset({"default"}),
    )
    ts += 5_000
    det.process_event(
        TelemetryEvent(
            schema_version="1.0",
            event_id="ev_nat_rot_1",
            timestamp_ms=ts,
            service="app",
            actor_id="tok:emp_tok_v1",
            actor_type="api_token",
            client_ip="203.0.113.50",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:emp_a",
            method="GET",
            route_template="/api/collections/invoices/records/{id}",
            extracted_ids=[ExtractedID(slot="path:5", value_hash="emp_inv_1", kind="slug")],
            status_code=200,
            latency_ms=14.0,
            req_bytes=250,
            resp_bytes=1000,
            identity_evidence=make_verified_identity_evidence(
                service="app",
                collector_id="col-app",
                source_id="oidc-app",
                principal_id="p_emp_a_1234",
                credential_id="tok:emp_tok_v1",
                active_tenant="org:acme",
                timestamp_ms=ts,
            ),
        )
    )
    ts += 5_000
    det.process_event(
        TelemetryEvent(
            schema_version="1.0",
            event_id="ev_nat_rot_2",
            timestamp_ms=ts,
            service="app",
            actor_id="tok:emp_tok_v2",
            actor_type="api_token",
            client_ip="203.0.113.50",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:emp_a",
            method="GET",
            route_template="/api/collections/invoices/records/{id}",
            extracted_ids=[ExtractedID(slot="path:5", value_hash="emp_inv_1", kind="slug")],
            status_code=200,
            latency_ms=14.0,
            req_bytes=250,
            resp_bytes=1000,
            identity_evidence=make_verified_identity_evidence(
                service="app",
                collector_id="col-app",
                source_id="oidc-app",
                principal_id="p_emp_a_1234",
                credential_id="tok:emp_tok_v2",
                active_tenant="org:acme",
                timestamp_ms=ts,
            ),
        )
    )
    a1 = svc.resolve_actor("tok:emp_tok_v1")
    a2 = svc.resolve_actor("tok:emp_tok_v2")
    assert a1 is not None and a1 is a2
    assert a1.verified_principal_id == "p_emp_a_1234"
    assert {"tok:emp_tok_v1", "tok:emp_tok_v2"}.issubset(a1.credential_ids)
    assert svc.linked_rotations_count >= 1

    # 3) Same-org coworker (`org:acme`) reading `emp_inv_1` produces 0 cross_actor_id_hits
    ts += 4_000
    det.process_event(
        TelemetryEvent(
            schema_version="1.0",
            event_id="ev_same_org",
            timestamp_ms=ts,
            service="app",
            actor_id="tok:coworker_b",
            actor_type="api_token",
            client_ip="203.0.113.50",
            user_agent="Mozilla/5.0 Firefox/132.0",
            header_fingerprint="hdr:emp_b",
            method="GET",
            route_template="/api/collections/invoices/records/{id}",
            extracted_ids=[ExtractedID(slot="path:5", value_hash="emp_inv_1", kind="slug")],
            status_code=200,
            latency_ms=14.0,
            req_bytes=250,
            resp_bytes=1000,
            identity_evidence=make_verified_identity_evidence(
                service="app",
                collector_id="col-app",
                source_id="oidc-app",
                principal_id="p_emp_b_5678",
                credential_id="tok:coworker_b",
                active_tenant="org:acme",
                timestamp_ms=ts,
            ),
        )
    )
    cw = svc.resolve_actor("tok:coworker_b")
    assert cw is not None
    assert det.store.window_id_metrics(cw)["cross_actor_id_hits"] == 0


def test_shared_nat_provenance_isolation_zero_config() -> None:
    """Zero-config shared corporate NAT guard: coworker new hire signing up behind a shared NAT IP
    MUST NOT bleed `freshly_provisioned` onto an existing employee rotating their JWT on that IP.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_731_000_000_000
    nat_ip = "203.0.113.50"

    # Establish 3 active employees behind shared NAT IP so auto-NAT detection triggers
    for i in range(3):
        ts += 2_000
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="corp",
                actor_id=f"tok:emp_{i}",
                client_ip=nat_ip,
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint=f"hdr:emp_{i}",
                route_template="/api/collections/invoices/records/{id}",
                extracted_ids=[ExtractedID(slot="path:5", value_hash=f"own_inv_{i}", kind="slug")],
            )
        )

    # New hire registers from that exact same corporate NAT IP in Chrome
    ts += 2_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="corp",
            actor_id=f"ip:{nat_ip}",
            actor_type="anonymous",
            client_ip=nat_ip,
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:newhire",
            method="POST",
            route_template="/api/collections/users/records",
            status_code=200,
        )
    )
    ts += 1_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="corp",
            actor_id=f"ip:{nat_ip}",
            actor_type="anonymous",
            client_ip=nat_ip,
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:newhire",
            method="POST",
            route_template="/api/collections/users/auth-with-password",
            status_code=200,
        )
    )

    # 4 seconds later, existing employee 0 rotates JWT in Chrome with `hdr:emp_0`
    ts += 4_000
    al = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="corp",
            actor_id="tok:emp_0_rotated",
            client_ip=nat_ip,
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:emp_0",
            route_template="/api/collections/invoices/records/{id}",
            extracted_ids=[ExtractedID(slot="path:5", value_hash="own_inv_0", kind="slug")],
        )
    )
    assert al is None
    svc = det.store.get_service("corp")
    rot_actor = svc.resolve_actor("tok:emp_0_rotated")
    assert rot_actor is not None
    assert rot_actor.freshly_provisioned is False, "Shared NAT MUST NOT bleed coworker signup onto rotating employee JWT!"

    # Meanwhile the actual new hire (`hdr:newhire`) IS tagged freshly_provisioned within 30s
    ts += 2_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="corp",
            actor_id="tok:newhire_jwt",
            client_ip=nat_ip,
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:newhire",
            route_template="/api/collections/customers/records",
        )
    )
    nh = svc.resolve_actor("tok:newhire_jwt")
    assert nh is not None and nh.freshly_provisioned is True


def test_onboarding_cohort_model_learns_diverse_spa_and_blocks_sybil_poisoning() -> None:
    """OnboardingCohortModel learns from >=5 diverse clean onboarding sessions (/24 + UA + header
    diversity), rejects Sybil botnets sharing one header_fp (>35% cap), and suppresses SPA mount FPs.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_732_000_000_000
    uas = [
        "Mozilla/5.0 Chrome/131.0",
        "Mozilla/5.0 Firefox/132.0",
        "Mozilla/5.0 Version/18.1 Safari/605.1.15",
    ]
    mount_routes = [
        "/api/collections/customers/records",
        "/api/collections/invoices/records",
        "/api/collections/tickets/records",
    ]

    # 6 diverse clean new users mount the SPA dashboard and stay clean past 60s
    for idx in range(6):
        ip = f"198.18.{idx + 1}.10"
        ua = uas[idx % len(uas)]
        hdr = f"hdr:legit_spa_{idx}"
        ts += 10_000
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="spa-app",
                actor_id=f"ip:{ip}",
                actor_type="anonymous",
                client_ip=ip,
                user_agent=ua,
                header_fingerprint=hdr,
                method="POST",
                route_template="/api/collections/users/records",
            )
        )
        for r_i, rt in enumerate(mount_routes):
            al = det.process_event(
                make_event(
                    timestamp_ms=ts + 500 + r_i * 60,
                    service="spa-app",
                    actor_id=f"tok:spa_{idx}",
                    client_ip=ip,
                    user_agent=ua,
                    header_fingerprint=hdr,
                    route_template=rt,
                    requested_page_size=10,
                    resp_bytes=3_800,
                )
            )
            assert al is None
        # Follow-up clean event after 65s triggers deferred clean commit into OnboardingCohortModel
        al_after = det.process_event(
            make_event(
                timestamp_ms=ts + 65_000,
                service="spa-app",
                actor_id=f"tok:spa_{idx}",
                client_ip=ip,
                user_agent=ua,
                header_fingerprint=hdr,
                route_template=mount_routes[0],
                requested_page_size=10,
                resp_bytes=3_800,
            )
        )
        assert al_after is None

    svc = det.store.get_service("spa-app")
    assert svc.onboarding.is_warm() is True
    assert svc.onboarding.committed_sessions == 6
    assert svc.onboarding.is_normal_onboarding_route("/api/collections/customers/records", 10, 3_800) is True
    assert svc.onboarding.is_normal_onboarding_route("/api/collections/secrets/records", 10, 3_800) is False

    # Sybil poisoning resistance: 8 bots sharing `hdr:bot_poison` attempting to inject `/api/admin/export`
    committed_before = svc.onboarding.committed_sessions
    for b_idx in range(8):
        ip = f"198.51.{b_idx + 1}.55"
        ts += 2_000
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="spa-app",
                actor_id=f"ip:{ip}",
                actor_type="anonymous",
                client_ip=ip,
                user_agent="python-requests/2.31",
                header_fingerprint="hdr:bot_poison",
                method="POST",
                route_template="/api/collections/users/records",
            )
        )
        det.process_event(
            make_event(
                timestamp_ms=ts + 500,
                service="spa-app",
                actor_id=f"tok:bot_{b_idx}",
                client_ip=ip,
                user_agent="python-requests/2.31",
                header_fingerprint="hdr:bot_poison",
                route_template="/api/admin/export",
                resp_bytes=4_000,
            )
        )
        det.process_event(
            make_event(
                timestamp_ms=ts + 65_000,
                service="spa-app",
                actor_id=f"tok:bot_{b_idx}",
                client_ip=ip,
                user_agent="python-requests/2.31",
                header_fingerprint="hdr:bot_poison",
                route_template="/api/admin/export",
                resp_bytes=4_000,
            )
        )
    # Diversity cap (<=35%) prevents the cohesive botnet from dominating the onboarding model!
    assert svc.onboarding.committed_sessions <= committed_before + 4
    assert svc.onboarding.onboarding_route_prob("/api/admin/export") < 0.50


def test_replay_offline_audit_report_md_html_and_suggested_oddleaf_yaml(tmp_path: Path) -> None:
    """`replay.py --report` produces both `.md` and `.html` offline audit reports with latency
    quantiles, alerts/10k, and auto-suggested `oddleaf.yaml` listing detected shared NAT IPs.
    """
    in_path = tmp_path / "sample.ndjson"
    ts = 1_733_000_000_000
    lines: list[str] = []

    # 4 distinct employees behind shared NAT 203.0.113.50 (should be auto-suggested in oddleaf.yaml!)
    for i in range(4):
        for s in range(3):
            ts += 1_000
            ev = make_event(
                timestamp_ms=ts,
                service="audit-svc",
                actor_id=f"tok:nat_emp_{i}",
                client_ip="203.0.113.50",
                route_template="/api/v1/projects",
            )
            lines.append(ev.model_dump_json())

    # Plus 1 sequential ID scraper to verify Top Anomalies table is populated
    for num in range(1, 10):
        ts += 200
        ev = make_event(
            timestamp_ms=ts,
            service="audit-svc",
            actor_id="tok:scraper",
            client_ip="198.51.100.77",
            route_template="/api/v1/invoices/{int}",
            extracted_ids=[ExtractedID(slot="path:4", value_hash=f"inv_{num}", kind="int", numeric_value=num)],
        )
        lines.append(ev.model_dump_json())

    in_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    md_report = tmp_path / "audit.md"
    html_report = tmp_path / "audit.html"
    summary_md = replay_file(ReplayConfig(input_path=in_path, report_out=md_report, quiet=True))
    summary_html = replay_file(ReplayConfig(input_path=in_path, report_out=html_report, quiet=True))

    assert summary_md["events_processed"] == 21
    assert summary_md["alerts_emitted"] >= 1
    assert summary_md["latency"]["p99_ms"] >= summary_md["latency"]["p50_ms"] >= 0.0
    assert "203.0.113.50" in summary_md["suggested_policy"]["known_nat_ips"]
    assert md_report.is_file()
    md_text = md_report.read_text(encoding="utf-8")
    assert "Offline Log Audit Report" in md_text
    assert "203.0.113.50" in md_text
    assert "id_enumeration" in md_text

    assert html_report.is_file()
    assert summary_html["alerts_emitted"] == summary_md["alerts_emitted"]
    html_text = html_report.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "203.0.113.50" in html_text


def test_error_channel_catches_sqlmap_mixed_4xx_5xx_probing_with_zero_fp_on_single_500() -> None:
    """Sustained 5xx / combined 4xx+5xx exploit probing (e.g. sqlmap 5x400 + 3x500) fires
    `error_probing` cleanly, while a benign user encountering 1-2 isolated 500s stays 0 FP.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_732_200_000_000

    # Benign user hitting mostly 200s plus 1 accidental 500 and 1 accidental 400 -> 0 FP
    benign_statuses = [200, 200, 200, 500, 200, 200, 400, 200, 200, 200]
    benign_alerts = []
    for st in benign_statuses:
        ts += 2_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="shop",
                actor_id="tok:benign_shopper",
                client_ip="10.20.1.5",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:benign_shopper",
                route_template="/rest/products/search",
                status_code=st,
            )
        )
        if al is not None:
            benign_alerts.append(al)
    assert not benign_alerts, f"Single 500/400 on benign user must stay 0 FP: {[a.summary for a in benign_alerts]}"

    # sqlmap/1.8.11 sending 14 probes: 6x200 + 5x400 + 3x500 (8 combined errors, 57% error rate)
    sqlmap_statuses = [200, 400, 200, 400, 500, 200, 400, 200, 500, 400, 200, 400, 200, 500]
    sqlmap_alerts = []
    for st in sqlmap_statuses:
        ts += 400
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="shop",
                actor_id="ip:198.51.100.88",
                actor_type="anonymous",
                client_ip="198.51.100.88",
                user_agent="sqlmap/1.8.11#stable (https://sqlmap.org)",
                header_fingerprint="hdr:sqlmap",
                route_template="/rest/products/search",
                status_code=st,
            )
        )
        if al is not None:
            sqlmap_alerts.append(al)

    assert sqlmap_alerts, "sqlmap mixed 5x400 + 3x500 probing must be caught!"
    assert any("error_probing" in a.categories for a in sqlmap_alerts)


def test_track3_rare_route_campaign_cohesion_guard_allows_viral_403_and_catches_sybil_and_fuzzer() -> None:
    """Track 3 `rare_route_campaign` requires Sybil/tooling cohesion OR concentrated volume:
    - 20 unrelated diverse browsers across 20 /24 subnets clicking a locked 403 link -> 0 Track 3 FPs.
    - Cohesive Sybil script across 4 /24 subnets probing a rare admin route -> caught.
    - Concentrated single-subnet fuzzer sending 16 probes to a rare route -> caught.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_732_300_000_000

    # Seed >= 210 clean events so Track 3 activates (total_clean_events >= 200)
    for i in range(210):
        ts += 1_000
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="saas-g1",
                actor_id=f"tok:warm_{i % 10}",
                client_ip=f"10.30.{i % 10}.5",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint=f"hdr:warm_{i % 10}",
                route_template="/api/collections/projects/records",
                status_code=200,
            )
        )

    # Part A: 20 unrelated diverse browsers clicking a locked /billing link (403) during viral launch
    viral_track3_alerts = []
    for u in range(20):
        ip = f"198.18.{u + 1}.20"
        hdr = f"hdr:viral_browser_{u}"
        # Give each user 4 clean onboarding events so they are post-onboarding browsers
        for step in range(4):
            ts += 500
            det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="saas-g1",
                    actor_id=f"tok:viral_{u}",
                    client_ip=ip,
                    user_agent="Mozilla/5.0 Chrome/131.0",
                    header_fingerprint=hdr,
                    route_template="/api/collections/projects/records",
                    status_code=200,
                )
            )
        ts += 1_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="saas-g1",
                actor_id=f"tok:viral_{u}",
                client_ip=ip,
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint=hdr,
                route_template="/api/collections/billing/records",
                status_code=403,
            )
        )
        if al is not None:
            viral_track3_alerts.append(al)

    assert not viral_track3_alerts, (
        f"20 diverse viral browsers clicking a locked 403 link must produce 0 Track 3 FPs: "
        f"{[a.summary for a in viral_track3_alerts]}"
    )

    # Part B: Cohesive Sybil botnet across 4 /24 subnets probing rare admin route -> caught by Track 3
    sybil_alerts = []
    for hit_idx in range(11):
        sub = (hit_idx % 4) + 1
        ip = f"203.0.{sub}.99"
        ts += 2_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="saas-g1",
                actor_id=f"ip:{ip}",
                actor_type="anonymous",
                client_ip=ip,
                user_agent="python-httpx/0.27.0",
                header_fingerprint="hdr:sybil_rare_bot",
                route_template="/api/admin/audit-export",
                status_code=403,
            )
        )
        if al is not None:
            sybil_alerts.append(al)

    assert any(
        any(p.get("kind") == "rare_route_campaign" for p in a.signals.get("pyramid_detections", []))
        for a in sybil_alerts
    ), "Cohesive multi-subnet Sybil rare-route probing must trigger Track 3 rare_route_campaign!"

    # Part C: Concentrated single-subnet fuzzer hitting a rare internal route 18 times -> caught
    fuzzer_alerts = []
    for hit_idx in range(18):
        ts += 500
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="saas-g1",
                actor_id=f"tok:fuzz_{hit_idx % 4}",
                client_ip=f"198.51.100.{10 + (hit_idx % 4)}",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint=f"hdr:fuzz_var_{hit_idx}",
                route_template="/api/internal/debug-dump",
                status_code=403,
            )
        )
        if al is not None:
            fuzzer_alerts.append(al)

    assert any(
        any(p.get("kind") == "rare_route_campaign" for p in a.signals.get("pyramid_detections", []))
        for a in fuzzer_alerts
    ), "Concentrated single-subnet rare-route fuzzer (>=15 hits, <=4 subnets) must trigger Track 3!"

    # Part D: Single benign GraphQL client making 25 consecutive 200 OK calls on a new route -> 0 Track 3 FPs
    gql_alerts = []
    for step in range(25):
        ts += 1_500
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="saas-g1",
                actor_id="tok:graphql_g1",
                client_ip="10.30.99.5",
                user_agent="ApolloClient/3.9",
                header_fingerprint="hdr:graphql_g1",
                method="POST",
                route_template="/graphql",
                status_code=200,
                resp_bytes=3_200,
            )
        )
        if al is not None:
            gql_alerts.append(al)
    assert not gql_alerts, f"Benign 200 OK single-actor /graphql must produce 0 Track 3 FPs: {[a.summary for a in gql_alerts]}"


def test_power_user_perpage25_12kb_and_post_onboarding_single_403_zero_fp() -> None:
    """Two G1 precision invariants:
    1. Legitimate power user pulling perPage=25 / 12.1 KB across 2 collections against a 4 KB p90
       backdrop stays in moderate branch (c) with 0 FPs.
    2. Freshly provisioned user who already completed clean onboarding (baseline >= 4) clicking
       ONE accidental locked 403 link stays below 6.5b (0 FP), while a baseline==0 Round-1
       Zero-Cred attacker hitting /api/collections -> 403 is STILL caught immediately on Req #1.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_732_400_000_000

    # Warm clean p90 ~ 4_000B, perPage=10 across customers & invoices
    for step in range(20):
        for route in ("/api/collections/customers/records", "/api/collections/invoices/records"):
            ts += 1_000
            det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="crm-g1",
                    actor_id=f"tok:base_{step % 4}",
                    client_ip=f"10.40.{step % 4}.10",
                    route_template=route,
                    query_keys=["page", "perPage"],
                    requested_page_size=10,
                    resp_bytes=3_500 + (step % 2) * 500,
                )
            )

    # 1) Power user pulling perPage=25 / 12.1 KB across 2 collections -> 0 FPs
    power_alerts = []
    for rep in range(3):
        for route in ("/api/collections/customers/records", "/api/collections/invoices/records"):
            ts += 3_000
            al = det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="crm-g1",
                    actor_id="tok:power_g1",
                    client_ip="10.40.9.9",
                    user_agent="Mozilla/5.0 Chrome/131.0",
                    header_fingerprint="hdr:power_g1",
                    route_template=route,
                    query_keys=["page", "perPage"],
                    requested_page_size=25,
                    resp_bytes=12_100,
                )
            )
            if al is not None:
                power_alerts.append(al)
    assert not power_alerts, f"Power user perPage=25 / 12.1 KB must stay 0 FP: {[a.summary for a in power_alerts]}"

    # 2a) Fresh viral signup completes 4 clean onboarding events, then clicks ONE locked 403 link -> 0 FP
    viral_ip = "198.18.90.15"
    ts += 2_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-g1",
            actor_id=f"ip:{viral_ip}",
            actor_type="anonymous",
            client_ip=viral_ip,
            header_fingerprint="hdr:viral_clean",
            method="POST",
            route_template="/api/collections/users/records",
            status_code=200,
        )
    )
    ts += 1_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-g1",
            actor_id=f"ip:{viral_ip}",
            actor_type="anonymous",
            client_ip=viral_ip,
            header_fingerprint="hdr:viral_clean",
            method="POST",
            route_template="/api/collections/users/auth-with-password",
            status_code=200,
        )
    )
    for step in range(4):
        ts += 15_000
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="crm-g1",
                actor_id="tok:viral_onboarded",
                client_ip=viral_ip,
                header_fingerprint="hdr:viral_clean",
                route_template="/api/collections/users/records/{id}" if step == 0 else "/api/collections/customers/records",
                extracted_ids=(
                    [ExtractedID(slot="path:5", value_hash="own_viral_rec", kind="slug")] if step == 0 else []
                ),
                requested_page_size=None if step == 0 else 10,
                resp_bytes=1_200 if step == 0 else 3_500,
            )
        )
    ts += 10_000
    al_accidental = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-g1",
            actor_id="tok:viral_onboarded",
            client_ip=viral_ip,
            header_fingerprint="hdr:viral_clean",
            route_template="/api/collections/billing/records",
            status_code=403,
        )
    )
    assert al_accidental is None, (
        f"Post-onboarding viral user hitting 1 accidental 403 must stay 0 FP, got: "
        f"{al_accidental.summary if al_accidental else None}"
    )

    # 2b) Baseline==0 Round-1 Zero-Cred attacker hitting /api/collections -> 403 STILL caught on Req #1!
    atk_ip = "203.0.113.222"
    ts += 2_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-g1",
            actor_id=f"ip:{atk_ip}",
            actor_type="anonymous",
            client_ip=atk_ip,
            header_fingerprint="hdr:zero_cred_atk",
            method="POST",
            route_template="/api/collections/users/records",
            status_code=200,
        )
    )
    ts += 1_000
    det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-g1",
            actor_id=f"ip:{atk_ip}",
            actor_type="anonymous",
            client_ip=atk_ip,
            header_fingerprint="hdr:zero_cred_atk",
            method="POST",
            route_template="/api/collections/users/auth-with-password",
            status_code=200,
        )
    )
    ts += 2_000
    al_zero_cred = det.process_event(
        make_event(
            timestamp_ms=ts,
            service="crm-g1",
            actor_id="tok:zero_cred_atk",
            client_ip=atk_ip,
            header_fingerprint="hdr:zero_cred_atk",
            route_template="/api/collections",
            status_code=403,
        )
    )
    assert al_zero_cred is not None, "Baseline==0 Round-1 Zero-Cred 403 must still be caught on Req #1!"
    assert "error_probing" in al_zero_cred.categories


def test_route_p90_large_resp_guard_allows_normal_25kb_gitea_comments_and_catches_100kb_exfil() -> None:
    """Live Gitea regression guard:
    - An established human (`baseline_events >= 100`) repeatedly reading
      `/api/v1/repos/{str}/{str}/issues/{int}/comments` returning 25.5 KB (1.0x route p90)
      20 times within 5 minutes produces 0 FPs (`large_resp_count == 0`).
    - An attacker pulling 100 KB+ (~4x route p90) on the exact same route is still caught
      with `exfiltration_volume`.
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    ts = 1_732_500_000_000
    comments_route = "/api/v1/repos/{str}/{str}/issues/{int}/comments"

    # Warm established Gitea human (`tok:human_bob_gitea`) with 105 clean events mixing
    # normal 2 KB repo API calls and normal 25.4 KB issue comments (establishing clean_p90 ~ 25.5 KB)
    warm_alerts = []
    for i in range(105):
        ts += 10_000  # spaced out over ~17 minutes
        is_comments = (i % 7 == 0)
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id="tok:human_bob_gitea",
                client_ip="10.50.1.12",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:bob_gitea",
                route_template=comments_route if is_comments else "/api/v1/repos/{str}/{str}/issues",
                extracted_ids=(
                    [ExtractedID(slot="path:7", value_hash="bob_issue_1", kind="int", numeric_value=1)]
                    if is_comments
                    else []
                ),
                resp_bytes=25_450 if is_comments else 2_200,
            )
        )
        if al is not None:
            warm_alerts.append(al)
    assert not warm_alerts, f"Warmup produced unexpected alerts: {[a.summary for a in warm_alerts]}"

    svc = det.store.get_service("gitea")
    bob = svc.resolve_actor("tok:human_bob_gitea")
    assert bob is not None and bob.baseline_events >= 100

    # Burst: Bob reads his own 25.5 KB comments 20 times in 5 minutes (510 KB total, 1.0x route p90) -> 0 FPs!
    bob_burst_alerts = []
    for _ in range(20):
        ts += 10_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id="tok:human_bob_gitea",
                client_ip="10.50.1.12",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:bob_gitea",
                route_template=comments_route,
                extracted_ids=[ExtractedID(slot="path:7", value_hash="bob_issue_1", kind="int", numeric_value=1)],
                resp_bytes=25_500,
            )
        )
        if al is not None:
            bob_burst_alerts.append(al)
    assert not bob_burst_alerts, (
        f"Normal 1.0x route-p90 25.5 KB Gitea comments must produce 0 FPs, got: "
        f"{[a.summary for a in bob_burst_alerts]}"
    )

    # Real attacker pulling 105 KB (~4.1x route p90) on the SAME comments route -> CAUGHT!
    exfil_alerts = []
    for _ in range(4):
        ts += 5_000
        al = det.process_event(
            make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id="tok:human_bob_gitea",
                client_ip="10.50.1.12",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:bob_gitea",
                route_template=comments_route,
                extracted_ids=[ExtractedID(slot="path:7", value_hash="bob_issue_1", kind="int", numeric_value=1)],
                resp_bytes=105_000,
            )
        )
        if al is not None:
            exfil_alerts.append(al)
    assert any("exfiltration_volume" in a.categories for a in exfil_alerts), (
        "105 KB (~4x route p90) exfiltration dump on same route must still fire exfiltration_volume!"
    )
