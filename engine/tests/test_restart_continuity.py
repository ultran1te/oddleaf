"""Stage 2A Restart Continuity Tests (oddleaf-priors-v2).

Verifies:
1. Bounded, zero-PII actor maturity & baseline persistence across process restarts
   (is_veteran, is_low_trust, is_learned_cross_tenant_staff, verified_role, tenant_org_hash,
   baseline_events, baseline_mean_resp_bytes, seen/baseline IPs/UAs/headers/TLS, regimes).
2. Bounded Inverted Pyramid campaign & structural prior persistence across restarts.
3. 100% backwards compatibility loading legacy oddleaf-priors-v1 payloads.
4. Single-service restart preserves unrelated services 100% intact.
5. Bounded max_actors cap enforcement.
"""

from __future__ import annotations

import json
from pathlib import Path

from tests.helpers import make_event, make_verified_identity_evidence
from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.identity_trust import CollectorBinding
from oddleaf_engine.schemas import ExtractedID


def test_oddleaf_priors_v2_roundtrip_preserves_actor_maturity_staff_and_pyramid(tmp_path: Path) -> None:
    binding = CollectorBinding(
        collector_id="col-ehr",
        authenticated=True,
        allowed_source_ids=frozenset({"oidc-ehr"}),
        allowed_services=frozenset({"ehr-portal"}),
        allowed_trust_domains=frozenset({"default"}),
    )
    det = BehavioralDetector(
        DetectorConfig(cooldown_ms=15_000),
        default_collector_binding=binding,
    )
    t0 = 1_760_000_000_000

    # 1) Build a veteran actor (>=60 clean baseline events over >=4h) + learned cross-tenant staff
    # First seed victim owned IDs
    for idx in range(10):
        ev_ts = t0 + idx * 1_000
        det.process_event(
            make_event(
                timestamp_ms=ev_ts,
                service="ehr-portal",
                actor_id=f"tok:patient_{idx}",
                actor_type="api_token",
                client_ip=f"10.10.1.{idx + 10}",
                method="GET",
                route_template="/api/v1/charts/{int}",
                extracted_ids=[ExtractedID(slot="path:3", value_hash=f"chart_{idx}", kind="int", numeric_value=idx)],
                status_code=200,
                resp_bytes=2200,
                identity_evidence=make_verified_identity_evidence(
                    service="ehr-portal",
                    collector_id="col-ehr",
                    source_id="oidc-ehr",
                    principal_id=f"p_patient_{idx}",
                    credential_id=f"tok:patient_{idx}",
                    active_tenant=f"org:clinic_{idx}",
                    timestamp_ms=ev_ts,
                ),
            )
        )

    # Veteran staff actor across 5 hours (65 clean events, including 8 cross-tenant detail reads)
    for i in range(65):
        ts = t0 + 100_000 + i * 300_000  # 5m apart -> >5h total span
        is_detail = i < 10
        det.process_event(
            make_event(
                timestamp_ms=ts,
                service="ehr-portal",
                actor_id="tok:vet_support",
                actor_type="api_token",
                client_ip="10.50.1.20",
                user_agent="Mozilla/5.0 Chrome/131.0",
                header_fingerprint="hdr:vet_chrome",
                tls_fingerprint="tls:vet_13",
                method="GET",
                route_template="/api/v1/charts/{int}" if is_detail else "/api/v1/patients",
                extracted_ids=(
                    [ExtractedID(slot="path:3", value_hash=f"chart_{i % 8}", kind="int", numeric_value=i % 8)]
                    if is_detail
                    else []
                ),
                status_code=200,
                resp_bytes=2400,
                identity_evidence=make_verified_identity_evidence(
                    service="ehr-portal",
                    collector_id="col-ehr",
                    source_id="oidc-ehr",
                    principal_id="p_vet_support_01",
                    credential_id="tok:vet_support",
                    roles=["support"],
                    active_tenant="org:hospital_hq",
                    timestamp_ms=ts,
                ),
            )
        )

    now_ms = t0 + 100_000 + 66 * 300_000
    svc_before = det.store.services["ehr-portal"]
    actor_before = svc_before.resolve_actor("tok:vet_support")
    assert actor_before is not None
    assert actor_before.is_veteran(now_ms) is True
    assert actor_before.is_low_trust(now_ms) is False
    # Per-event authority is NEVER cached as sticky ActorState.verified_role / verified_org_hash
    assert actor_before.verified_role is None
    assert actor_before.verified_org_hash is None
    assert actor_before.verified_principal_id == "p_vet_support_01"
    assert actor_before.last_verified_identity_summary["active_tenant"] == "org:hospital_hq"
    assert actor_before.last_verified_identity_summary["roles"] == ["support"]
    assert actor_before.baseline_events >= 60
    assert actor_before.baseline_mean_resp_bytes() > 2000

    # Mark analyst approval on veteran staff and seed an active Inverted Pyramid bucket
    actor_before.analyst_approved_cross_tenant = True
    assert actor_before.is_learned_cross_tenant_staff(now_ms) is True

    pyr = det.pyramids.get("ehr-portal")
    pyr.observe(
        now_ms=now_ms,
        actor_id="tok:sybil_probe_1",
        actor_type="api_token",
        client_ip="198.51.100.10",
        header_fp="hdr:bot_1",
        ua_family="script:python",
        route_template="/api/v1/admin/export",
        cross_hits=(),
        is_low_trust=True,
        is_unseen_route_for_actor=True,
        has_context_shift=False,
        blast_radius=1.4,
        is_4xx=True,
        distinct_actor_subnets_recent=1,
    )
    assert len(pyr.tiers[0]) >= 1

    # 2) Export oddleaf-priors-v2 to JSON file and inspect schema + zero-PII bounds
    priors_path = tmp_path / "priors_v2.json"
    exported = det.export_priors(out_path=priors_path)
    assert exported["schema_version"] == "oddleaf-priors-v2"
    raw_json = priors_path.read_text(encoding="utf-8")
    assert "Authorization" not in raw_json
    assert "Bearer " not in raw_json

    svc_export = exported["services"]["ehr-portal"]  # type: ignore[index]
    assert isinstance(svc_export["actors"], list) and len(svc_export["actors"]) >= 1
    assert isinstance(svc_export["pyramid"], dict) and len(svc_export["pyramid"]["tiers"][0]) >= 1

    # 3) Load into a brand-new BehavioralDetector and assert full continuity
    det_restarted = BehavioralDetector(
        DetectorConfig(cooldown_ms=15_000),
        default_collector_binding=binding,
    )
    load_res = det_restarted.load_priors(priors_path)
    assert load_res["loaded_services"] == 1

    svc_after = det_restarted.store.services["ehr-portal"]
    actor_after = svc_after.resolve_actor("tok:vet_support")
    assert actor_after is not None
    assert actor_after.is_veteran(now_ms + 60_000) is True
    assert actor_after.is_low_trust(now_ms + 60_000) is False
    assert actor_after.is_learned_cross_tenant_staff(now_ms + 60_000) is True
    assert actor_after.verified_role is None
    assert actor_after.verified_org_hash is None
    assert actor_after.verified_principal_id == "p_vet_support_01"
    assert svc_after.principal_to_profile.get(("default", "ehr-portal", "p_vet_support_01")) == actor_after.actor_id
    assert actor_after.baseline_events == actor_before.baseline_events
    assert round(actor_after.baseline_mean_resp_bytes(), 1) == round(
        actor_before.baseline_mean_resp_bytes(), 1
    )
    assert "10.50.1.20" in actor_after.baseline_ips
    assert "10.50.1.0/24" in actor_after.baseline_subnets
    assert "Mozilla/5.0 Chrome/131.0" in actor_after.baseline_uas
    assert "hdr:vet_chrome" in actor_after.baseline_headers
    assert "tls:vet_13" in actor_after.baseline_tls
    assert "sub:vet_support_01" not in svc_after.sub_to_profile

    # Inverted Pyramid state survived restart cleanly
    pyr_after = det_restarted.pyramids.get("ehr-portal")
    assert len(pyr_after.tiers[0]) == len(pyr.tiers[0])
    assert pyr_after.total_clean_events == pyr.total_clean_events

    # Post-restart: veteran actor hitting a single accidental 403 emits ZERO false alarm!
    al_post = det_restarted.process_event(
        make_event(
            timestamp_ms=now_ms + 60_000,
            service="ehr-portal",
            actor_id="tok:vet_support",
            actor_type="api_token",
            client_ip="10.50.1.20",
            user_agent="Mozilla/5.0 Chrome/131.0",
            header_fingerprint="hdr:vet_chrome",
            tls_fingerprint="tls:vet_13",
            method="GET",
            route_template="/api/v1/patients",
            status_code=403,
            resp_bytes=320,
            identity_evidence=make_verified_identity_evidence(
                service="ehr-portal",
                collector_id="col-ehr",
                source_id="oidc-ehr",
                principal_id="p_vet_support_01",
                credential_id="tok:vet_support",
                roles=["support"],
                active_tenant="org:hospital_hq",
                timestamp_ms=now_ms + 60_000,
            ),
        )
    )
    assert al_post is None


def test_load_priors_backwards_compatible_with_legacy_v1_payload() -> None:
    det = BehavioralDetector()
    t0 = 1_760_000_000_000
    for i in range(10):
        det.process_event(
            make_event(
                timestamp_ms=t0 + i * 2_000,
                service="legacy-svc",
                actor_id="tok:u1",
                route_template="/api/items",
                resp_bytes=1500,
            )
        )
    v2 = det.export_priors()
    # Strip all v2-only keys to construct an exact oddleaf-priors-v1 payload
    v1_svc = dict(v2["services"]["legacy-svc"])  # type: ignore[index]
    for v2_key in ("actors", "pyramid", "veteran_tables", "route_first_clean_ms"):
        v1_svc.pop(v2_key, None)
    v1_payload = {
        "schema_version": "oddleaf-priors-v1",
        "engine_version": "0.6.0",
        "exported_at_ms": v2["exported_at_ms"],
        "services": {"legacy-svc": v1_svc},
    }

    det2 = BehavioralDetector()
    res = det2.load_priors(v1_payload)
    assert res["loaded_services"] == 1
    assert "legacy-svc" in det2.store.services
    assert det2.store.services["legacy-svc"].clean_total_events >= 10


def test_single_service_restart_and_bounded_max_actors() -> None:
    det = BehavioralDetector()
    t0 = 1_760_000_000_000

    # Populate two independent services: svc-a (10 distinct actors) and svc-b (3 distinct actors)
    for i in range(10):
        det.process_event(
            make_event(
                timestamp_ms=t0 + i * 1_000,
                service="svc-a",
                actor_id=f"tok:a_{i}",
                client_ip=f"10.10.{i}.10",
                route_template="/api/a",
                resp_bytes=1000,
            )
        )
    for i in range(3):
        det.process_event(
            make_event(
                timestamp_ms=t0 + i * 1_000,
                service="svc-b",
                actor_id=f"tok:b_{i}",
                client_ip=f"10.20.{i}.10",
                route_template="/api/b",
                resp_bytes=2000,
            )
        )

    # Bounded max_actors cap works strictly
    bounded = det.export_service_priors("svc-a", max_actors=4)
    assert len(bounded["services"]["svc-a"]["actors"]) == 4  # type: ignore[index]

    # Add an extra marker on svc-b's actor to verify svc-b is NEVER wiped when svc-a restarts
    b_actor_ref = det.store.services["svc-b"].actors["tok:b_0"]
    res = det.restart_service("svc-a", preserve_priors=True)
    assert res["service"] == "svc-a"
    assert res["preserved_priors"] is True
    assert "svc-b" in res["remaining_services"]
    # svc-b's exact in-memory object is 100% untouched!
    assert det.store.services["svc-b"].actors["tok:b_0"] is b_actor_ref
    # svc-a actors survived restart with their baseline intact!
    assert len(det.store.services["svc-a"].actors) == 10
    assert det.store.services["svc-a"].actors["tok:a_9"].baseline_events >= 1

    # Cold single-service restart wipes svc-a without touching svc-b
    det.restart_service("svc-a", preserve_priors=False)
    assert "svc-a" not in det.store.services
    assert det.store.services["svc-b"].actors["tok:b_0"] is b_actor_ref
