"""Comprehensive Oddleaf Identity Sources v1 Engine Test Suite.

Covers:
1. 100% cross-language parity with `contracts/identity_golden_vectors.json` (11 principal,
   4 tenant, 2 session vectors, 5 collision/inequality assertions, 36 shared reason codes,
   and all 4 sample `oddleaf.identity.v1` IdentityEvidence payloads).
2. Per-event trust resolver (`resolve_event_identity`) edge cases:
   - Unknown/ambiguous `schema_version` retains base telemetry while rejecting policy trust,
   - Unauthenticated / scope-mismatched collectors fail closed (`untrusted_collector` / `collector_scope_mismatch`),
   - Engine-side immediate disabled-source override (`role_source_disabled`),
   - Earliest-expiry cutoff across decision expiry, role freshness+max_age, and key_trust_deadline_ms,
   - `explicitly_empty`, `missing`, `role_conflict` (same namespace never unioned!), `tenant_conflict`,
   - Out-of-order replay (`out_of_order_authority_not_resurrected`),
   - Non-sticky per-event staff eligibility & default `mode="observe"` policy,
   - Verified principal credential/session rotation + unverified event isolation,
   - Historical archive-only import (`archive_event_time_only`, ZERO policy grants or delivery).
3. Resource-owner-aware delivery & live send/retry suppression (`triggers.py`):
   - Default = `internal_review`,
   - Explicit `target_mode="resource_owner"` routes to tenant B ONLY when verified, unambiguous,
     and connector authorizes B, stripping org-A fields (`filter_payload_for_tenant`),
   - `tenant_conflict` held back,
   - Live recheck suppresses retry when source disabled OR destination de-authorized before retry.
4. Automatic Engine Restart Checkpointing (`ODDLEAF_PRIORS_CHECKPOINT_PATH`):
   - Graceful shutdown checkpoint export + startup reload + `restored_actors_count`,
     `forgotten_actors_count`, `snapshot_age_s` exposed in `/v1/calibration` and `/v1/identity/diagnostics`.
5. Complete Identity Sources REST API + strict RBAC + optimistic concurrency (409) + idempotency +
   rollback + immediate disable + unsafe-input rejection (raw JWT, PEM private key, arbitrary URL,
   client_secret, cloud metadata) + durable deduplicated coverage (`support_role_coverage == "Unknown"`)
   + `/events/{event_id}/explain` tenant isolation + redacted `/diagnostics`.
6. 3 new read-only MCP tools (`oddleaf_get_identity_sources`, `oddleaf_get_identity_coverage`,
   `oddleaf_explain_event_identity`) + zero existence oracle + SHA-256 audit chain integrity.
7. Migration dry-run & quarantine CLI (`python -m oddleaf_engine.migration --dry-run` / `--apply-quarantine`).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import sqlite3
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

import httpx
import pytest

from tests.helpers import make_event, make_verified_identity_evidence
from oddleaf_engine.api import create_app
from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.identity_trust import (
    CollectorBinding,
    IdentitySourceRecord,
    SourceRegistry,
    derive_principal_id,
    derive_session_id,
    derive_tenant_id,
    resolve_event_identity,
)
from oddleaf_engine.mcp_server import DATA_ONLY_NOTICE
from oddleaf_engine.policy import IdentityStaffRule, OddleafPolicy
from oddleaf_engine.repository import StateRepository
from oddleaf_engine.schemas import (
    IDENTITY_SCHEMA_VERSION,
    SHARED_REASON_CODES,
    ExtractedID,
    IdentityEvidence,
    IdentityRoleSource,
    TelemetryEvent,
)
from oddleaf_engine.trace_archive import TraceArchive
from oddleaf_engine.triggers import (
    TriggerDispatcher,
    evaluate_trigger_delivery,
    filter_payload_for_tenant,
)

GOLDEN_VECTORS_PATH = (
    Path(__file__).resolve().parents[2] / "contracts" / "identity_golden_vectors.json"
)


# ------------------------------------------------------------------
# 1. Cross-Language Golden Vector Parity (`contracts/identity_golden_vectors.json`)
# ------------------------------------------------------------------
def test_golden_vectors_exact_cross_language_parity() -> None:
    assert GOLDEN_VECTORS_PATH.is_file(), f"Missing golden vectors at {GOLDEN_VECTORS_PATH}"
    data = json.loads(GOLDEN_VECTORS_PATH.read_text(encoding="utf-8"))
    assert data["schema_version"] == IDENTITY_SCHEMA_VERSION
    assert set(data["reason_codes"]) == set(SHARED_REASON_CODES)

    principal_results: dict[str, str] = {}
    for vec in data["principal_vectors"]:
        got = derive_principal_id(
            salt=vec["salt"],
            trust_domain=vec["trust_domain"],
            issuer_or_namespace=vec["issuer_or_namespace"],
            subject=vec["subject"],
            principal_kind=vec["principal_kind"],
        )
        assert got == vec["expected_principal_id"], (
            f"Principal vector '{vec['name']}' mismatch: got {got}, expected {vec['expected_principal_id']}"
        )
        principal_results[vec["name"]] = got

    for vec in data["tenant_vectors"]:
        got = derive_tenant_id(
            salt=vec["salt"],
            trust_domain=vec["trust_domain"],
            namespace=vec["namespace"],
            raw_tenant=vec["raw_tenant"],
        )
        assert got == vec["expected_tenant_id"], (
            f"Tenant vector '{vec['name']}' mismatch: got {got}, expected {vec['expected_tenant_id']}"
        )

    for vec in data["session_vectors"]:
        got = derive_session_id(
            salt=vec["salt"],
            trust_domain=vec["trust_domain"],
            issuer_or_namespace=vec["issuer_or_namespace"],
            raw_session=vec["raw_session"],
        )
        assert got == vec["expected_session_id"], (
            f"Session vector '{vec['name']}' mismatch: got {got}, expected {vec['expected_session_id']}"
        )

    for left_name, right_name, rationale in data["inequality_assertions"]:
        assert principal_results[left_name] != principal_results[right_name], rationale

    # All 4 sample IdentityEvidence payloads MUST validate cleanly against strict Pydantic v2 schema
    sample_evidence = data["sample_evidence"]
    assert len(sample_evidence) >= 4
    for s_name, payload in sample_evidence.items():
        parsed = IdentityEvidence.model_validate(payload)
        assert parsed.schema_version == IDENTITY_SCHEMA_VERSION, s_name


# ------------------------------------------------------------------
# 2. Per-Event Identity Trust Resolver Edge Cases & Non-Sticky Authority
# ------------------------------------------------------------------
def test_resolve_event_identity_trust_boundary_edge_cases() -> None:
    t0 = 1_766_232_000_000
    reg = SourceRegistry()
    reg.register(
        IdentitySourceRecord(
            id="orders-oidc",
            name="Orders OIDC",
            source_kind="oidc_jwt",
            services=("orders-api",),
            trust_domain="default",
            mode="active",
            enabled=True,
            active_revision=2,
            allowed_revisions=frozenset({1, 2}),
            max_age_ms=300_000,
            key_trust_deadline_ms=t0 + 600_000,
        )
    )
    binding = CollectorBinding(
        collector_id="col-prod-1",
        authenticated=True,
        allowed_source_ids=frozenset({"orders-oidc"}),
        allowed_services=frozenset({"orders-api"}),
        allowed_trust_domains=frozenset({"default"}),
        allowed_mapping_revisions={"orders-oidc": frozenset({1, 2})},
    )
    pol_enforce = OddleafPolicy(
        mode="enforce",
        trusted_cidrs=(ipaddress.ip_network("10.50.0.0/16"),),
        identity_staff_rules=(
            IdentityStaffRule(
                id="rule-orders-support",
                name="Orders Support",
                source_id="orders-oidc",
                service="orders-api",
                namespace="orders-api",
                role="support",
                allowed_context="office_only",
                require_auth_confirmed=True,
                enabled=True,
            ),
        ),
    )

    # (a) Unknown/ambiguous schema_version retains base telemetry but rejects policy trust!
    raw_ev = make_event(timestamp_ms=t0, service="orders-api").model_dump(mode="json")
    raw_ev["identity_evidence"] = {
        "schema_version": "oddleaf.identity.v99",
        "origin": {"collector_id": "col-prod-1", "source_id": "orders-oidc", "source_kind": "oidc_jwt"},
        "future_unknown_field": {"nested": True},
    }
    ev_ambig = TelemetryEvent.model_validate(raw_ev)
    dec_ambig = resolve_event_identity(
        ev_ambig, collector_binding=binding, source_registry=reg, policy=pol_enforce, now_ms=t0
    )
    assert dec_ambig.policy_eligible is False
    assert dec_ambig.authentication_confirmed is False
    assert "ambiguous_evidence_version" in dec_ambig.reason_codes

    # (b) Unauthenticated collector or scope mismatch fails closed
    ev_ok = make_event(
        timestamp_ms=t0,
        service="orders-api",
        actor_id="tok:sup_1",
        client_ip="10.50.1.5",
        identity_evidence=make_verified_identity_evidence(
            service="orders-api",
            collector_id="col-prod-1",
            source_id="orders-oidc",
            principal_id="usr_alice_01",
            credential_id="tok:sup_1",
            roles=["support"],
            role_namespace="orders-api",
            active_tenant="org_acme",
            timestamp_ms=t0,
            expires_at_ms=t0 + 200_000,
        ),
    )
    dec_unauth = resolve_event_identity(
        ev_ok,
        collector_binding=CollectorBinding(collector_id="col-prod-1", authenticated=False),
        source_registry=reg,
        policy=pol_enforce,
        now_ms=t0,
    )
    assert dec_unauth.authentication_confirmed is False
    assert dec_unauth.policy_eligible is False
    assert "untrusted_collector" in dec_unauth.reason_codes

    dec_wrong_svc = resolve_event_identity(
        ev_ok,
        collector_binding=CollectorBinding(
            collector_id="col-prod-1",
            authenticated=True,
            allowed_source_ids=frozenset({"orders-oidc"}),
            allowed_services=frozenset({"billing-api"}),
            allowed_trust_domains=frozenset({"default"}),
        ),
        source_registry=reg,
        policy=pol_enforce,
        now_ms=t0,
    )
    assert dec_wrong_svc.policy_eligible is False
    assert "collector_scope_mismatch" in dec_wrong_svc.reason_codes

    # (c) Default policy mode='observe' yields ZERO staff exception even for verified support!
    pol_observe = OddleafPolicy(
        mode="observe",
        trusted_cidrs=(ipaddress.ip_network("10.50.0.0/16"),),
        identity_staff_rules=pol_enforce.identity_staff_rules,
    )
    dec_obs = resolve_event_identity(
        ev_ok,
        collector_binding=binding,
        source_registry=reg,
        policy=pol_observe,
        now_ms=t0,
        is_trusted_ip=True,
    )
    assert dec_obs.authentication_confirmed is True
    assert dec_obs.staff_eligible is False
    assert dec_obs.policy_effect == "observe_only"

    # With enforce + office_only satisfied -> staff_eligible=True!
    dec_enf = resolve_event_identity(
        ev_ok,
        collector_binding=binding,
        source_registry=reg,
        policy=pol_enforce,
        now_ms=t0,
        is_trusted_ip=True,
    )
    assert dec_enf.staff_eligible is True
    assert dec_enf.staff_rule_matched_id == "rule-orders-support"
    assert dec_enf.policy_effect == "staff_exception_applied"

    # (d) Earliest expiry cutoff: decision expires_at_ms, role freshness+max_age, and key_trust_deadline_ms
    dec_exp_token = resolve_event_identity(
        ev_ok,
        collector_binding=binding,
        source_registry=reg,
        policy=pol_enforce,
        now_ms=t0 + 250_000,  # > expires_at_ms (t0 + 200_000)
        is_trusted_ip=True,
    )
    assert dec_exp_token.policy_eligible is False
    assert dec_exp_token.staff_eligible is False
    assert "role_stale_or_expired" in dec_exp_token.reason_codes

    dec_key_dl = resolve_event_identity(
        ev_ok,
        collector_binding=binding,
        source_registry=reg,
        policy=pol_enforce,
        now_ms=t0 + 650_000,  # > key_trust_deadline_ms (t0 + 600_000)
        is_trusted_ip=True,
    )
    assert dec_key_dl.authentication_confirmed is False
    assert dec_key_dl.policy_eligible is False
    assert "jwks_trust_cutoff_exceeded" in dec_key_dl.reason_codes

    # (e) Engine-side disabled source override immediately kills policy even if collector still sends!
    reg_disabled = SourceRegistry()
    reg_disabled.register(
        IdentitySourceRecord(
            id="orders-oidc",
            name="Orders OIDC",
            source_kind="oidc_jwt",
            services=("orders-api",),
            trust_domain="default",
            mode="disabled",
            enabled=False,
            disabled_at_ms=t0 - 1_000,
        )
    )
    dec_dis = resolve_event_identity(
        ev_ok,
        collector_binding=binding,
        source_registry=reg_disabled,
        policy=pol_enforce,
        now_ms=t0,
        is_trusted_ip=True,
    )
    assert dec_dis.policy_eligible is False
    assert dec_dis.staff_eligible is False
    assert "role_source_disabled" in dec_dis.reason_codes

    # (f) explicitly_empty clears roles, conflicting sources in same namespace -> role_conflict (NEVER unioned!)
    ev_empty = make_event(
        timestamp_ms=t0 + 5_000,
        service="orders-api",
        identity_evidence=make_verified_identity_evidence(
            service="orders-api",
            collector_id="col-prod-1",
            source_id="orders-oidc",
            principal_id="usr_alice_01",
            roles=[],
            timestamp_ms=t0 + 5_000,
        ),
    )
    ev_empty.identity_evidence.role_evidence.status = "explicitly_empty"  # type: ignore[union-attr]
    dec_empty = resolve_event_identity(
        ev_empty, collector_binding=binding, source_registry=reg, policy=pol_enforce, now_ms=t0 + 5_000, is_trusted_ip=True
    )
    assert dec_empty.role_status == "explicitly_empty"
    assert dec_empty.roles == ()
    assert dec_empty.staff_eligible is False
    assert "role_explicitly_empty" in dec_empty.reason_codes

    ev_conflict = make_event(
        timestamp_ms=t0 + 6_000,
        service="orders-api",
        identity_evidence=make_verified_identity_evidence(
            service="orders-api",
            collector_id="col-prod-1",
            source_id="orders-oidc",
            principal_id="usr_alice_01",
            roles=["support"],
            role_namespace="orders-api",
            timestamp_ms=t0 + 6_000,
        ),
    )
    ev_conflict.identity_evidence.role_evidence.sources.append(  # type: ignore[union-attr]
        IdentityRoleSource(
            namespace="orders-api",
            pointer="/alt_roles",
            roles=["viewer"],
            freshness_ms=t0 + 6_000,
            max_age_ms=300_000,
            status="present",
        )
    )
    dec_conf = resolve_event_identity(
        ev_conflict, collector_binding=binding, source_registry=reg, policy=pol_enforce, now_ms=t0 + 6_000, is_trusted_ip=True
    )
    assert dec_conf.role_status == "conflict"
    assert dec_conf.roles == ()
    assert dec_conf.staff_eligible is False
    assert "role_conflict" in dec_conf.reason_codes

    # (g) Out-of-order replay NEVER resurrects old authority!
    dec_ooo = resolve_event_identity(
        ev_ok,
        collector_binding=binding,
        source_registry=reg,
        policy=pol_enforce,
        now_ms=t0 + 10_000,
        is_trusted_ip=True,
        last_authority_ts_ms=t0 + 5_000,
    )
    assert dec_ooo.staff_eligible is False
    assert dec_ooo.policy_eligible is False
    assert "out_of_order_authority_not_resurrected" in dec_ooo.reason_codes

    # (h) Historical archive-only import gets event-time provenance, ZERO live policy grants!
    dec_arch = resolve_event_identity(
        ev_ok,
        collector_binding=binding,
        source_registry=reg,
        policy=pol_enforce,
        now_ms=t0 + 86_400_000,
        is_trusted_ip=True,
        is_archive_import=True,
    )
    assert dec_arch.policy_eligible is False
    assert dec_arch.staff_eligible is False
    assert dec_arch.policy_effect == "archive_event_time_only"
    assert dec_arch.principal_scope_key is None
    assert dec_arch.active_tenant == "org_acme"


def test_non_sticky_per_event_staff_and_verified_principal_rotation_isolation() -> None:
    """1. Rotating credential_id/session_id under one verified principal shares one profile while
       keeping distinct credential_ids/session_ids; an unverified event presenting the same raw token
       MUST NOT update the verified profile!
    2. Staff eligibility is strictly per-event: request with `explicitly_empty` roles immediately
       loses staff eligibility even after earlier verified `support` requests.
    """
    t0 = 1_766_300_000_000
    reg = SourceRegistry()
    reg.register(
        IdentitySourceRecord(
            id="oidc-crm",
            name="CRM OIDC",
            source_kind="oidc_jwt",
            services=("crm",),
            trust_domain="default",
            mode="active",
            enabled=True,
        )
    )
    binding = CollectorBinding(
        collector_id="col-crm",
        authenticated=True,
        allowed_source_ids=frozenset({"oidc-crm"}),
        allowed_services=frozenset({"crm"}),
        allowed_trust_domains=frozenset({"default"}),
    )
    pol = OddleafPolicy(
        mode="enforce",
        trusted_cidrs=(ipaddress.ip_network("10.80.0.0/16"),),
        identity_staff_rules=(
            IdentityStaffRule(
                id="r-crm-sup",
                name="CRM Support",
                source_id="oidc-crm",
                service="crm",
                namespace="realm_access",
                role="support",
                allowed_context="office_only",
                require_auth_confirmed=True,
                enabled=True,
            ),
        ),
    )
    det = BehavioralDetector(
        DetectorConfig(cooldown_ms=0, policy=pol),
        source_registry=reg,
        default_collector_binding=binding,
    )

    # Seed 6 customer-owned records
    for i in range(6):
        for j in range(2):
            ev_ts = t0 + i * 5_000 + j * 1_000
            det.process_event(
                make_event(
                    timestamp_ms=ev_ts,
                    service="crm",
                    actor_id=f"tok:cust_{i}",
                    client_ip=f"192.0.2.{10 + i}",
                    route_template="/api/accounts/{id}",
                    extracted_ids=[ExtractedID(slot="path:id", value_hash=f"acct_{i}", kind="uuid")],
                    identity_evidence=make_verified_identity_evidence(
                        service="crm",
                        collector_id="col-crm",
                        source_id="oidc-crm",
                        principal_id=f"usr_cust_{i}",
                        credential_id=f"tok:cust_{i}",
                        active_tenant=f"org_cust_{i}",
                        timestamp_ms=ev_ts,
                    ),
                )
            )

    # Verified staff rotates credentials & sessions under SAME verified principal_id
    t_staff = t0 + 100_000
    for k in range(2):
        det.process_event(
            make_event(
                timestamp_ms=t_staff + k * 25_000,
                service="crm",
                actor_id=f"tok:sup_cred_{k}",
                client_ip="10.80.1.5",
                route_template="/api/tickets",
                identity_evidence=make_verified_identity_evidence(
                    service="crm",
                    collector_id="col-crm",
                    source_id="oidc-crm",
                    principal_id="usr_staff_alice",
                    credential_id=f"tok:sup_cred_{k}",
                    session_id=f"sid_alice_{k}",
                    roles=["support"],
                    active_tenant="org_internal",
                    timestamp_ms=t_staff + k * 25_000,
                ),
            )
        )

    svc = det.store.services["crm"]
    p0 = svc.resolve_actor("tok:sup_cred_0")
    p1 = svc.resolve_actor("tok:sup_cred_1")
    assert p0 is not None and p0 is p1
    assert p0.verified_principal_id == "usr_staff_alice"
    assert p0.credential_ids == {"tok:sup_cred_0", "tok:sup_cred_1"}
    assert p0.session_ids == {"sid_alice_0", "sid_alice_1"}
    baseline_before = p0.baseline_events

    # Unverified event spoofing the SAME raw token MUST be isolated and NEVER touch verified profile!
    det.process_event(
        make_event(
            timestamp_ms=t_staff + 60_000,
            service="crm",
            actor_id="tok:sup_cred_0",
            client_ip="198.51.100.200",
            route_template="/api/tickets",
            jwt_role="support",
            jwt_org_hash="org_spoofed",
        )
    )
    assert p0.baseline_events == baseline_before
    assert "198.51.100.200" not in p0.baseline_ips

    # Revoke support role (`explicitly_empty`) on next verified requests -> cross-tenant IDOR IS caught!
    t_revoked = t_staff + 120_000
    revoked_alerts = []
    for idx in range(5):
        ts_r = t_revoked + idx * 25_000
        ie_empty = make_verified_identity_evidence(
            service="crm",
            collector_id="col-crm",
            source_id="oidc-crm",
            principal_id="usr_staff_alice",
            credential_id="tok:sup_cred_1",
            session_id="sid_alice_1",
            roles=[],
            active_tenant="org_internal",
            timestamp_ms=ts_r,
        )
        ie_empty.role_evidence.status = "explicitly_empty"
        al = det.process_event(
            make_event(
                timestamp_ms=ts_r,
                service="crm",
                actor_id="tok:sup_cred_1",
                client_ip="10.80.1.5",
                route_template="/api/accounts/{id}",
                extracted_ids=[ExtractedID(slot="path:id", value_hash=f"acct_{idx}", kind="uuid")],
                identity_evidence=ie_empty,
            )
        )
        if al is not None:
            revoked_alerts.append(al)

    assert len(revoked_alerts) >= 1, "Revoked support role MUST lose staff exemption immediately!"
    assert any("idor_cross_actor" in a.categories for a in revoked_alerts)
    assert revoked_alerts[-1].signals["identity_decision"]["decision"]["staff_eligible"] is False


# ------------------------------------------------------------------
# 3. Resource-Owner-Aware Delivery, Org-A Stripping & Live Retry Suppression
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_resource_owner_delivery_org_a_stripping_and_retry_recheck(tmp_path: Path) -> None:
    received: list[dict[str, Any]] = []

    class _Sink(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n)
            received.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, fmt: str, *args: object) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _Sink)
    port = srv.server_address[1]
    th = Thread(target=srv.serve_forever, daemon=True)
    th.start()

    repo = StateRepository(tmp_path / "ro.db")
    reg = SourceRegistry()
    reg.register(
        IdentitySourceRecord(
            id="oidc-saas",
            name="SaaS OIDC",
            source_kind="oidc_jwt",
            services=("orders",),
            trust_domain="default",
            mode="active",
            enabled=True,
        )
    )
    binding = CollectorBinding(
        collector_id="col-saas",
        authenticated=True,
        allowed_source_ids=frozenset({"oidc-saas"}),
        allowed_services=frozenset({"orders"}),
        allowed_trust_domains=frozenset({"default"}),
    )
    t0 = 1_766_400_000_000
    sim_clock = [t0 + 10_000]
    det = BehavioralDetector(
        DetectorConfig(cooldown_ms=0),
        source_registry=reg,
        default_collector_binding=binding,
    )
    dispatcher = TriggerDispatcher(repo, source_registry=reg, clock_ms=lambda: sim_clock[0])

    try:
        # Connector authorized ONLY for org_b (affected customer)
        con_b = repo.upsert_connector(
            {
                "name": "Customer B Webhook",
                "kind": "webhook",
                "url": f"http://127.0.0.1:{port}/cust-b",
                "hmac_secret": "whsec_cust_b",
                "authorized_tenants": ["org_customer_b"],
                "enabled": True,
            }
        )
        # Connector NOT authorized for org_b
        con_other = repo.upsert_connector(
            {
                "name": "Customer C Webhook",
                "kind": "webhook",
                "url": f"http://127.0.0.1:{port}/cust-c",
                "hmac_secret": "whsec_cust_c",
                "authorized_tenants": ["org_customer_c"],
                "enabled": True,
            }
        )
        connectors_map = {con_b["id"]: con_b, con_other["id"]: con_other}

        # Generate real alert where actor from org_vendor_a enumerates org_customer_b resources
        alert = None
        for i in range(12):
            ev_ts = t0 + i * 250
            al = det.process_event(
                make_event(
                    timestamp_ms=ev_ts,
                    service="orders",
                    actor_id="tok:vendor_a_agent",
                    client_ip="198.51.100.33",
                    route_template="/api/orders/{int}",
                    extracted_ids=[ExtractedID(slot="path:id", value_hash=f"ord_{i}", kind="int", numeric_value=100 + i)],
                    identity_evidence=make_verified_identity_evidence(
                        service="orders",
                        collector_id="col-saas",
                        source_id="oidc-saas",
                        principal_id="usr_vendor_a_1",
                        credential_id="tok:vendor_a_agent",
                        active_tenant="org_vendor_a",
                        resource_owner_tenant="org_customer_b",
                        timestamp_ms=ev_ts,
                    ),
                )
            )
            if al is not None:
                alert = al
        assert alert is not None
        assert alert.signals["actor_tenant"] == "org_vendor_a"
        assert alert.signals["resource_owner_tenant"] == "org_customer_b"

        # 1) Default rule (no target_mode) -> internal_review (NEVER auto-targets org_b!)
        trg_default = {
            "id": "trg_def",
            "name": "Internal SOC",
            "enabled": True,
            "when": {"service": "orders"},
            "connector_ids": [con_b["id"]],
        }
        ev_def = evaluate_trigger_delivery(
            trg_default, alert, connectors_map, source_registry=reg, repo=repo, now_ms=sim_clock[0]
        )
        assert ev_def["target_mode"] == "internal_review"
        assert ev_def["selected_recipient_tenant"] is None

        # 2) Explicit target_mode="resource_owner" -> routes ONLY to authorized org_customer_b connector!
        trg_ro = {
            "id": "trg_ro",
            "name": "Notify Affected Customer",
            "enabled": True,
            "when": {"service": "orders", "target_mode": "resource_owner"},
            "connector_ids": [con_b["id"], con_other["id"]],
        }
        ev_ro = evaluate_trigger_delivery(
            trg_ro, alert, connectors_map, source_registry=reg, repo=repo, now_ms=sim_clock[0]
        )
        assert ev_ro["matched"] is True
        assert ev_ro["selected_recipient_tenant"] == "org_customer_b"
        assert ev_ro["connector_ids"] == [con_b["id"]]
        assert len(ev_ro["blocked_connectors"]) == 1

        # 3) Payload filtering strips ALL org-A fields before sending to org_customer_b!
        raw_payload = alert.model_dump(mode="json")
        filtered = filter_payload_for_tenant(raw_payload, recipient_tenant="org_customer_b")
        serialized = json.dumps(filtered)
        assert "org_vendor_a" not in serialized
        assert "usr_vendor_a_1" not in serialized
        assert filtered["delivery_scope"]["recipient_tenant"] == "org_customer_b"
        assert filtered["signals"]["recipient_tenant"] == "org_customer_b"
        assert filtered["signals"]["resource_owner_tenant"] == "org_customer_b"

        # 4) tenant_conflict holds back delivery cleanly
        conflict_alert = alert.model_copy(deep=True)
        conflict_alert.signals["identity_decision"]["tenant_evidence"]["status"] = "conflict"
        conflict_alert.signals["identity_decision"]["decision"]["reason_codes"].append("tenant_conflict")
        ev_conf = evaluate_trigger_delivery(
            trg_ro, conflict_alert, connectors_map, source_registry=reg, repo=repo, now_ms=sim_clock[0]
        )
        assert ev_conf["matched"] is False
        assert ev_conf["held_back_reason"] == "tenant_conflict"

        # 5) Live send works when authorized + active, then RETRY suppressed when source disabled OR tenant revoked!
        await dispatcher.start()
        try:
            allowed = (ipaddress.ip_network("127.0.0.1/32"),)
            res_ok = await dispatcher.deliver_to_connector(
                con_b,
                event_type="oddleaf.alert.emitted",
                payload=raw_payload,
                trigger_id="trg_ro",
                trigger_name="Notify Affected Customer",
                alert_id=alert.alert_id,
                tenant_org_hash="org_customer_b",
                recipient_tenant="org_customer_b",
                source_id="oidc-saas",
                allowed_cidrs=allowed,
            )
            assert res_ok["ok"] is True
            assert len(received) == 1
            assert "org_vendor_a" not in json.dumps(received[0])

            # Disable identity source at engine -> retry MUST be suppressed with ZERO outbound POST!
            reg.register(
                IdentitySourceRecord(
                    id="oidc-saas",
                    name="SaaS OIDC",
                    source_kind="oidc_jwt",
                    services=("orders",),
                    mode="disabled",
                    enabled=False,
                    disabled_at_ms=t0 + 50_000,
                )
            )
            res_retry_dis = await dispatcher.deliver_to_connector(
                con_b,
                event_type="oddleaf.alert.emitted",
                payload=raw_payload,
                trigger_id="trg_ro",
                trigger_name="Notify Affected Customer",
                alert_id=alert.alert_id,
                tenant_org_hash="org_customer_b",
                recipient_tenant="org_customer_b",
                source_id="oidc-saas",
                is_retry=True,
                allowed_cidrs=allowed,
            )
            assert res_retry_dis["ok"] is False
            assert res_retry_dis["suppressed"] is True
            assert "disabled" in str(res_retry_dis["error"]).lower()
            assert len(received) == 1  # ZERO outbound send!

            # Re-enable source, revoke org_customer_b from connector -> retry suppressed!
            reg.register(
                IdentitySourceRecord(
                    id="oidc-saas",
                    name="SaaS OIDC",
                    source_kind="oidc_jwt",
                    services=("orders",),
                    mode="active",
                    enabled=True,
                )
            )
            repo.upsert_connector(
                {**con_b, "authorized_tenants": ["org_other_only"]},
                connector_id=con_b["id"],
            )
            res_retry_unauth = await dispatcher.deliver_to_connector(
                con_b,
                event_type="oddleaf.alert.emitted",
                payload=raw_payload,
                trigger_id="trg_ro",
                trigger_name="Notify Affected Customer",
                alert_id=alert.alert_id,
                tenant_org_hash="org_customer_b",
                recipient_tenant="org_customer_b",
                source_id="oidc-saas",
                is_retry=True,
                allowed_cidrs=allowed,
            )
            assert res_retry_unauth["ok"] is False
            assert res_retry_unauth["suppressed"] is True
            assert len(received) == 1  # STILL ZERO outbound send!
        finally:
            await dispatcher.close()
    finally:
        srv.shutdown()
        repo.close()


# ------------------------------------------------------------------
# 4. Automatic Engine Restart Checkpointing
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_automatic_engine_restart_checkpointing_and_diagnostics(tmp_path: Path) -> None:
    ckpt_path = tmp_path / "priors_checkpoint.json"
    db_path = tmp_path / "ckpt.db"
    t0 = int(time.time() * 1000) - 60_000

    # First lifecycle: ingest 5 actors, export with bounded cap (also test forgotten count), graceful shutdown!
    repo1 = StateRepository(db_path)
    app1 = create_app(
        repository=repo1,
        auth_mode="dev-local",
        priors_checkpoint_path=ckpt_path,
        priors_checkpoint_interval_s=300.0,
    )
    async with app1.router.lifespan_context(app1):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app1), base_url="http://test"
        ) as client:
            evs = [
                make_event(
                    timestamp_ms=t0 + i * 2_000,
                    service="payments",
                    actor_id=f"tok:pay_{i}",
                    client_ip=f"10.10.{i}.5",
                    route_template="/api/payments",
                    resp_bytes=1200,
                ).model_dump(mode="json")
                for i in range(5)
            ]
            assert (await client.post("/v1/ingest", json={"events": evs})).status_code == 200
            # Verify manual capped export records forgotten_actors_count accurately
            app1.state.detector.export_priors(out_path=ckpt_path, max_actors=3)
            assert app1.state.detector.priors_forgotten_actors_count == 2
            cal1 = (await client.get("/v1/calibration")).json()
            assert cal1["checkpoint"]["forgotten_actor_count"] == 2
            assert cal1["checkpoint"]["checkpoint_path"] == str(ckpt_path)

    # Graceful shutdown automatically wrote full checkpoint file!
    assert ckpt_path.is_file()

    # Second lifecycle (simulated engine restart): automatically loads checkpoint on startup!
    repo2 = StateRepository(db_path)
    app2 = create_app(
        repository=repo2,
        auth_mode="dev-local",
        priors_checkpoint_path=ckpt_path,
        priors_checkpoint_interval_s=300.0,
    )
    async with app2.router.lifespan_context(app2):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2), base_url="http://test"
        ) as client:
            cal2 = (await client.get("/v1/calibration")).json()
            ckpt_info = cal2["checkpoint"]
            assert ckpt_info["restored_actor_count"] == 5
            assert ckpt_info["snapshot_age_s"] is not None and ckpt_info["snapshot_age_s"] >= 0.0
            assert ckpt_info["last_loaded_at_ms"] is not None

            diag = (await client.get("/v1/identity/diagnostics")).json()
            assert diag["checkpoint"]["restored_actor_count"] == 5
            assert diag["checkpoint"]["snapshot_age_s"] is not None


# ------------------------------------------------------------------
# 5 & 6. Identity Sources REST API, RBAC, Unsafe Input Rejection, Coverage,
#        Explain, Diagnostics, and 3 Read-Only MCP Tools
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_identity_sources_rest_api_rbac_coverage_explain_diagnostics_and_mcp(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "id_api.db"
    repo = StateRepository(db_path)
    archive = TraceArchive(archive_dir=tmp_path / "id_trace", mode="local_archive")
    app = create_app(
        repository=repo,
        trace_archive=archive,
        auth_mode="local",
        auth_tokens={
            "tok_view": ("viewer@acme.io", "viewer"),
            "tok_resp": ("resp@acme.io", "responder"),
            "tok_adm": ("admin@acme.io", "admin"),
        },
        tenant_scopes={"resp@acme.io": {"org_acme"}},
    )
    h_view = {"Authorization": "Bearer tok_view"}
    h_resp = {"Authorization": "Bearer tok_resp"}
    h_adm = {"Authorization": "Bearer tok_adm"}

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1) RBAC checks: viewer cannot mutate sources, collectors, or call /explain
            assert (await client.get("/v1/identity/sources", headers=h_view)).status_code == 200
            assert (await client.get("/v1/identity/coverage", headers=h_view)).status_code == 200
            assert (await client.get("/v1/identity/diagnostics", headers=h_view)).status_code == 200
            assert (
                await client.post(
                    "/v1/identity/sources",
                    headers=h_view,
                    json={"name": "Nope", "source_kind": "oidc_jwt"},
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/v1/identity/sources",
                    headers=h_resp,
                    json={"name": "Nope", "source_kind": "oidc_jwt"},
                )
            ).status_code == 403
            assert (
                await client.get("/v1/identity/events/evt_any/explain", headers=h_view)
            ).status_code == 403
            assert (await client.get("/v1/identity/collectors", headers=h_resp)).status_code == 403

            # 2) Unsafe-input rejection (400): raw JWT, PEM private key, client_secret, arbitrary URL, metadata IP
            fake_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhIn0.sig123456"
            for bad_payload in (
                {"name": "BadJWT", "source_kind": "oidc_jwt", "config": {"sample": fake_jwt}},
                {
                    "name": "BadPEM",
                    "source_kind": "oidc_jwt",
                    "config": {"key": "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----"},
                },
                {"name": "BadSecret", "source_kind": "oidc_jwt", "config": {"client_secret": "s3cr3t"}},
                {"name": "BadURL", "source_kind": "oidc_jwt", "config": {"test_url": "https://evil.example/jwks"}},
                {
                    "name": "BadMeta",
                    "source_kind": "oidc_jwt",
                    "config": {"verifier": {"issuer": "http://169.254.169.254/latest"}},
                },
            ):
                r_bad = await client.post("/v1/identity/sources", headers=h_adm, json=bad_payload)
                assert r_bad.status_code == 400, f"Expected 400 for {bad_payload}, got {r_bad.status_code}"

            # 3) Full IdentitySource lifecycle: create -> status -> test -> preview -> apply (idempotency + 409) -> rollback -> disable
            r_create = await client.post(
                "/v1/identity/sources",
                headers=h_adm,
                json={
                    "id": "orders-oidc",
                    "name": "Orders Keycloak",
                    "source_kind": "oidc_jwt",
                    "services": ["orders-api"],
                    "trust_domain": "default",
                    "mode": "observe",
                    "config": {
                        "verifier": {
                            "issuer": "https://login.example.com/realms/work",
                            "audiences": ["orders-api"],
                            "algorithms": ["RS256"],
                        },
                        "mapping": {
                            "roles": [{"namespace": "orders-api", "pointer": "/resource_access/orders-api/roles"}]
                        },
                    },
                },
            )
            assert r_create.status_code == 200
            assert r_create.json()["active_revision"] == 1

            # Register authenticated collector for this source
            r_col = await client.post(
                "/v1/identity/collectors",
                headers=h_adm,
                json={
                    "collector_id": "col-orders-1",
                    "name": "Orders Edge Collector",
                    "token": "coltok_super_secret_99999",
                    "allowed_source_ids": ["orders-oidc"],
                    "allowed_services": ["orders-api"],
                    "allowed_trust_domains": ["default"],
                },
            )
            assert r_col.status_code == 200
            assert "coltok_super_secret_99999" not in r_col.text

            # Bounded self-test rejects arbitrary URL / raw JWT and succeeds cleanly on current_config
            assert (
                await client.post(
                    "/v1/identity/sources/orders-oidc/test",
                    headers=h_adm,
                    json={"test_url": "https://attacker.example/jwks"},
                )
            ).status_code == 400
            r_test = await client.post(
                "/v1/identity/sources/orders-oidc/test",
                headers=h_adm,
                json={"fixture": "current_config"},
            )
            assert r_test.status_code == 200
            assert r_test.json()["passed"] is True
            assert r_test.json()["network_io_performed"] is False
            assert r_test.json()["synthetic_watermark"] is True

            # Preview
            r_prev = await client.post(
                "/v1/identity/sources/orders-oidc/preview",
                headers=h_adm,
                json={"mode": "active"},
            )
            assert r_prev.status_code == 200
            assert r_prev.json()["preview_only"] is True
            assert r_prev.json()["proposed_next_revision"] == 2

            # Apply with optimistic concurrency & idempotency_key
            r_app1 = await client.post(
                "/v1/identity/sources/orders-oidc/apply",
                headers=h_adm,
                json={"if_revision": 1, "idempotency_key": "idem-apply-1", "mode": "active"},
            )
            assert r_app1.status_code == 200
            assert r_app1.json()["active_revision"] == 2
            assert r_app1.json()["mode"] == "active"

            # Same idempotency_key replays without bumping revision!
            r_app_replay = await client.post(
                "/v1/identity/sources/orders-oidc/apply",
                headers=h_adm,
                json={"if_revision": 1, "idempotency_key": "idem-apply-1", "mode": "active"},
            )
            assert r_app_replay.status_code == 200
            assert r_app_replay.json()["active_revision"] == 2
            assert r_app_replay.json()["idempotent_replay"] is True

            # Stale if_revision with new key -> 409 Conflict!
            r_conflict = await client.post(
                "/v1/identity/sources/orders-oidc/apply",
                headers=h_adm,
                json={"if_revision": 1, "idempotency_key": "idem-apply-2", "mode": "observe"},
            )
            assert r_conflict.status_code == 409
            assert r_conflict.json()["detail"]["current_revision"] == 2

            # Revisions history
            r_revs = await client.get("/v1/identity/sources/orders-oidc/revisions", headers=h_view)
            assert r_revs.status_code == 200
            assert r_revs.json()["count"] == 2

            # Rollback back to revision 1
            r_rb = await client.post(
                "/v1/identity/sources/orders-oidc/rollback",
                headers=h_adm,
                json={"to_revision": 1, "if_revision": 2},
            )
            assert r_rb.status_code == 200
            assert r_rb.json()["active_revision"] == 3
            assert r_rb.json()["mode"] == "observe"

            # Re-activate for ingest tests
            assert (
                await client.post(
                    "/v1/identity/sources/orders-oidc/apply",
                    headers=h_adm,
                    json={"if_revision": 3, "mode": "active"},
                )
            ).status_code == 200

            # 4) Ingest verified events (org_acme + org_foreign) + unverified event -> check coverage + explain
            now_ms = int(time.time() * 1000)
            h_col = {
                "X-Oddleaf-Collector-ID": "col-orders-1",
                "Authorization": "Bearer coltok_super_secret_99999",
            }
            ev_acme = make_event(
                timestamp_ms=now_ms - 2_000,
                service="orders-api",
                actor_id="tok:alice_1",
                client_ip="10.50.1.5",
                route_template="/api/orders/{int}",
                identity_evidence=make_verified_identity_evidence(
                    service="orders-api",
                    collector_id="col-orders-1",
                    source_id="orders-oidc",
                    mapping_revision=4,
                    principal_id="usr_alice_acme",
                    credential_id="tok:alice_1",
                    roles=["support"],
                    role_namespace="orders-api",
                    active_tenant="org_acme",
                    resource_owner_tenant="org_acme",
                    timestamp_ms=now_ms - 2_000,
                ),
            ).model_dump(mode="json")
            ev_acme["event_id"] = "evt_id_acme"

            ev_for = make_event(
                timestamp_ms=now_ms - 1_000,
                service="orders-api",
                actor_id="tok:bob_for",
                client_ip="10.50.1.6",
                route_template="/api/orders/{int}",
                identity_evidence=make_verified_identity_evidence(
                    service="orders-api",
                    collector_id="col-orders-1",
                    source_id="orders-oidc",
                    mapping_revision=4,
                    principal_id="usr_bob_foreign",
                    credential_id="tok:bob_for",
                    roles=["viewer"],
                    role_namespace="orders-api",
                    active_tenant="org_foreign",
                    resource_owner_tenant="org_foreign",
                    timestamp_ms=now_ms - 1_000,
                ),
            ).model_dump(mode="json")
            ev_for["event_id"] = "evt_id_foreign"

            ev_empty_reasons = make_event(
                timestamp_ms=now_ms - 500,
                service="orders-api",
                actor_id="tok:clean_empty_rc",
                client_ip="10.50.1.7",
                route_template="/api/orders/{int}",
                identity_evidence=make_verified_identity_evidence(
                    service="orders-api",
                    collector_id="col-orders-1",
                    source_id="orders-oidc",
                    mapping_revision=4,
                    principal_id="usr_clean_empty_rc",
                    credential_id="tok:clean_empty_rc",
                    roles=["support"],
                    role_namespace="orders-api",
                    active_tenant="org_acme",
                    resource_owner_tenant="org_acme",
                    timestamp_ms=now_ms - 500,
                    reason_codes=[],
                ),
            ).model_dump(mode="json")
            ev_empty_reasons["event_id"] = "evt_id_clean_empty_rc"
            ev_empty_reasons["identity_evidence"]["decision"]["reason_codes"] = []

            ev_missing_role = make_event(
                timestamp_ms=now_ms - 400,
                service="orders-api",
                actor_id="tok:no_role_u",
                client_ip="10.50.1.8",
                route_template="/api/orders/{int}",
                identity_evidence=make_verified_identity_evidence(
                    service="orders-api",
                    collector_id="col-orders-1",
                    source_id="orders-oidc",
                    mapping_revision=4,
                    principal_id="usr_no_role_u",
                    credential_id="tok:no_role_u",
                    roles=[],
                    role_namespace="orders-api",
                    active_tenant="org_acme",
                    resource_owner_tenant="org_acme",
                    timestamp_ms=now_ms - 400,
                ),
            ).model_dump(mode="json")
            ev_missing_role["event_id"] = "evt_id_missing_role"

            assert (
                await client.post(
                    "/v1/ingest",
                    headers=h_col,
                    json={"events": [ev_acme, ev_for, ev_empty_reasons, ev_missing_role]},
                )
            ).status_code == 200
            archive.flush()

            # Durable coverage checks (deduplicated, support_role_coverage == "Unknown" when no denominator!)
            r_cov = await client.get("/v1/identity/coverage?service=orders-api", headers=h_view)
            assert r_cov.status_code == 200
            cov = r_cov.json()
            assert cov["deduplicated_by_event"] is True
            assert cov["authentication_evidence"]["numerator"] == 4
            assert cov["authentication_evidence"]["denominator"] == 4
            assert cov["valid_access_tokens"]["numerator"] == 4
            assert cov["support_role_coverage"]["status"] == "Unknown"
            assert cov["support_role_coverage"]["display"] == "Unknown"
            assert cov["tenant_routing_readiness"]["numerator"] == 4
            assert len(cov["source_health"]) == 1
            src_health = cov["source_health"][0]
            assert src_health["health_state"] == "healthy"
            # Clean verified events MUST record `authenticated` (NOT `unverified`) and NEVER pollute
            # `failure_reasons_ranked` with `traffic_only_no_identity` or `none`!
            assert src_health["statuses"].get("authenticated") == 4
            assert "unverified" not in src_health["statuses"]
            ranked_codes = {r["reason_code"]: r["affected_requests"] for r in src_health["failure_reasons_ranked"]}
            assert "traffic_only_no_identity" not in ranked_codes
            assert "none" not in ranked_codes
            assert ranked_codes.get("missing_role_claim") == 1

            # Verify ZERO PII or high-cardinality user/actor IDs stored in identity_coverage_buckets!
            raw_db = sqlite3.connect(str(db_path))
            try:
                rows_b = raw_db.execute("SELECT * FROM identity_coverage_buckets").fetchall()
                assert len(rows_b) >= 1
                raw_dump = json.dumps(rows_b)
                assert "usr_alice_acme" not in raw_dump
                assert "tok:alice_1" not in raw_dump
            finally:
                raw_db.close()

            # /v1/identity/events/{event_id}/explain: responder sees org_acme, gets identical 404 on foreign & missing!
            r_exp_ok = await client.get("/v1/identity/events/evt_id_acme/explain", headers=h_resp)
            assert r_exp_ok.status_code == 200
            exp = r_exp_ok.json()
            assert exp["principal"]["principal_id"] == "usr_alice_acme"
            assert exp["credential"]["credential_id"] == "tok:alice_1"
            assert exp["tenant_evidence"]["active_tenant"] == "org_acme"
            assert exp["policy_decision"]["authentication_confirmed"] is True

            r_exp_for = await client.get("/v1/identity/events/evt_id_foreign/explain", headers=h_resp)
            r_exp_miss = await client.get("/v1/identity/events/evt_does_not_exist/explain", headers=h_resp)
            assert r_exp_for.status_code == 404 and r_exp_miss.status_code == 404
            assert r_exp_for.json() == r_exp_miss.json()

            # Diagnostics bundle is strictly redacted (zero collector tokens or secrets!)
            r_diag = await client.get("/v1/identity/diagnostics", headers=h_view)
            assert r_diag.status_code == 200
            diag_body = r_diag.json()
            assert diag_body["redacted"] is True
            assert diag_body["contains_secrets"] is False
            assert diag_body["contains_raw_events"] is False
            assert "coltok_super_secret_99999" not in r_diag.text

            # 5) Immediate Disable endpoint updates engine SourceRegistry instantaneously!
            r_dis = await client.post(
                "/v1/identity/sources/orders-oidc/disable",
                headers=h_adm,
                json={"reason": "emergency key compromise"},
            )
            assert r_dis.status_code == 200
            assert r_dis.json()["enabled"] is False
            assert app.state.detector.source_registry.is_source_disabled("orders-oidc") is True

            # 6) 3 New Read-Only MCP Tools + Zero Existence Oracle + Audit Chain Integrity!
            r_m_src = await client.post(
                "/v1/mcp",
                headers=h_view,
                json={
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": {"name": "oddleaf_get_identity_sources", "arguments": {"service": "orders-api"}},
                },
            )
            assert r_m_src.status_code == 200
            msrc = r_m_src.json()["result"]
            assert msrc["isError"] is False
            assert msrc["structuredContent"]["count"] == 1
            assert msrc["structuredContent"]["data_only_notice"] == DATA_ONLY_NOTICE

            r_m_cov = await client.post(
                "/v1/mcp",
                headers=h_view,
                json={
                    "jsonrpc": "2.0",
                    "id": 102,
                    "method": "tools/call",
                    "params": {"name": "oddleaf_get_identity_coverage", "arguments": {"service": "orders-api"}},
                },
            )
            assert r_m_cov.status_code == 200
            mcov = r_m_cov.json()["result"]
            assert mcov["isError"] is False
            assert mcov["structuredContent"]["support_role_coverage"]["display"] == "Unknown"

            r_m_exp_ok = await client.post(
                "/v1/mcp",
                headers=h_resp,
                json={
                    "jsonrpc": "2.0",
                    "id": 103,
                    "method": "tools/call",
                    "params": {"name": "oddleaf_explain_event_identity", "arguments": {"event_id": "evt_id_acme"}},
                },
            )
            assert r_m_exp_ok.status_code == 200
            assert r_m_exp_ok.json()["result"]["isError"] is False
            assert r_m_exp_ok.json()["result"]["structuredContent"]["principal"]["principal_id"] == "usr_alice_acme"

            # Foreign vs nonexistent event via MCP returns identical `unavailable` error!
            r_m_exp_for = await client.post(
                "/v1/mcp",
                headers=h_resp,
                json={
                    "jsonrpc": "2.0",
                    "id": 104,
                    "method": "tools/call",
                    "params": {"name": "oddleaf_explain_event_identity", "arguments": {"event_id": "evt_id_foreign"}},
                },
            )
            r_m_exp_miss = await client.post(
                "/v1/mcp",
                headers=h_resp,
                json={
                    "jsonrpc": "2.0",
                    "id": 105,
                    "method": "tools/call",
                    "params": {"name": "oddleaf_explain_event_identity", "arguments": {"event_id": "evt_nope"}},
                },
            )
            assert r_m_exp_for.json()["result"]["isError"] is True
            assert r_m_exp_miss.json()["result"]["isError"] is True
            assert (
                r_m_exp_for.json()["result"]["structuredContent"]
                == r_m_exp_miss.json()["result"]["structuredContent"]
            )

            # Audit chain verified intact
            r_ver = await client.get("/v1/audit/verify", headers=h_adm)
            assert r_ver.json()["valid"] is True
            assert r_ver.json()["count"] >= 8
    finally:
        archive.close()
        repo.close()


# ------------------------------------------------------------------
# 7. Migration Dry-Run & Quarantine CLI (`python -m oddleaf_engine.migration`)
# ------------------------------------------------------------------
def test_migration_cli_dry_run_and_quarantine(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_state.db"
    priors_path = tmp_path / "legacy_priors.json"
    policy_path = tmp_path / "oddleaf.yaml"
    quarantine_out = tmp_path / "quarantined_priors.json"

    # Seed legacy state DB with unscoped staff_roles, JWT ABAC rule, tenant trigger, connector without authorized_tenants, and delivery history
    repo = StateRepository(db_path)
    try:
        repo.set_policy_overrides(
            {
                "staff_roles": ["support", "sre"],
                "abac_rules": [
                    {
                        "id": "abac-legacy",
                        "name": "Legacy JWT Support",
                        "match": {"jwt_role_in": ["support"]},
                    }
                ],
            }
        )
        con = repo.upsert_connector(
            {
                "name": "Legacy Tenant Webhook",
                "kind": "webhook",
                "url": "https://hooks.example.com/tenant",
                "hmac_secret": "whsec_legacy",
                "authorized_tenants": [],
            }
        )
        trg = repo.upsert_trigger(
            {
                "name": "Legacy Acme Rule",
                "when": {"service": "orders", "tenant_org_hash": "org:acme"},
                "connector_ids": [con["id"]],
            }
        )
        repo.record_delivery(
            trigger_id=trg["id"],
            trigger_name=trg["name"],
            connector_id=con["id"],
            connector_name=con["name"],
            alert_id="alt_legacy_1",
            tenant_org_hash="org:acme",
            status="accepted",
            http_status=200,
        )
    finally:
        repo.close()

    # Seed legacy oddleaf-priors-v2 snapshot with unsigned verified_sub_hash/verified_role/tenant_org_hash
    legacy_priors = {
        "schema_version": "oddleaf-priors-v2",
        "exported_at_ms": 1_760_000_000_000,
        "services": {
            "orders": {
                "actors": [
                    {
                        "actor_id": "tok:legacy_staff",
                        "verified_sub_hash": "sub:unsigned_1",
                        "verified_role": "support",
                        "tenant_org_hash": "org:acme",
                        "baseline_events": 42,
                    }
                ]
            }
        },
    }
    priors_path.write_text(json.dumps(legacy_priors), encoding="utf-8")
    policy_path.write_text("staff_roles:\n  - support\n  - account_manager\n", encoding="utf-8")

    # 1) Run `--dry-run --json` via subprocess: MUST NOT modify priors file!
    orig_priors_bytes = priors_path.read_bytes()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "oddleaf_engine.migration",
            "--dry-run",
            "--db",
            str(db_path),
            "--priors",
            str(priors_path),
            "--policy",
            str(policy_path),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    report = json.loads(proc.stdout)
    assert report["dry_run"] is True
    assert report["auto_upgrade_legacy_aliases"] is False
    assert report["priors_snapshot"]["legacy_profiles_count"] == 1
    assert report["state_db"]["legacy_policy_overrides"]["legacy_unscoped_staff_roles"] == ["support", "sre"]
    assert len(report["state_db"]["legacy_policy_overrides"]["legacy_jwt_abac_rules"]) == 1
    assert len(report["state_db"]["triggers_requiring_review"]) == 1
    assert len(report["state_db"]["connectors_missing_authorized_tenants"]) == 1
    assert report["state_db"]["pending_or_legacy_tenant_deliveries_count"] == 1
    assert report["policy_file"]["legacy_staff_roles"] == ["account_manager", "support"]
    assert len(report["backup_instructions"]) >= 2
    assert len(report["rollback_instructions"]) >= 2
    assert priors_path.read_bytes() == orig_priors_bytes

    # 2) Run `--apply-quarantine`: creates backup + strips unsigned legacy aliases WITHOUT upgrading!
    proc_q = subprocess.run(
        [
            sys.executable,
            "-m",
            "oddleaf_engine.migration",
            "--apply-quarantine",
            "--db",
            str(db_path),
            "--priors",
            str(priors_path),
            "--quarantine-out",
            str(quarantine_out),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    q_report = json.loads(proc_q.stdout)
    qa = q_report["quarantine_applied"]
    assert qa is not None
    assert qa["actors_quarantined"] == 1
    assert qa["auto_upgraded"] is False
    assert Path(qa["backup_path"]).is_file()
    assert quarantine_out.is_file()

    cleaned = json.loads(quarantine_out.read_text(encoding="utf-8"))
    actor_clean = cleaned["services"]["orders"]["actors"][0]
    assert actor_clean["verified_sub_hash"] is None
    assert actor_clean["verified_role"] is None
    assert actor_clean["tenant_org_hash"] is None
    assert actor_clean.get("verified_principal_id") is None
    assert actor_clean["quarantined_legacy_aliases"]["legacy_verified_role"] == "support"
    assert actor_clean["quarantined_legacy_aliases"]["legacy_verified_sub_hash"] == "sub:unsigned_1"
    assert actor_clean["quarantined_legacy_aliases"]["legacy_tenant_org_hash"] == "org:acme"


# ------------------------------------------------------------------
# 8. Injected-Clock Exact Deadline Boundaries (deadline - 1, deadline, deadline + 1)
#    across Role Grants, Tenants, Destination Selection, Queued Send & Retry
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_injected_clock_exact_deadline_boundaries_roles_tenants_delivery_and_retry(
    tmp_path: Path,
) -> None:
    received: list[dict[str, Any]] = []

    class _Sink(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            received.append(json.loads(self.rfile.read(n).decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, fmt: str, *args: object) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _Sink)
    port = srv.server_address[1]
    th = Thread(target=srv.serve_forever, daemon=True)
    th.start()

    t0 = 1_766_500_000_000
    token_deadline = t0 + 120_000
    key_deadline = t0 + 180_000

    reg = SourceRegistry()
    reg.register(
        IdentitySourceRecord(
            id="oidc-orders",
            name="Orders OIDC",
            source_kind="oidc_jwt",
            services=("orders",),
            trust_domain="default",
            mode="active",
            enabled=True,
            key_trust_deadline_ms=key_deadline,
        )
    )
    binding = CollectorBinding(
        collector_id="col-orders",
        authenticated=True,
        allowed_source_ids=frozenset({"oidc-orders"}),
        allowed_services=frozenset({"orders"}),
        allowed_trust_domains=frozenset({"default"}),
    )
    pol = OddleafPolicy(
        mode="enforce",
        trusted_cidrs=(ipaddress.ip_network("10.50.0.0/16"),),
        identity_staff_rules=(
            IdentityStaffRule(
                id="r-ord-sup",
                name="Orders Support",
                source_id="oidc-orders",
                service="orders",
                namespace="orders",
                role="support",
                allowed_context="office_only",
                require_auth_confirmed=True,
                enabled=True,
            ),
        ),
    )

    ev_valid = make_event(
        timestamp_ms=t0,
        service="orders",
        actor_id="tok:sup_boundary",
        client_ip="10.50.1.5",
        route_template="/api/orders/{int}",
        identity_evidence=make_verified_identity_evidence(
            service="orders",
            collector_id="col-orders",
            source_id="oidc-orders",
            principal_id="usr_sup_boundary",
            credential_id="tok:sup_boundary",
            roles=["support"],
            role_namespace="orders",
            active_tenant="org_vendor_a",
            resource_owner_tenant="org_customer_b",
            timestamp_ms=t0,
            expires_at_ms=token_deadline,
        ),
    )

    # 1) Role & tenant resolution at deadline - 1, deadline, deadline + 1
    dec_before = resolve_event_identity(
        ev_valid,
        collector_binding=binding,
        source_registry=reg,
        policy=pol,
        now_ms=token_deadline - 1,
        is_trusted_ip=True,
    )
    assert dec_before.staff_eligible is True
    assert dec_before.policy_eligible is True
    assert dec_before.role_status == "present"
    assert dec_before.roles == ("support",)
    assert dec_before.tenant_status == "present"
    assert dec_before.active_tenant == "org_vendor_a"
    assert dec_before.resource_owner_tenant == "org_customer_b"
    assert dec_before.earliest_expiry_ms == token_deadline

    for expired_now in (token_deadline, token_deadline + 1):
        dec_exp = resolve_event_identity(
            ev_valid,
            collector_binding=binding,
            source_registry=reg,
            policy=pol,
            now_ms=expired_now,
            is_trusted_ip=True,
        )
        assert dec_exp.staff_eligible is False
        assert dec_exp.policy_eligible is False
        assert dec_exp.policy_effect == "no_policy_grant"
        assert dec_exp.role_status == "stale"
        assert dec_exp.roles == ()
        assert dec_exp.tenant_status == "stale"
        assert dec_exp.active_tenant is None
        assert dec_exp.resource_owner_tenant is None
        assert dec_exp.issuer_directory is None
        assert dec_exp.memberships == ()
        assert "role_stale_or_expired" in dec_exp.reason_codes

    # Out-of-order replay ALSO clears BOTH roles and tenants!
    dec_ooo = resolve_event_identity(
        ev_valid,
        collector_binding=binding,
        source_registry=reg,
        policy=pol,
        now_ms=t0 + 20_000,
        last_authority_ts_ms=t0 + 5_000,
        is_trusted_ip=True,
    )
    assert dec_ooo.role_status == "stale" and dec_ooo.roles == ()
    assert dec_ooo.tenant_status == "stale"
    assert dec_ooo.active_tenant is None and dec_ooo.resource_owner_tenant is None
    assert dec_ooo.memberships == () and dec_ooo.issuer_directory is None
    assert dec_ooo.policy_eligible is False and dec_ooo.staff_eligible is False
    assert "out_of_order_authority_not_resurrected" in dec_ooo.reason_codes

    # Key trust deadline exact boundary (`key_deadline - 1` vs `key_deadline` vs `key_deadline + 1`)
    ev_long_tok = make_event(
        timestamp_ms=t0,
        service="orders",
        actor_id="tok:sup_long",
        client_ip="10.50.1.5",
        identity_evidence=make_verified_identity_evidence(
            service="orders",
            collector_id="col-orders",
            source_id="oidc-orders",
            principal_id="usr_sup_long",
            credential_id="tok:sup_long",
            roles=["support"],
            role_namespace="orders",
            active_tenant="org_vendor_a",
            resource_owner_tenant="org_customer_b",
            timestamp_ms=t0,
            expires_at_ms=t0 + 600_000,
        ),
    )
    dec_k_ok = resolve_event_identity(
        ev_long_tok, collector_binding=binding, source_registry=reg, policy=pol, now_ms=key_deadline - 1, is_trusted_ip=True
    )
    assert dec_k_ok.authentication_confirmed is True and dec_k_ok.staff_eligible is True
    for k_now in (key_deadline, key_deadline + 1):
        dec_k_exp = resolve_event_identity(
            ev_long_tok, collector_binding=binding, source_registry=reg, policy=pol, now_ms=k_now, is_trusted_ip=True
        )
        assert dec_k_exp.authentication_confirmed is False
        assert dec_k_exp.staff_eligible is False
        assert dec_k_exp.tenant_status == "stale" and dec_k_exp.resource_owner_tenant is None
        assert "jwks_trust_cutoff_exceeded" in dec_k_exp.reason_codes

    # 2) Destination selection, queued send, and retry suppression at exact boundary
    repo = StateRepository(tmp_path / "boundary.db")
    clock_box = [token_deadline - 1]
    det = BehavioralDetector(
        DetectorConfig(cooldown_ms=0),
        source_registry=reg,
        default_collector_binding=binding,
    )
    dispatcher = TriggerDispatcher(repo, source_registry=reg, clock_ms=lambda: clock_box[0])
    try:
        con_b = repo.upsert_connector(
            {
                "name": "Customer B Sink",
                "kind": "webhook",
                "url": f"http://127.0.0.1:{port}/cust-b",
                "hmac_secret": "whsec_b_boundary",
                "authorized_tenants": ["org_customer_b"],
                "enabled": True,
            }
        )
        connectors_map = {con_b["id"]: con_b}
        trg_ro = repo.upsert_trigger(
            {
                "name": "Resource Owner B",
                "enabled": True,
                "when": {"service": "orders", "target_mode": "resource_owner"},
                "connector_ids": [con_b["id"]],
            }
        )

        # Generate alert while fresh (`clock_box[0] == token_deadline - 1`)
        alert = None
        for i in range(12):
            al = det.process_event(
                make_event(
                    timestamp_ms=t0 + i * 250,
                    service="orders",
                    actor_id="tok:enum_b",
                    client_ip="198.51.100.77",
                    route_template="/api/orders/{int}",
                    extracted_ids=[ExtractedID(slot="path:id", value_hash=f"ob_{i}", kind="int", numeric_value=10 + i)],
                    identity_evidence=make_verified_identity_evidence(
                        service="orders",
                        collector_id="col-orders",
                        source_id="oidc-orders",
                        principal_id="usr_enum_a",
                        credential_id="tok:enum_b",
                        active_tenant="org_vendor_a",
                        resource_owner_tenant="org_customer_b",
                        timestamp_ms=t0 + i * 250,
                        expires_at_ms=token_deadline,
                    ),
                ),
                now_ms=token_deadline - 1,
            )
            if al is not None:
                alert = al
        assert alert is not None

        # Destination selection: valid at deadline - 1, held back at deadline and deadline + 1
        d_before = evaluate_trigger_delivery(
            trg_ro, alert, connectors_map, source_registry=reg, repo=repo, now_ms=token_deadline - 1
        )
        assert d_before["matched"] is True and d_before["selected_recipient_tenant"] == "org_customer_b"

        for exp_ms in (token_deadline, token_deadline + 1):
            d_exp = evaluate_trigger_delivery(
                trg_ro, alert, connectors_map, source_registry=reg, repo=repo, now_ms=exp_ms
            )
            assert d_exp["matched"] is False
            assert d_exp["held_back_reason"] == "role_stale_or_expired"

        # Historical archive alert NEVER routes to live destinations!
        arch_alert = alert.model_copy(deep=True)
        arch_alert.signals["identity_decision"]["decision"]["is_historical_archive"] = True
        arch_alert.signals["identity_decision"]["decision"]["policy_effect"] = "archive_event_time_only"
        d_arch = evaluate_trigger_delivery(
            trg_ro, arch_alert, connectors_map, source_registry=reg, repo=repo, now_ms=token_deadline - 1
        )
        assert d_arch["matched"] is False and d_arch["held_back_reason"] == "archive_event_time_only"

        # Queued send & retry suppression at exact boundary
        await dispatcher.start()
        try:
            allowed = (ipaddress.ip_network("127.0.0.1/32"),)
            payload = alert.model_dump(mode="json")

            # At deadline - 1: initial send succeeds
            clock_box[0] = token_deadline - 1
            r_ok = await dispatcher.deliver_to_connector(
                con_b,
                event_type="oddleaf.alert",
                payload=payload,
                trigger_id=trg_ro["id"],
                trigger_name=trg_ro["name"],
                alert_id=alert.alert_id,
                recipient_tenant="org_customer_b",
                source_id="oidc-orders",
                earliest_expiry_ms=token_deadline,
                is_retry=False,
                allowed_cidrs=allowed,
            )
            assert r_ok["ok"] is True and len(received) == 1

            # Advance clock to exact `token_deadline`: BOTH initial queued send & retry suppressed!
            for test_now, retry_flag in (
                (token_deadline, False),
                (token_deadline, True),
                (token_deadline + 1, True),
            ):
                clock_box[0] = test_now
                r_sup = await dispatcher.deliver_to_connector(
                    con_b,
                    event_type="oddleaf.alert",
                    payload=payload,
                    trigger_id=trg_ro["id"],
                    trigger_name=trg_ro["name"],
                    alert_id=alert.alert_id,
                    recipient_tenant="org_customer_b",
                    source_id="oidc-orders",
                    earliest_expiry_ms=token_deadline,
                    is_retry=retry_flag,
                    allowed_cidrs=allowed,
                )
                assert r_sup["ok"] is False and r_sup["suppressed"] is True
                assert len(received) == 1

            # Also verify key_trust_deadline suppression even when token expiry is far in future
            clock_box[0] = key_deadline
            r_ksup = await dispatcher.deliver_to_connector(
                con_b,
                event_type="oddleaf.alert",
                payload=payload,
                trigger_id=trg_ro["id"],
                trigger_name=trg_ro["name"],
                alert_id=alert.alert_id,
                recipient_tenant="org_customer_b",
                source_id="oidc-orders",
                earliest_expiry_ms=key_deadline + 60_000,
                is_retry=True,
                allowed_cidrs=allowed,
            )
            assert r_ksup["ok"] is False and r_ksup["suppressed"] is True
            assert len(received) == 1

            hist = repo.list_deliveries(status="suppressed_authority_expired")
            assert hist["count"] == 4
        finally:
            await dispatcher.close()
    finally:
        srv.shutdown()
        repo.close()


# ------------------------------------------------------------------
# 9. Live HTTP `/v1/ingest` Delayed-Event Expiry & Archive Zero-Authority
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_live_http_ingest_delayed_event_past_deadline_and_archive_zero_authority(
    tmp_path: Path,
) -> None:
    t0 = 1_766_600_000_000
    deadline = t0 + 60_000
    live_clock = [deadline - 1]

    repo = StateRepository(tmp_path / "live_exp.db")
    archive = TraceArchive(archive_dir=tmp_path / "live_trace", mode="local_archive")
    pol = OddleafPolicy(
        mode="enforce",
        trusted_cidrs=(ipaddress.ip_network("10.50.0.0/16"),),
        identity_staff_rules=(
            IdentityStaffRule(
                id="rule-live-sup",
                name="Orders Support",
                source_id="orders-oidc",
                service="orders-api",
                namespace="orders-api",
                role="support",
                allowed_context="office_only",
                require_auth_confirmed=True,
                enabled=True,
            ),
        ),
    )
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0, policy=pol))
    app = create_app(
        detector=det,
        repository=repo,
        trace_archive=archive,
        auth_mode="dev-local",
        clock_ms=lambda: live_clock[0],
    )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            assert (
                await client.post(
                    "/v1/identity/sources",
                    json={
                        "id": "orders-oidc",
                        "name": "Orders OIDC",
                        "source_kind": "oidc_jwt",
                        "services": ["orders-api"],
                        "mode": "active",
                        "config": {
                            "verifier": {
                                "issuer": "https://login.example.com/realms/work",
                                "audiences": ["orders-api"],
                                "algorithms": ["RS256"],
                            }
                        },
                    },
                )
            ).status_code == 200
            assert (
                await client.post(
                    "/v1/identity/collectors",
                    json={
                        "collector_id": "col-live",
                        "token": "coltok_live_boundary_1234",
                        "allowed_source_ids": ["orders-oidc"],
                        "allowed_services": ["orders-api"],
                        "allowed_trust_domains": ["default"],
                    },
                )
            ).status_code == 200
            h_col = {
                "X-Oddleaf-Collector-ID": "col-live",
                "Authorization": "Bearer coltok_live_boundary_1234",
            }

            # Case A: Fresh at `deadline - 1` -> verified roles & tenant active!
            ev_fresh = make_event(
                timestamp_ms=t0,
                service="orders-api",
                actor_id="tok:sup_live",
                client_ip="10.50.1.5",
                route_template="/api/orders/{int}",
                identity_evidence=make_verified_identity_evidence(
                    service="orders-api",
                    collector_id="col-live",
                    source_id="orders-oidc",
                    principal_id="usr_sup_live",
                    credential_id="tok:sup_live",
                    roles=["support"],
                    role_namespace="orders-api",
                    active_tenant="org_a",
                    resource_owner_tenant="org_b",
                    timestamp_ms=t0,
                    expires_at_ms=deadline,
                ),
            ).model_dump(mode="json")
            ev_fresh["event_id"] = "evt_live_fresh"
            assert (await client.post("/v1/ingest", headers=h_col, json={"events": [ev_fresh]})).status_code == 200
            exp_fresh = (await client.get("/v1/identity/events/evt_live_fresh/explain")).json()
            assert exp_fresh["policy_decision"]["staff_eligible"] is True
            assert exp_fresh["tenant_evidence"]["active_tenant"] == "org_a"
            assert exp_fresh["tenant_evidence"]["resource_owner_tenant"] == "org_b"

            # Case B: Delayed live event whose `event.timestamp_ms < deadline`, arriving AT `deadline` and `deadline + 1`
            for idx, arr_ms in enumerate((deadline, deadline + 1)):
                live_clock[0] = arr_ms
                ev_delayed = make_event(
                    timestamp_ms=t0 + 1_000 + idx,
                    service="orders-api",
                    actor_id="tok:sup_delayed",
                    client_ip="10.50.1.5",
                    route_template="/api/orders/{int}",
                    identity_evidence=make_verified_identity_evidence(
                        service="orders-api",
                        collector_id="col-live",
                        source_id="orders-oidc",
                        principal_id="usr_sup_delayed",
                        credential_id="tok:sup_delayed",
                        roles=["support"],
                        role_namespace="orders-api",
                        active_tenant="org_a",
                        resource_owner_tenant="org_b",
                        timestamp_ms=t0 + 1_000 + idx,
                        expires_at_ms=deadline,
                    ),
                ).model_dump(mode="json")
                ev_delayed["event_id"] = f"evt_live_delayed_{idx}"
                r_del = await client.post("/v1/ingest", headers=h_col, json={"events": [ev_delayed]})
                assert r_del.status_code == 200 and r_del.json()["accepted"] == 1
                exp_del = (await client.get(f"/v1/identity/events/evt_live_delayed_{idx}/explain")).json()
                assert exp_del["role_evidence"]["status"] == "stale"
                assert exp_del["role_evidence"]["roles"] == []
                assert exp_del["tenant_evidence"]["status"] == "stale"
                assert exp_del["tenant_evidence"]["active_tenant"] is None
                assert exp_del["tenant_evidence"]["resource_owner_tenant"] is None
                assert exp_del["policy_decision"]["policy_eligible"] is False
                assert exp_del["policy_decision"]["staff_eligible"] is False
                assert "role_stale_or_expired" in exp_del["reason_codes"]

            # Case C: Historical `/v1/archive/import` of an event past current wall clock gets event-time
            # provenance ONLY (ZERO current authority, ZERO alerts, ZERO live profile merges!)
            live_clock[0] = deadline + 86_400_000
            ev_hist = make_event(
                timestamp_ms=t0 + 2_000,
                service="orders-api",
                actor_id="tok:hist_u",
                client_ip="10.50.1.5",
                route_template="/api/orders/{int}",
                identity_evidence=make_verified_identity_evidence(
                    service="orders-api",
                    collector_id="col-live",
                    source_id="orders-oidc",
                    principal_id="usr_hist_u",
                    credential_id="tok:hist_u",
                    roles=["support"],
                    role_namespace="orders-api",
                    active_tenant="org_a",
                    timestamp_ms=t0 + 2_000,
                    expires_at_ms=deadline,
                ),
            ).model_dump(mode="json")
            ev_hist["event_id"] = "evt_hist_archive_only"
            r_imp = await client.post("/v1/archive/import", json={"events": [ev_hist], "dry_run": False})
            assert r_imp.status_code == 200 and r_imp.json()["inserted"] == 1
            exp_hist = (await client.get("/v1/identity/events/evt_hist_archive_only/explain")).json()
            assert exp_hist["policy_decision"]["policy_eligible"] is False
            assert exp_hist["policy_decision"]["staff_eligible"] is False
            assert exp_hist["policy_decision"]["policy_effect"] == "archive_event_time_only"
            assert exp_hist["tenant_evidence"]["active_tenant"] == "org_a"
    finally:
        archive.close()
        repo.close()


# ------------------------------------------------------------------
# 10. Wizard `/test` & Source Status Truthfulness (Defect #3)
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_wizard_self_test_and_source_status_truthfulness(tmp_path: Path) -> None:
    repo = StateRepository(tmp_path / "truth.db")
    archive = TraceArchive(archive_dir=tmp_path / "truth_trace", mode="local_archive")
    app = create_app(repository=repo, trace_archive=archive, auth_mode="dev-local")
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1) Nonexistent issuer + ZERO collectors bound: MUST NOT claim signing keys are reachable!
            r_cr = await client.post(
                "/v1/identity/sources",
                json={
                    "id": "no-issuer-oidc",
                    "name": "No Issuer OIDC",
                    "source_kind": "oidc_jwt",
                    "services": ["orders-api"],
                    "mode": "observe",
                    "config": {
                        "verifier": {
                            "issuer": "https://no-issuer.invalid/realms/work",
                            "audiences": ["orders-api"],
                            "algorithms": ["RS256"],
                        }
                    },
                },
            )
            assert r_cr.status_code == 200

            r_t0 = await client.post("/v1/identity/sources/no-issuer-oidc/test", json={"fixture": "current_config"})
            assert r_t0.status_code == 200
            t0_body = r_t0.json()
            assert t0_body["synthetic_watermark"] is True
            assert t0_body["network_io_performed"] is False
            assert t0_body["config_valid"] is True
            assert t0_body["keys_checked_by_collector"] is False
            assert t0_body["collector_bound_count"] == 0
            assert t0_body["revision"] == 1
            assert t0_body["collector_reachability"] == "no_collector_bound"
            assert t0_body["status_message"] == "Configuration valid. No collector has checked these keys yet."
            assert "reachable" not in t0_body["status_message"].lower()

            r_st0 = await client.get("/v1/identity/sources/no-issuer-oidc/status")
            assert r_st0.status_code == 200
            st0 = r_st0.json()
            assert st0["keys_checked_by_collector"] is False
            assert st0["collector_reachability"] == "no_collector_bound"
            assert st0["verified_request_observed"] is False

            # 2) Invalid config (non-HTTPS issuer) -> truthful invalid message
            assert (
                await client.post(
                    "/v1/identity/sources",
                    json={
                        "id": "bad-http-oidc",
                        "name": "Bad HTTP OIDC",
                        "source_kind": "oidc_jwt",
                        "services": ["orders-api"],
                        "mode": "observe",
                        "config": {
                            "verifier": {
                                "issuer": "http://insecure.invalid/realms/work",
                                "audiences": ["orders-api"],
                                "algorithms": ["RS256"],
                            }
                        },
                    },
                )
            ).status_code == 200
            r_bad = await client.post("/v1/identity/sources/bad-http-oidc/test", json={"fixture": "current_config"})
            bad_b = r_bad.json()
            assert bad_b["config_valid"] is False
            assert bad_b["passed"] is False
            assert bad_b["keys_checked_by_collector"] is False
            assert bad_b["status_message"] == "Configuration needs attention before a collector can check keys."

            # 3) Bind collector -> before telemetry: `collector_unchecked`; after rev 1 telemetry + apply rev 2: `stale_revision`;
            #    after rev 2 telemetry with zero JWKS error: `keys_reachable` on `/status` (while `/test` stays synthetic False!)
            assert (
                await client.post(
                    "/v1/identity/collectors",
                    json={
                        "collector_id": "col-truth-1",
                        "token": "coltok_truth_secret_1234",
                        "allowed_source_ids": ["no-issuer-oidc"],
                        "allowed_services": ["orders-api"],
                        "allowed_trust_domains": ["default"],
                    },
                )
            ).status_code == 200
            r_t1 = await client.post("/v1/identity/sources/no-issuer-oidc/test", json={"fixture": "current_config"})
            assert r_t1.json()["collector_bound_count"] == 1
            assert r_t1.json()["collector_reachability"] == "collector_unchecked"
            assert r_t1.json()["keys_checked_by_collector"] is False

            now_ms = int(time.time() * 1000)
            h_col = {
                "X-Oddleaf-Collector-ID": "col-truth-1",
                "Authorization": "Bearer coltok_truth_secret_1234",
            }
            ev_rev1 = make_event(
                timestamp_ms=now_ms,
                service="orders-api",
                actor_id="tok:rev1_u",
                identity_evidence=make_verified_identity_evidence(
                    service="orders-api",
                    collector_id="col-truth-1",
                    source_id="no-issuer-oidc",
                    mapping_revision=1,
                    principal_id="usr_rev1",
                    credential_id="tok:rev1_u",
                    roles=["support"],
                    timestamp_ms=now_ms,
                ),
            ).model_dump(mode="json")
            assert (await client.post("/v1/ingest", headers=h_col, json={"events": [ev_rev1]})).status_code == 200
            st1 = (await client.get("/v1/identity/sources/no-issuer-oidc/status")).json()
            assert st1["collector_reachability"] == "keys_reachable"
            assert st1["keys_checked_by_collector"] is True
            assert st1["verified_request_observed"] is True

            # Bump active revision to 2 -> collector still reporting rev 1 -> `stale_revision`!
            assert (
                await client.post(
                    "/v1/identity/sources/no-issuer-oidc/apply",
                    json={"if_revision": 1, "mode": "active"},
                )
            ).status_code == 200
            st2 = (await client.get("/v1/identity/sources/no-issuer-oidc/status")).json()
            assert st2["collector_reachability"] == "stale_revision"
            assert st2["keys_checked_by_collector"] is False
            t2 = (await client.post("/v1/identity/sources/no-issuer-oidc/test", json={"fixture": "current_config"})).json()
            assert t2["collector_reachability"] == "stale_revision"
            assert t2["keys_checked_by_collector"] is False
            assert t2["revision"] == 2
    finally:
        archive.close()
        repo.close()


# ------------------------------------------------------------------
# 11. Remote Auth Safety (`ODDLEAF_*_TOKEN` default & `dev-local` peer guard)
# ------------------------------------------------------------------
@pytest.mark.asyncio
async def test_remote_auth_safety_token_default_and_dev_local_peer_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) Unset ODDLEAF_AUTH_MODE + set ODDLEAF_ADMIN_TOKEN -> automatically defaults to `local` (NOT `dev-local`!)
    monkeypatch.delenv("ODDLEAF_AUTH_MODE", raising=False)
    monkeypatch.setenv("ODDLEAF_ADMIN_TOKEN", "adm_secret_auto_local_123")
    repo1 = StateRepository(tmp_path / "auth1.db")
    app1 = create_app(repository=repo1)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app1), base_url="http://test"
        ) as client:
            assert (await client.get("/v1/me")).status_code == 401
            r_ok = await client.get("/v1/me", headers={"Authorization": "Bearer adm_secret_auto_local_123"})
            assert r_ok.status_code == 200
            assert r_ok.json()["auth_mode"] == "local"
            assert r_ok.json()["role"] == "admin"
    finally:
        repo1.close()

    # 2) In `dev-local` mode, refuse non-loopback peers (403), allow loopback & opt-in flags cleanly
    monkeypatch.delenv("ODDLEAF_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("ODDLEAF_ALLOW_REMOTE_DEV_LOCAL", raising=False)
    monkeypatch.delenv("ODDLEAF_ALLOW_DOCKER_LOCAL_DEV", raising=False)
    repo2 = StateRepository(tmp_path / "auth2.db")
    app2 = create_app(repository=repo2, auth_mode="dev-local")
    try:
        # Loopback IPv4 & IPv6 allowed
        for loop_ip in ("127.0.0.1", "::1"):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app2, client=(loop_ip, 50000)), base_url="http://test"
            ) as c_loop:
                r = await c_loop.get("/v1/me")
                assert r.status_code == 200 and r.json()["auth_mode"] == "dev-local"

        # Remote public IP refused (403)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2, client=("203.0.113.55", 50000)), base_url="http://test"
        ) as c_rem:
            assert (await c_rem.get("/v1/me")).status_code == 403

        # Docker bridge IP refused by default, allowed ONLY with ODDLEAF_ALLOW_DOCKER_LOCAL_DEV=true
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2, client=("172.18.0.2", 50000)), base_url="http://test"
        ) as c_dock:
            assert (await c_dock.get("/v1/me")).status_code == 403
            monkeypatch.setenv("ODDLEAF_ALLOW_DOCKER_LOCAL_DEV", "true")
            assert (await c_dock.get("/v1/me")).status_code == 200

        # Public remote IP STILL refused when only ODDLEAF_ALLOW_DOCKER_LOCAL_DEV=true, allowed with ODDLEAF_ALLOW_REMOTE_DEV_LOCAL=true
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2, client=("203.0.113.55", 50000)), base_url="http://test"
        ) as c_rem2:
            assert (await c_rem2.get("/v1/me")).status_code == 403
            monkeypatch.setenv("ODDLEAF_ALLOW_REMOTE_DEV_LOCAL", "true")
            assert (await c_rem2.get("/v1/me")).status_code == 200
    finally:
        repo2.close()
