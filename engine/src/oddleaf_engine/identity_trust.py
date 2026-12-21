"""Per-event Identity Trust Resolver & Cryptographic Principal Key Helpers (Oddleaf Identity v1).

Implements verified identity trust-boundary enforcement at the engine:
- Domain-separated length-delimited 128-bit+ HMAC principal derivation matching
  `contracts/identity_golden_vectors.json` 1:1.
- Strict collector authentication & `(source_id, service, trust_domain, mapping_revision)`
  scope validation (`CollectorBinding`).
- Engine-side immediate disabled-source override (`role_source_disabled`) even when a
  collector is disconnected or running stale config.
- Earliest-expiry cutoff across `decision.expires_at_ms`, per-role-source
  `freshness_ms + max_age_ms`, source `max_age_ms`, and `key_trust_deadline_ms`.
- Explicit handling of `present`, `explicitly_empty`, `missing`, `invalid`, `stale`,
  `conflict`, unknown/ambiguous `schema_version`, out-of-order timestamps, and
  historical archive-only imports (event-time provenance only, ZERO live policy grants).
- Produces an immutable per-event `ResolvedIdentityDecision` — NEVER cached globally
  on `ActorState`!
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from oddleaf_engine.policy import IdentityStaffRule, OddleafPolicy
from oddleaf_engine.schemas import (
    IDENTITY_SCHEMA_VERSION,
    EvidenceStatus,
    IdentitySourceKind,
    PrincipalKind,
    TelemetryEvent,
)

# Collector-reported hard rejection codes that preclude any trust or principal continuity
_HARD_REJECTION_REASONS: frozenset[str] = frozenset(
    {
        "untrusted_collector",
        "collector_scope_mismatch",
        "unconfigured_issuer",
        "issuer_mismatch",
        "audience_mismatch",
        "invalid_token_class_id_token",
        "invalid_token_class_refresh_token",
        "unsupported_token_profile",
        "opaque_or_encrypted_token",
        "invalid_signature",
        "disallowed_algorithm",
        "token_expired",
        "token_not_yet_valid",
        "missing_subject",
        "jwks_trust_cutoff_exceeded",
        "gateway_auth_failed_or_missing",
        "assertion_stale",
        "assertion_replay_rejected",
        "ambiguous_evidence_version",
        "legacy_unverified_projection",
        "traffic_only_no_identity",
    }
)

_MAX_ROLE_COUNT = 64
_MAX_ROLE_LEN = 64


def derive_principal_id(
    salt: bytes | str,
    trust_domain: str,
    issuer_or_namespace: str,
    subject: str,
    principal_kind: PrincipalKind = "unknown",
) -> str:
    """Derive domain-separated, length-delimited 128-bit HMAC-SHA256 principal pseudonym.

    Matches `contracts/identity_golden_vectors.json` and Go `collector/internal/identity/hmac.go`:
        HMAC-SHA256(
            key=salt,
            msg="oddleaf:principal:v1|"
                + utf8_len(trust_domain) + ":" + trust_domain + "|"
                + utf8_len(issuer_or_namespace) + ":" + issuer_or_namespace + "|"
                + utf8_len(subject) + ":" + subject
        )[:16 bytes -> 32 lowercase hex]
    Prefixed with `usr_` (human), `wkl_` (workload), or `prn_` (unknown).
    """
    key = salt.encode("utf-8") if isinstance(salt, str) else bytes(salt)
    td_b = trust_domain.encode("utf-8")
    iss_b = issuer_or_namespace.encode("utf-8")
    sub_b = subject.encode("utf-8")
    msg = (
        b"oddleaf:principal:v1|"
        + f"{len(td_b)}:".encode("ascii")
        + td_b
        + b"|"
        + f"{len(iss_b)}:".encode("ascii")
        + iss_b
        + b"|"
        + f"{len(sub_b)}:".encode("ascii")
        + sub_b
    )
    digest_hex = hmac.new(key, msg, hashlib.sha256).digest()[:16].hex()
    prefix = "usr_" if principal_kind == "human" else ("wkl_" if principal_kind == "workload" else "prn_")
    return f"{prefix}{digest_hex}"


def derive_tenant_id(
    salt: bytes | str,
    trust_domain: str,
    namespace: str,
    raw_tenant: str,
) -> str:
    """Derive domain-separated, length-delimited 128-bit HMAC-SHA256 tenant pseudonym (`org_...`)."""
    key = salt.encode("utf-8") if isinstance(salt, str) else bytes(salt)
    td_b = trust_domain.encode("utf-8")
    ns_b = namespace.encode("utf-8")
    tn_b = raw_tenant.encode("utf-8")
    msg = (
        b"oddleaf:tenant:v1|"
        + f"{len(td_b)}:".encode("ascii")
        + td_b
        + b"|"
        + f"{len(ns_b)}:".encode("ascii")
        + ns_b
        + b"|"
        + f"{len(tn_b)}:".encode("ascii")
        + tn_b
    )
    digest_hex = hmac.new(key, msg, hashlib.sha256).digest()[:16].hex()
    return f"org_{digest_hex}"


def derive_session_id(
    salt: bytes | str,
    trust_domain: str,
    issuer_or_namespace: str,
    raw_session: str,
) -> str:
    """Derive domain-separated, length-delimited 128-bit HMAC-SHA256 session pseudonym (`sid_...`)."""
    key = salt.encode("utf-8") if isinstance(salt, str) else bytes(salt)
    td_b = trust_domain.encode("utf-8")
    iss_b = issuer_or_namespace.encode("utf-8")
    sid_b = raw_session.encode("utf-8")
    msg = (
        b"oddleaf:session:v1|"
        + f"{len(td_b)}:".encode("ascii")
        + td_b
        + b"|"
        + f"{len(iss_b)}:".encode("ascii")
        + iss_b
        + b"|"
        + f"{len(sid_b)}:".encode("ascii")
        + sid_b
    )
    digest_hex = hmac.new(key, msg, hashlib.sha256).digest()[:16].hex()
    return f"sid_{digest_hex}"


def hash_collector_token(token: str) -> str:
    """Hash a collector bearer secret with domain-separated SHA-256 for storage."""
    return hashlib.sha256(f"oddleaf:collector-token:v1|{token}".encode("utf-8")).hexdigest()


def verify_collector_token(token: str, token_hash: str) -> bool:
    """Constant-time verification of a collector token against its stored SHA-256 hash."""
    if not token or not token_hash:
        return False
    return hmac.compare_digest(hash_collector_token(token), token_hash)


def _parse_int_revision(raw: int | str | None) -> int | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, int):
        return raw
    s = str(raw).strip()
    if s.isdigit():
        return int(s)
    return None


@dataclass(frozen=True)
class CollectorBinding:
    """Authenticated transport binding for a collector sending events to `/v1/ingest`."""

    collector_id: str
    authenticated: bool
    allowed_source_ids: frozenset[str] = field(default_factory=frozenset)
    allowed_services: frozenset[str] = field(default_factory=frozenset)
    allowed_trust_domains: frozenset[str] = field(default_factory=frozenset)
    allowed_mapping_revisions: dict[str, frozenset[int]] | None = None
    enabled: bool = True
    auth_method: str = "unauthenticated"

    def permits(
        self,
        *,
        origin_collector_id: str,
        source_id: str,
        service: str,
        trust_domain: str,
        mapping_revision: int | None,
    ) -> tuple[bool, list[str]]:
        """Check whether this collector binding authorizes the claimed origin scope."""
        reasons: list[str] = []
        if not self.authenticated or not self.enabled:
            return False, ["untrusted_collector"]
        if origin_collector_id and self.collector_id and origin_collector_id != self.collector_id:
            reasons.append("untrusted_collector")
            reasons.append("collector_scope_mismatch")
            return False, reasons
        if "*" not in self.allowed_source_ids and source_id not in self.allowed_source_ids:
            reasons.append("untrusted_collector")
            reasons.append("collector_scope_mismatch")
        if "*" not in self.allowed_services and service not in self.allowed_services:
            if "untrusted_collector" not in reasons:
                reasons.append("untrusted_collector")
            if "collector_scope_mismatch" not in reasons:
                reasons.append("collector_scope_mismatch")
        if (
            self.allowed_trust_domains
            and "*" not in self.allowed_trust_domains
            and trust_domain not in self.allowed_trust_domains
        ):
            if "untrusted_collector" not in reasons:
                reasons.append("untrusted_collector")
            if "collector_scope_mismatch" not in reasons:
                reasons.append("collector_scope_mismatch")
        if self.allowed_mapping_revisions and source_id in self.allowed_mapping_revisions:
            allowed_revs = self.allowed_mapping_revisions[source_id]
            if allowed_revs and (mapping_revision is None or mapping_revision not in allowed_revs):
                if "untrusted_collector" not in reasons:
                    reasons.append("untrusted_collector")
                if "collector_scope_mismatch" not in reasons:
                    reasons.append("collector_scope_mismatch")
        return len(reasons) == 0, reasons


@dataclass(frozen=True)
class IdentitySourceRecord:
    """Engine-side authoritative record for one configured IdentitySource."""

    id: str
    name: str
    source_kind: IdentitySourceKind
    services: tuple[str, ...] = ()
    trust_domain: str = ""
    mode: Literal["observe", "active", "disabled"] = "observe"
    enabled: bool = True
    disabled_at_ms: int | None = None
    active_revision: int = 1
    allowed_revisions: frozenset[int] = field(default_factory=frozenset)
    max_age_ms: int | None = None
    key_trust_deadline_ms: int | None = None
    config: dict[str, Any] = field(default_factory=dict)

    @property
    def is_disabled(self) -> bool:
        return (not self.enabled) or self.mode == "disabled" or (self.disabled_at_ms is not None)


class SourceRegistry:
    """In-memory lookup of engine-authoritative IdentitySource records."""

    def __init__(self, sources: Mapping[str, IdentitySourceRecord] | None = None) -> None:
        self._sources: dict[str, IdentitySourceRecord] = dict(sources or {})

    def register(self, rec: IdentitySourceRecord) -> None:
        self._sources[rec.id] = rec

    def get(self, source_id: str) -> IdentitySourceRecord | None:
        return self._sources.get(source_id)

    def remove(self, source_id: str) -> None:
        self._sources.pop(source_id, None)

    def is_source_disabled(self, source_id: str | None) -> bool:
        if not source_id:
            return False
        rec = self._sources.get(source_id)
        return bool(rec is not None and rec.is_disabled)

    def all_sources(self) -> list[IdentitySourceRecord]:
        return list(self._sources.values())

    def sync_from_rows(self, rows: list[dict[str, Any]]) -> None:
        """Replace registry contents from repository rows."""
        new_map: dict[str, IdentitySourceRecord] = {}
        for r in rows:
            sid = str(r.get("id") or "")
            if not sid:
                continue
            raw_kind = str(r.get("source_kind") or "oidc_jwt")
            kind: IdentitySourceKind = (
                raw_kind
                if raw_kind in ("oidc_jwt", "gateway_context", "app_middleware", "unverified_projection", "traffic_only")
                else "oidc_jwt"
            )  # type: ignore[assignment]
            raw_mode = str(r.get("mode") or "observe")
            mode: Literal["observe", "active", "disabled"] = (
                raw_mode if raw_mode in ("observe", "active", "disabled") else "observe"
            )  # type: ignore[assignment]
            svcs = tuple(str(s) for s in (r.get("services") or []) if str(s).strip())
            revs_raw = r.get("allowed_revisions") or []
            revs = frozenset(int(x) for x in revs_raw if isinstance(x, int) or str(x).isdigit())
            cfg = dict(r.get("config") or {})
            max_age = r.get("max_age_ms")
            if max_age is None and isinstance(cfg.get("max_age_ms"), int):
                max_age = cfg["max_age_ms"]
            key_dl = r.get("key_trust_deadline_ms")
            if key_dl is None and isinstance(cfg.get("key_trust_deadline_ms"), int):
                key_dl = cfg["key_trust_deadline_ms"]
            new_map[sid] = IdentitySourceRecord(
                id=sid,
                name=str(r.get("name") or sid),
                source_kind=kind,
                services=svcs,
                trust_domain=str(r.get("trust_domain") or ""),
                mode=mode,
                enabled=bool(r.get("enabled", True)),
                disabled_at_ms=int(r["disabled_at_ms"]) if r.get("disabled_at_ms") is not None else None,
                active_revision=int(r.get("active_revision") or 1),
                allowed_revisions=revs,
                max_age_ms=int(max_age) if max_age is not None else None,
                key_trust_deadline_ms=int(key_dl) if key_dl is not None else None,
                config=cfg,
            )
        self._sources = new_map


@dataclass(frozen=True)
class ResolvedIdentityDecision:
    """Immutable per-event identity decision (NEVER cached globally on ActorState!)."""

    schema_version: str
    event_id: str
    service: str
    event_timestamp_ms: int
    resolved_at_ms: int

    # Origin provenance
    collector_id: str
    collector_authenticated: bool
    source_id: str | None
    source_kind: str
    trust_domain: str
    mapping_revision: int | None
    policy_revision: int | None
    capture_time_ms: int | None
    verification_time_ms: int | None

    # Principal & credential (separate dimensions!)
    principal_id: str | None
    principal_kind: PrincipalKind
    issuer_or_namespace: str | None
    delegated_actor_id: str | None
    client_id: str | None
    credential_id: str | None
    session_id: str | None
    presented_kind: str | None

    # Per-event roles
    roles: tuple[str, ...]
    role_sources: tuple[dict[str, Any], ...]
    role_status: EvidenceStatus

    # Per-event tenants (actor active tenant vs affected resource owner tenant!)
    issuer_directory: str | None
    memberships: tuple[str, ...]
    active_tenant: str | None
    active_tenant_source: str | None
    resource_owner_tenant: str | None
    resource_owner_source: str | None
    tenant_status: EvidenceStatus

    # Trust & policy outcome
    token_valid: bool | None
    authentication_confirmed: bool
    policy_eligible: bool
    staff_eligible: bool
    staff_rule_matched_id: str | None
    staff_rule_matched_name: str | None
    authority_used: str | None
    reason_codes: tuple[str, ...]
    earliest_expiry_ms: int | None
    policy_effect: str
    is_historical_archive: bool = False
    deployment_id: str = "default"
    principal_scope_key: tuple[str, str, str] | None = None

    @property
    def primary_verified_role(self) -> str | None:
        if self.role_status == "present" and self.roles:
            return self.roles[0]
        return None

    @property
    def has_tenant_conflict(self) -> bool:
        return self.tenant_status == "conflict" or "tenant_conflict" in self.reason_codes

    @property
    def is_source_disabled(self) -> bool:
        return "role_source_disabled" in self.reason_codes

    def to_snapshot_dict(self) -> dict[str, Any]:
        """Immutable JSON-safe snapshot for AlertEvent.signals['identity_decision'] and /explain."""
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "service": self.service,
            "event_timestamp_ms": self.event_timestamp_ms,
            "resolved_at_ms": self.resolved_at_ms,
            "origin": {
                "collector_id": self.collector_id,
                "collector_authenticated": self.collector_authenticated,
                "source_id": self.source_id,
                "source_kind": self.source_kind,
                "trust_domain": self.trust_domain,
                "mapping_revision": self.mapping_revision,
                "policy_revision": self.policy_revision,
                "capture_time_ms": self.capture_time_ms,
                "verification_time_ms": self.verification_time_ms,
            },
            "principal": {
                "principal_id": self.principal_id,
                "principal_kind": self.principal_kind,
                "issuer_or_namespace": self.issuer_or_namespace,
                "delegated_actor_id": self.delegated_actor_id,
                "client_id": self.client_id,
                "scope_key": list(self.principal_scope_key) if self.principal_scope_key else None,
            },
            "credential": {
                "credential_id": self.credential_id,
                "session_id": self.session_id,
                "presented_kind": self.presented_kind,
            },
            "role_evidence": {
                "roles": list(self.roles),
                "sources": [dict(s) for s in self.role_sources],
                "status": self.role_status,
            },
            "tenant_evidence": {
                "issuer_directory": self.issuer_directory,
                "memberships": list(self.memberships),
                "active_tenant": self.active_tenant,
                "active_tenant_source": self.active_tenant_source,
                "resource_owner_tenant": self.resource_owner_tenant,
                "resource_owner_source": self.resource_owner_source,
                "status": self.tenant_status,
            },
            "decision": {
                "token_valid": self.token_valid,
                "authentication_confirmed": self.authentication_confirmed,
                "policy_eligible": self.policy_eligible,
                "staff_eligible": self.staff_eligible,
                "staff_rule_matched_id": self.staff_rule_matched_id,
                "staff_rule_matched_name": self.staff_rule_matched_name,
                "authority_used": self.authority_used,
                "reason_codes": list(self.reason_codes),
                "earliest_expiry_ms": self.earliest_expiry_ms,
                "policy_effect": self.policy_effect,
                "is_historical_archive": self.is_historical_archive,
            },
        }


def _dedup_reasons(reasons: list[str]) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for r in reasons:
        s = str(r).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return tuple(out)


def _untrusted_decision(
    event: TelemetryEvent,
    *,
    eval_now_ms: int,
    schema_version: str,
    collector_id: str,
    collector_authenticated: bool,
    source_id: str | None,
    source_kind: str,
    trust_domain: str,
    mapping_revision: int | None,
    policy_revision: int | None,
    capture_time_ms: int | None,
    verification_time_ms: int | None,
    reason_codes: list[str],
    token_valid: bool | None = None,
    role_status: EvidenceStatus = "missing",
    tenant_status: EvidenceStatus = "missing",
    is_historical_archive: bool = False,
    policy_effect: str = "no_policy_grant",
    credential_id: str | None = None,
    session_id: str | None = None,
    presented_kind: str | None = None,
    deployment_id: str = "default",
) -> ResolvedIdentityDecision:
    return ResolvedIdentityDecision(
        schema_version=schema_version,
        event_id=event.event_id,
        service=event.service,
        event_timestamp_ms=event.timestamp_ms,
        resolved_at_ms=eval_now_ms,
        collector_id=collector_id,
        collector_authenticated=collector_authenticated,
        source_id=source_id,
        source_kind=source_kind,
        trust_domain=trust_domain,
        mapping_revision=mapping_revision,
        policy_revision=policy_revision,
        capture_time_ms=capture_time_ms,
        verification_time_ms=verification_time_ms,
        principal_id=None,
        principal_kind="unknown",
        issuer_or_namespace=None,
        delegated_actor_id=None,
        client_id=None,
        credential_id=credential_id or (event.actor_id if event.actor_type != "anonymous" else None),
        session_id=session_id,
        presented_kind=presented_kind or event.actor_type,
        roles=(),
        role_sources=(),
        role_status=role_status,
        issuer_directory=None,
        memberships=(),
        active_tenant=None,
        active_tenant_source=None,
        resource_owner_tenant=None,
        resource_owner_source=None,
        tenant_status=tenant_status,
        token_valid=token_valid,
        authentication_confirmed=False,
        policy_eligible=False,
        staff_eligible=False,
        staff_rule_matched_id=None,
        staff_rule_matched_name=None,
        authority_used=None,
        reason_codes=_dedup_reasons(reason_codes),
        earliest_expiry_ms=None,
        policy_effect="archive_event_time_only" if is_historical_archive else policy_effect,
        is_historical_archive=is_historical_archive,
        deployment_id=deployment_id,
        principal_scope_key=None,
    )


def resolve_event_identity(
    event: TelemetryEvent,
    collector_binding: CollectorBinding | None,
    source_registry: SourceRegistry | Mapping[str, IdentitySourceRecord] | None,
    policy: OddleafPolicy | None,
    now_ms: int | None = None,
    *,
    deployment_id: str = "default",
    is_archive_import: bool = False,
    last_authority_ts_ms: int | None = None,
    is_trusted_ip: bool = False,
    is_familiar_client: bool = False,
) -> ResolvedIdentityDecision:
    """Resolve authoritative per-event identity trust decision for one TelemetryEvent.

    Guarantees:
    - Bare legacy unsigned `jwt_role` / `jwt_org_hash` / `jwt_sub_hash` NEVER grant
      principal joins, staff exemptions, or trusted tenant associations.
    - Unknown/ambiguous `identity_evidence.schema_version` downgrades to
      `ambiguous_evidence_version` (`policy_eligible=False`, `authentication_confirmed=False`)
      while keeping safe base telemetry intact.
    - Unauthenticated or out-of-scope collectors downgrade to `untrusted_collector`.
    - Disabled sources immediately override cached/collector authority (`role_source_disabled`).
    - Earliest expiry cutoff is enforced across token, role freshness + max_age, and key deadline.
    - Out-of-order events (`event.timestamp_ms < last_authority_ts_ms`) NEVER resurrect prior authority.
    - Historical/archive-only imports get event-time analysis with provenance and ZERO live policy grants.
    """
    eval_now_ms = int(now_ms) if now_ms is not None else int(event.timestamp_ms)
    ie = event.identity_evidence
    cred_id_fallback = event.actor_id if event.actor_type != "anonymous" else None
    collector_id_hdr = collector_binding.collector_id if collector_binding is not None else ""
    collector_authed = bool(collector_binding is not None and collector_binding.authenticated and collector_binding.enabled)

    # 1. Absent identity_evidence -> legacy projection diagnostic or traffic-only (NEVER trusted!)
    if ie is None:
        has_legacy_jwt = any(
            x is not None
            for x in (event.jwt_sub_hash, event.jwt_role, event.jwt_org_hash, event.jwt_iat_ms)
        )
        return _untrusted_decision(
            event,
            eval_now_ms=eval_now_ms,
            schema_version=IDENTITY_SCHEMA_VERSION,
            collector_id=collector_id_hdr,
            collector_authenticated=collector_authed,
            source_id=event.source_id,
            source_kind="unverified_projection" if has_legacy_jwt else "traffic_only",
            trust_domain="",
            mapping_revision=None,
            policy_revision=None,
            capture_time_ms=event.timestamp_ms,
            verification_time_ms=None,
            reason_codes=["legacy_unverified_projection" if has_legacy_jwt else "traffic_only_no_identity"],
            is_historical_archive=is_archive_import,
            credential_id=cred_id_fallback,
            presented_kind=event.actor_type,
            deployment_id=deployment_id,
        )

    origin = ie.origin
    map_rev = _parse_int_revision(origin.mapping_revision)
    pol_rev = _parse_int_revision(origin.policy_revision)
    cap_ms = origin.capture_time_ms or event.timestamp_ms
    ver_ms = origin.verification_time_ms or None
    eff_collector_id = collector_id_hdr or origin.collector_id
    eff_source_id = (origin.source_id or event.source_id or "").strip() or None
    cred_id = ie.credential.credential_id or cred_id_fallback
    sess_id = ie.credential.session_id
    pres_kind = ie.credential.presented_kind or event.actor_type

    # 2. Unknown / ambiguous schema_version -> reject for policy while retaining base telemetry!
    if ie.schema_version != IDENTITY_SCHEMA_VERSION:
        return _untrusted_decision(
            event,
            eval_now_ms=eval_now_ms,
            schema_version=ie.schema_version,
            collector_id=eff_collector_id,
            collector_authenticated=collector_authed,
            source_id=eff_source_id,
            source_kind=origin.source_kind,
            trust_domain=origin.trust_domain,
            mapping_revision=map_rev,
            policy_revision=pol_rev,
            capture_time_ms=cap_ms,
            verification_time_ms=ver_ms,
            reason_codes=["ambiguous_evidence_version"],
            role_status="invalid",
            tenant_status="invalid",
            is_historical_archive=is_archive_import,
            credential_id=cred_id,
            session_id=sess_id,
            presented_kind=pres_kind,
            deployment_id=deployment_id,
        )

    # 3. Unverified projection or traffic-only source_kind -> NEVER trusted!
    if origin.source_kind in ("unverified_projection", "traffic_only"):
        r_code = (
            "legacy_unverified_projection"
            if origin.source_kind == "unverified_projection"
            else "traffic_only_no_identity"
        )
        reasons = list(ie.decision.reason_codes)
        if r_code not in reasons:
            reasons.append(r_code)
        return _untrusted_decision(
            event,
            eval_now_ms=eval_now_ms,
            schema_version=ie.schema_version,
            collector_id=eff_collector_id,
            collector_authenticated=collector_authed,
            source_id=eff_source_id,
            source_kind=origin.source_kind,
            trust_domain=origin.trust_domain,
            mapping_revision=map_rev,
            policy_revision=pol_rev,
            capture_time_ms=cap_ms,
            verification_time_ms=ver_ms,
            reason_codes=reasons,
            token_valid=ie.decision.token_valid,
            is_historical_archive=is_archive_import,
            credential_id=cred_id,
            session_id=sess_id,
            presented_kind=pres_kind,
            deployment_id=deployment_id,
        )

    # 4. Collector authentication & allowed (source_id, service, trust_domain, mapping_revision) binding
    if collector_binding is None:
        return _untrusted_decision(
            event,
            eval_now_ms=eval_now_ms,
            schema_version=ie.schema_version,
            collector_id=origin.collector_id,
            collector_authenticated=False,
            source_id=eff_source_id,
            source_kind=origin.source_kind,
            trust_domain=origin.trust_domain,
            mapping_revision=map_rev,
            policy_revision=pol_rev,
            capture_time_ms=cap_ms,
            verification_time_ms=ver_ms,
            reason_codes=["untrusted_collector"],
            token_valid=None,
            role_status="invalid",
            tenant_status="invalid",
            is_historical_archive=is_archive_import,
            credential_id=cred_id,
            session_id=sess_id,
            presented_kind=pres_kind,
            deployment_id=deployment_id,
        )

    # Check event.service vs origin.service consistency
    if origin.service and origin.service != event.service:
        return _untrusted_decision(
            event,
            eval_now_ms=eval_now_ms,
            schema_version=ie.schema_version,
            collector_id=eff_collector_id,
            collector_authenticated=collector_authed,
            source_id=eff_source_id,
            source_kind=origin.source_kind,
            trust_domain=origin.trust_domain,
            mapping_revision=map_rev,
            policy_revision=pol_rev,
            capture_time_ms=cap_ms,
            verification_time_ms=ver_ms,
            reason_codes=["untrusted_collector", "collector_scope_mismatch"],
            token_valid=None,
            role_status="invalid",
            tenant_status="invalid",
            is_historical_archive=is_archive_import,
            credential_id=cred_id,
            session_id=sess_id,
            presented_kind=pres_kind,
            deployment_id=deployment_id,
        )

    permitted, bind_reasons = collector_binding.permits(
        origin_collector_id=origin.collector_id,
        source_id=eff_source_id or "",
        service=event.service,
        trust_domain=origin.trust_domain,
        mapping_revision=map_rev,
    )
    if not permitted:
        return _untrusted_decision(
            event,
            eval_now_ms=eval_now_ms,
            schema_version=ie.schema_version,
            collector_id=eff_collector_id,
            collector_authenticated=collector_authed,
            source_id=eff_source_id,
            source_kind=origin.source_kind,
            trust_domain=origin.trust_domain,
            mapping_revision=map_rev,
            policy_revision=pol_rev,
            capture_time_ms=cap_ms,
            verification_time_ms=ver_ms,
            reason_codes=bind_reasons,
            token_valid=None,
            role_status="invalid",
            tenant_status="invalid",
            is_historical_archive=is_archive_import,
            credential_id=cred_id,
            session_id=sess_id,
            presented_kind=pres_kind,
            deployment_id=deployment_id,
        )

    # 5. Engine-side Source Registry lookup (immediate disabled-source override + service/rev check)
    source_rec: IdentitySourceRecord | None = None
    if eff_source_id and source_registry is not None:
        if isinstance(source_registry, SourceRegistry):
            source_rec = source_registry.get(eff_source_id)
        else:
            source_rec = source_registry.get(eff_source_id)

    reasons: list[str] = list(ie.decision.reason_codes)
    source_disabled = bool(source_rec is not None and source_rec.is_disabled)
    if source_disabled:
        reasons.append("role_source_disabled")

    if source_rec is not None:
        if source_rec.services and "*" not in source_rec.services and event.service not in source_rec.services:
            return _untrusted_decision(
                event,
                eval_now_ms=eval_now_ms,
                schema_version=ie.schema_version,
                collector_id=eff_collector_id,
                collector_authenticated=collector_authed,
                source_id=eff_source_id,
                source_kind=origin.source_kind,
                trust_domain=origin.trust_domain,
                mapping_revision=map_rev,
                policy_revision=pol_rev,
                capture_time_ms=cap_ms,
                verification_time_ms=ver_ms,
                reason_codes=reasons + ["collector_scope_mismatch"],
                token_valid=ie.decision.token_valid,
                role_status="invalid",
                tenant_status="invalid",
                is_historical_archive=is_archive_import,
                credential_id=cred_id,
                session_id=sess_id,
                presented_kind=pres_kind,
                deployment_id=deployment_id,
            )
        if source_rec.allowed_revisions and (map_rev is None or map_rev not in source_rec.allowed_revisions):
            reasons.append("collector_scope_mismatch")

    # 6. Check hard rejection reason codes or explicit failed token/auth on collector side
    has_hard_rejection = bool(set(reasons) & _HARD_REJECTION_REASONS) or (ie.decision.token_valid is False)
    if has_hard_rejection:
        return _untrusted_decision(
            event,
            eval_now_ms=eval_now_ms,
            schema_version=ie.schema_version,
            collector_id=eff_collector_id,
            collector_authenticated=collector_authed,
            source_id=eff_source_id,
            source_kind=origin.source_kind,
            trust_domain=origin.trust_domain,
            mapping_revision=map_rev,
            policy_revision=pol_rev,
            capture_time_ms=cap_ms,
            verification_time_ms=ver_ms,
            reason_codes=reasons,
            token_valid=ie.decision.token_valid,
            role_status=ie.role_evidence.status if ie.role_evidence.status != "present" else "invalid",
            tenant_status=ie.tenant_evidence.status if ie.tenant_evidence.status != "present" else "invalid",
            is_historical_archive=is_archive_import,
            credential_id=cred_id,
            session_id=sess_id,
            presented_kind=pres_kind,
            deployment_id=deployment_id,
        )

    # 7. Compute earliest expiry cutoff across ALL applicable deadlines!
    deadlines: list[int] = []
    if ie.decision.expires_at_ms is not None and ie.decision.expires_at_ms > 0:
        deadlines.append(int(ie.decision.expires_at_ms))
    for rs in ie.role_evidence.sources:
        rs_max_age = rs.max_age_ms if rs.max_age_ms is not None else (source_rec.max_age_ms if source_rec else None)
        if rs.freshness_ms is not None and rs_max_age is not None:
            deadlines.append(int(rs.freshness_ms) + int(rs_max_age))
    if ver_ms is not None and source_rec is not None and source_rec.max_age_ms is not None:
        deadlines.append(int(ver_ms) + int(source_rec.max_age_ms))
    reference_clock_ms = event.timestamp_ms if is_archive_import else max(eval_now_ms, event.timestamp_ms)
    key_deadline_exceeded = False
    if source_rec is not None and source_rec.key_trust_deadline_ms is not None:
        deadlines.append(int(source_rec.key_trust_deadline_ms))
        if reference_clock_ms >= source_rec.key_trust_deadline_ms:
            key_deadline_exceeded = True

    earliest_expiry_ms: int | None = min(deadlines) if deadlines else None
    is_expired = earliest_expiry_ms is not None and reference_clock_ms >= earliest_expiry_ms
    if key_deadline_exceeded:
        reasons.append("jwks_trust_cutoff_exceeded")
    if is_expired:
        reasons.append("role_stale_or_expired")

    # 8. Out-of-order timestamp check (never resurrect old authority!)
    out_of_order = (
        not is_archive_import
        and last_authority_ts_ms is not None
        and event.timestamp_ms < last_authority_ts_ms
    )
    if out_of_order:
        reasons.append("out_of_order_authority_not_resurrected")

    # 9. Principal & authentication outcome
    auth_confirmed = bool(ie.decision.authentication_confirmed) and not key_deadline_exceeded
    token_valid = ie.decision.token_valid
    raw_pid = (ie.principal.principal_id or "").strip() or None
    # Principal continuity requires authenticated outcome OR valid OIDC access token (and active key)
    principal_trusted = (
        raw_pid is not None
        and not key_deadline_exceeded
        and not (is_expired and ie.decision.expires_at_ms is not None and reference_clock_ms >= ie.decision.expires_at_ms)
        and (auth_confirmed or (origin.source_kind == "oidc_jwt" and token_valid is True))
    )
    eff_principal_id = raw_pid if principal_trusted else None
    principal_scope_key = (
        (deployment_id, event.service, eff_principal_id)
        if (eff_principal_id is not None and not is_archive_import)
        else None
    )

    # 10. Per-event Role Evidence resolution
    role_sources_out: list[dict[str, Any]] = []
    for rs in ie.role_evidence.sources:
        role_sources_out.append(
            {
                "namespace": rs.namespace,
                "pointer": rs.pointer,
                "roles": list(rs.roles),
                "freshness_ms": rs.freshness_ms,
                "max_age_ms": rs.max_age_ms,
                "status": rs.status,
            }
        )

    role_status: EvidenceStatus = ie.role_evidence.status
    resolved_roles: list[str] = []

    if source_disabled:
        role_status = "invalid"
        resolved_roles = []
    elif is_expired or role_status == "stale" or any(rs.status == "stale" for rs in ie.role_evidence.sources):
        role_status = "stale"
        if "role_stale_or_expired" not in reasons:
            reasons.append("role_stale_or_expired")
        resolved_roles = []
    elif out_of_order:
        role_status = "stale"
        resolved_roles = []
    elif role_status == "conflict" or any(rs.status == "conflict" for rs in ie.role_evidence.sources):
        role_status = "conflict"
        if "role_conflict" not in reasons:
            reasons.append("role_conflict")
        resolved_roles = []
    elif role_status == "invalid" or any(rs.status == "invalid" for rs in ie.role_evidence.sources):
        role_status = "invalid"
        if "role_type_or_overflow_invalid" not in reasons:
            reasons.append("role_type_or_overflow_invalid")
        resolved_roles = []
    elif role_status == "explicitly_empty" or (
        ie.role_evidence.sources
        and all(rs.status == "explicitly_empty" for rs in ie.role_evidence.sources)
    ):
        role_status = "explicitly_empty"
        if "role_explicitly_empty" not in reasons:
            reasons.append("role_explicitly_empty")
        resolved_roles = []
    elif role_status == "missing":
        if "missing_role_claim" not in reasons:
            reasons.append("missing_role_claim")
        resolved_roles = []
    else:
        # Check for cross-source disagreement within the same namespace (NEVER union conflicting sources!)
        by_ns: dict[str, set[str]] = {}
        ns_empty: set[str] = set()
        ns_conflict = False
        overflow_or_bad = False
        for rs in ie.role_evidence.sources:
            if rs.status == "explicitly_empty":
                if rs.namespace in by_ns and by_ns[rs.namespace]:
                    ns_conflict = True
                    break
                ns_empty.add(rs.namespace)
                continue
            if rs.status != "present":
                continue
            if rs.namespace in ns_empty:
                ns_conflict = True
                break
            if len(rs.roles) > _MAX_ROLE_COUNT:
                overflow_or_bad = True
                break
            norm_set = set()
            for r in rs.roles:
                rn = str(r).strip().lower()
                if not rn or len(rn) > _MAX_ROLE_LEN:
                    overflow_or_bad = True
                    break
                norm_set.add(rn)
            if overflow_or_bad:
                break
            if rs.namespace in by_ns and by_ns[rs.namespace] != norm_set:
                ns_conflict = True
                break
            by_ns[rs.namespace] = norm_set

        if overflow_or_bad:
            role_status = "invalid"
            reasons.append("role_type_or_overflow_invalid")
            resolved_roles = []
        elif ns_conflict:
            role_status = "conflict"
            reasons.append("role_conflict")
            resolved_roles = []
        else:
            # Collect exact deduplicated roles preserving order
            raw_role_pool = list(ie.role_evidence.roles)
            if not raw_role_pool:
                for rs in ie.role_evidence.sources:
                    if rs.status == "present":
                        raw_role_pool.extend(rs.roles)
            if len(raw_role_pool) > _MAX_ROLE_COUNT:
                role_status = "invalid"
                reasons.append("role_type_or_overflow_invalid")
                resolved_roles = []
            else:
                seen_r: set[str] = set()
                for r in raw_role_pool:
                    rn = str(r).strip().lower()
                    if rn and len(rn) <= _MAX_ROLE_LEN and rn not in seen_r:
                        seen_r.add(rn)
                        resolved_roles.append(rn)
                if not resolved_roles:
                    role_status = "missing"
                    if "missing_role_claim" not in reasons:
                        reasons.append("missing_role_claim")

    # 11. Tenant Evidence resolution (separate active_tenant vs resource_owner_tenant!)
    te = ie.tenant_evidence
    tenant_status: EvidenceStatus = te.status
    active_tenant: str | None = None
    active_tenant_source: str | None = None
    resource_owner_tenant: str | None = None
    resource_owner_source: str | None = None
    issuer_directory: str | None = te.issuer_directory
    memberships: tuple[str, ...] = tuple(dict.fromkeys(str(m).strip() for m in te.memberships if str(m).strip()))

    if tenant_status == "conflict" or "tenant_conflict" in reasons:
        tenant_status = "conflict"
        if "tenant_conflict" not in reasons:
            reasons.append("tenant_conflict")
        issuer_directory = None
        memberships = ()
    elif (
        source_disabled
        or key_deadline_exceeded
        or is_expired
        or out_of_order
        or tenant_status in ("invalid", "stale")
    ):
        if tenant_status == "present":
            tenant_status = (
                "stale"
                if (key_deadline_exceeded or is_expired or out_of_order)
                else "invalid"
            )
        active_tenant = None
        active_tenant_source = None
        resource_owner_tenant = None
        resource_owner_source = None
        issuer_directory = None
        memberships = ()
    elif tenant_status == "present":
        active_tenant = (te.active_tenant or "").strip() or None
        active_tenant_source = te.active_tenant_source
        resource_owner_tenant = (te.resource_owner_tenant or "").strip() or None
        resource_owner_source = te.resource_owner_source

    # 12. Policy eligibility & scoped IdentityStaffRule matching
    source_in_observe = bool(source_rec is not None and source_rec.mode == "observe")
    rev_mismatch = "collector_scope_mismatch" in reasons
    base_policy_eligible = (
        not is_archive_import
        and not source_disabled
        and not is_expired
        and not key_deadline_exceeded
        and not out_of_order
        and not rev_mismatch
        and auth_confirmed
        and bool(ie.decision.policy_eligible)
        and role_status == "present"
        and len(resolved_roles) > 0
    )

    matched_rule: IdentityStaffRule | None = None
    if base_policy_eligible and not source_in_observe and policy is not None and eff_source_id:
        matched_rule = policy.match_staff_rule(
            source_id=eff_source_id,
            service=event.service,
            role_sources=role_sources_out,
            authentication_confirmed=auth_confirmed,
            is_trusted_ip=is_trusted_ip,
            is_familiar_client=is_familiar_client,
        )

    staff_eligible = matched_rule is not None
    if is_archive_import:
        policy_effect = "archive_event_time_only"
        policy_eligible = False
    elif source_disabled:
        policy_effect = "source_disabled"
        policy_eligible = False
    elif not base_policy_eligible:
        policy_effect = "no_policy_grant"
        policy_eligible = False
    elif source_in_observe:
        policy_effect = "observe_only"
        policy_eligible = True
    elif staff_eligible:
        policy_effect = "staff_exception_applied"
        policy_eligible = True
    else:
        policy_effect = "observe_only"
        policy_eligible = True

    return ResolvedIdentityDecision(
        schema_version=ie.schema_version,
        event_id=event.event_id,
        service=event.service,
        event_timestamp_ms=event.timestamp_ms,
        resolved_at_ms=eval_now_ms,
        collector_id=eff_collector_id,
        collector_authenticated=collector_authed,
        source_id=eff_source_id,
        source_kind=origin.source_kind,
        trust_domain=origin.trust_domain,
        mapping_revision=map_rev,
        policy_revision=pol_rev,
        capture_time_ms=cap_ms,
        verification_time_ms=ver_ms,
        principal_id=eff_principal_id,
        principal_kind=ie.principal.principal_kind if eff_principal_id else "unknown",
        issuer_or_namespace=ie.principal.issuer_or_namespace if eff_principal_id else None,
        delegated_actor_id=ie.principal.delegated_actor_id if eff_principal_id else None,
        client_id=ie.principal.client_id if eff_principal_id else None,
        credential_id=cred_id,
        session_id=sess_id,
        presented_kind=pres_kind,
        roles=tuple(resolved_roles),
        role_sources=tuple(role_sources_out),
        role_status=role_status,
        issuer_directory=issuer_directory if tenant_status == "present" else None,
        memberships=memberships if tenant_status == "present" else (),
        active_tenant=active_tenant,
        active_tenant_source=active_tenant_source,
        resource_owner_tenant=resource_owner_tenant,
        resource_owner_source=resource_owner_source,
        tenant_status=tenant_status,
        token_valid=token_valid,
        authentication_confirmed=auth_confirmed,
        policy_eligible=policy_eligible,
        staff_eligible=staff_eligible,
        staff_rule_matched_id=matched_rule.id if matched_rule else None,
        staff_rule_matched_name=matched_rule.name if matched_rule else None,
        authority_used=ie.decision.authority_used or origin.source_kind,
        reason_codes=_dedup_reasons(reasons),
        earliest_expiry_ms=earliest_expiry_ms,
        policy_effect=policy_effect,
        is_historical_archive=is_archive_import,
        deployment_id=deployment_id,
        principal_scope_key=principal_scope_key,
    )
