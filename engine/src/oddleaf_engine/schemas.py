"""Strict Pydantic v2 wire schemas matching contracts/telemetry_event.schema.json,
contracts/alert_event.schema.json, and contracts/identity_evidence.schema.json.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

IDENTITY_SCHEMA_VERSION = "oddleaf.identity.v1"

ActorType = Literal["api_token", "session", "basic_auth", "anonymous"]
ExtractedIDKind = Literal["int", "uuid", "hex", "slug", "other"]

IdentitySourceKind = Literal[
    "oidc_jwt",
    "gateway_context",
    "app_middleware",
    "unverified_projection",
    "traffic_only",
]
PrincipalKind = Literal["human", "workload", "unknown"]
EvidenceStatus = Literal[
    "present",
    "explicitly_empty",
    "missing",
    "invalid",
    "stale",
    "conflict",
]

SHARED_REASON_CODES: frozenset[str] = frozenset(
    {
        "verified_oidc_access_token",
        "verified_gateway_context",
        "verified_app_middleware",
        "legacy_unverified_projection",
        "traffic_only_no_identity",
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
        "unknown_kid_refresh_queued",
        "jwks_unavailable_within_grace",
        "jwks_trust_cutoff_exceeded",
        "missing_role_claim",
        "role_explicitly_empty",
        "role_type_or_overflow_invalid",
        "role_stale_or_expired",
        "role_source_disabled",
        "role_conflict",
        "tenant_conflict",
        "resource_owner_missing",
        "untrusted_client_header_ignored",
        "gateway_auth_failed_or_missing",
        "assertion_stale",
        "assertion_replay_rejected",
        "ambiguous_evidence_version",
        "out_of_order_authority_not_resurrected",
    }
)

AlertSeverity = Literal["low", "medium", "high", "critical"]
AlertCategory = Literal[
    "id_enumeration",
    "idor_cross_actor",
    "step0_recon_to_api",
    "context_shift",
    "workflow_transition_anomaly",
    "vector_drift",
    "sequence_surprisal",
    "exfiltration_volume",
    "error_probing",
    "cadence_anomaly",
]
RecommendedHookAction = Literal[
    "observe",
    "step_up_auth",
    "throttle",
    "shadow_sandbox",
    "revoke_token",
]


class IdentityOrigin(BaseModel):
    """Provenance of collector-resolved identity evidence (`oddleaf.identity.v1`)."""

    model_config = ConfigDict(extra="forbid")

    collector_id: str = ""
    source_id: str = ""
    service: str = ""
    mapping_revision: int | str = 0
    policy_revision: int | str = 0
    capture_time_ms: int = Field(default=0, ge=0)
    verification_time_ms: int = Field(default=0, ge=0)
    source_kind: IdentitySourceKind = "traffic_only"
    trust_domain: str = ""

    @field_validator("collector_id", "source_id", "service", "trust_domain", mode="before")
    @classmethod
    def _none_str(cls, v: Any) -> str:
        return "" if v is None else str(v)

    @field_validator("mapping_revision", "policy_revision", mode="before")
    @classmethod
    def _norm_revision(cls, v: Any) -> int | str:
        if v is None or v == "":
            return 0
        if isinstance(v, bool):
            return int(v)
        if isinstance(v, int):
            return v
        s = str(v).strip()
        if s.isdigit():
            return int(s)
        return s

    @field_validator("capture_time_ms", "verification_time_ms", mode="before")
    @classmethod
    def _none_int(cls, v: Any) -> int:
        return 0 if v is None else int(v)


class IdentityPrincipal(BaseModel):
    """Stable pseudonymous account or workload principal (`oddleaf.identity.v1`)."""

    model_config = ConfigDict(extra="forbid")

    principal_id: str | None = None
    principal_kind: PrincipalKind = "unknown"
    issuer_or_namespace: str | None = None
    delegated_actor_id: str | None = None
    client_id: str | None = None

    @field_validator("principal_kind", mode="before")
    @classmethod
    def _none_kind(cls, v: Any) -> str:
        if v is None or str(v).strip() == "":
            return "unknown"
        return str(v)


class IdentityCredential(BaseModel):
    """Presented credential / session pseudonym kept independent from principal."""

    model_config = ConfigDict(extra="forbid")

    credential_id: str | None = None
    session_id: str | None = None
    presented_kind: str | None = None


class IdentityRoleSource(BaseModel):
    """Per-field role provenance with namespace, JSON pointer, freshness and status."""

    model_config = ConfigDict(extra="forbid")

    namespace: str = ""
    pointer: str = ""
    roles: list[str] = Field(default_factory=list)
    freshness_ms: int | None = Field(default=None, ge=0)
    max_age_ms: int | None = Field(default=None, ge=0)
    status: EvidenceStatus = "missing"

    @field_validator("namespace", "pointer", mode="before")
    @classmethod
    def _none_str(cls, v: Any) -> str:
        return "" if v is None else str(v)

    @field_validator("roles", mode="before")
    @classmethod
    def _none_list(cls, v: Any) -> list[str]:
        if v is None:
            return []
        return [str(x) for x in v]


class IdentityRoleEvidence(BaseModel):
    """Aggregated role evidence across configured namespaces/fields."""

    model_config = ConfigDict(extra="forbid")

    roles: list[str] = Field(default_factory=list)
    sources: list[IdentityRoleSource] = Field(default_factory=list)
    status: EvidenceStatus = "missing"

    @field_validator("roles", mode="before")
    @classmethod
    def _none_roles(cls, v: Any) -> list[str]:
        if v is None:
            return []
        return [str(x) for x in v]

    @field_validator("sources", mode="before")
    @classmethod
    def _none_sources(cls, v: Any) -> list[Any]:
        return [] if v is None else list(v)


class IdentityTenantEvidence(BaseModel):
    """Tenant evidence separating issuer directory, active tenant, and resource owner."""

    model_config = ConfigDict(extra="forbid")

    issuer_directory: str | None = None
    memberships: list[str] = Field(default_factory=list)
    active_tenant: str | None = None
    active_tenant_source: str | None = None
    resource_owner_tenant: str | None = None
    resource_owner_source: str | None = None
    status: EvidenceStatus = "missing"

    @field_validator("memberships", mode="before")
    @classmethod
    def _none_memberships(cls, v: Any) -> list[str]:
        if v is None:
            return []
        return [str(x) for x in v]


class IdentityDecision(BaseModel):
    """Collector-side verification outcome and reason codes (re-verified at engine)."""

    model_config = ConfigDict(extra="forbid")

    token_valid: bool | None = None
    authentication_confirmed: bool = False
    policy_eligible: bool = False
    authority_used: str | None = None
    reason_codes: list[str] = Field(default_factory=list)
    expires_at_ms: int | None = Field(default=None, ge=0)
    policy_effect: str | None = None

    @field_validator("reason_codes", mode="before")
    @classmethod
    def _none_reasons(cls, v: Any) -> list[str]:
        if v is None:
            return []
        return [str(x) for x in v]


class IdentityEvidence(BaseModel):
    """Versioned optional identity evidence wire object (`oddleaf.identity.v1`).

    Unknown or ambiguous `schema_version` values are retained safely so base telemetry
    is never dropped at `/v1/ingest`, while the engine trust resolver downgrades them
    to `ambiguous_evidence_version` (`policy_eligible=False`, `authentication_confirmed=False`).
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default=IDENTITY_SCHEMA_VERSION)
    origin: IdentityOrigin = Field(default_factory=IdentityOrigin)
    principal: IdentityPrincipal = Field(default_factory=IdentityPrincipal)
    credential: IdentityCredential = Field(default_factory=IdentityCredential)
    role_evidence: IdentityRoleEvidence = Field(default_factory=IdentityRoleEvidence)
    tenant_evidence: IdentityTenantEvidence = Field(default_factory=IdentityTenantEvidence)
    decision: IdentityDecision = Field(default_factory=IdentityDecision)

    @model_validator(mode="before")
    @classmethod
    def _tolerate_unknown_schema_version(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        ver = data.get("schema_version")
        if ver is not None and ver != IDENTITY_SCHEMA_VERSION:
            # Unknown/ambiguous future or foreign version: strip unrecognized fields and
            # coerce safely so base telemetry is preserved while policy rejects it!
            raw_origin = data.get("origin") if isinstance(data.get("origin"), dict) else {}
            safe_origin = {
                "collector_id": str(raw_origin.get("collector_id") or ""),
                "source_id": str(raw_origin.get("source_id") or ""),
                "service": str(raw_origin.get("service") or ""),
                "source_kind": (
                    raw_origin.get("source_kind")
                    if raw_origin.get("source_kind")
                    in ("oidc_jwt", "gateway_context", "app_middleware", "unverified_projection", "traffic_only")
                    else "traffic_only"
                ),
                "trust_domain": str(raw_origin.get("trust_domain") or ""),
            }
            return {
                "schema_version": str(ver),
                "origin": safe_origin,
                "decision": {
                    "token_valid": None,
                    "authentication_confirmed": False,
                    "policy_eligible": False,
                    "reason_codes": ["ambiguous_evidence_version"],
                },
            }
        return data


class ExtractedID(BaseModel):
    """Hashed dynamic path/query ID preserved for Layer-2 cardinality & IDOR analysis."""

    slot: str = Field(..., description="Positional or named slot (e.g. 'path:3' or 'query:user_id').")
    value_hash: str = Field(..., description="Salted short hash of the ID value.")
    kind: ExtractedIDKind
    numeric_value: int | None = Field(
        default=None,
        description="Optional integer value when kind=='int' for monotonic/sequential detection.",
    )


class TelemetryEvent(BaseModel):
    """Normalized Layer-1 API request/response metadata emitted by oddleaf-collector."""

    schema_version: Literal["1.0"] = "1.0"
    event_id: str = Field(..., min_length=1)
    timestamp_ms: int
    service: str = Field(..., min_length=1)
    actor_id: str = Field(..., min_length=1)
    actor_type: ActorType
    client_ip: str = Field(..., min_length=1)
    asn: str | None = None
    user_agent: str = ""
    tls_fingerprint: str = ""
    header_fingerprint: str = ""
    method: str = Field(..., min_length=1)
    route_template: str = Field(..., min_length=1)
    raw_path_depth: int = Field(default=0, ge=0)
    query_keys: list[str] = Field(default_factory=list)
    extracted_ids: list[ExtractedID] = Field(default_factory=list)
    is_doc_or_recon_path: bool = False
    requested_page_size: int | None = Field(
        default=None,
        ge=0,
        description="Optional integer page/limit magnitude from generic pagination query params.",
    )
    jwt_sub_hash: str | None = Field(
        default=None,
        description="Deprecated diagnostic-only passive JWT `sub` projection (NEVER trusted for joins or policy).",
    )
    jwt_role: str | None = Field(
        default=None,
        max_length=32,
        description="Deprecated diagnostic-only passive JWT role projection (NEVER trusted for policy or suppression).",
    )
    jwt_org_hash: str | None = Field(
        default=None,
        description="Deprecated diagnostic-only passive JWT org projection (NEVER trusted for tenant routing or policy).",
    )
    jwt_iat_ms: int | None = Field(
        default=None,
        ge=0,
        description="Deprecated diagnostic-only passive JWT `iat` projection.",
    )
    identity_evidence: IdentityEvidence | None = Field(
        default=None,
        description="Optional versioned collector-verified identity evidence (`oddleaf.identity.v1`).",
    )
    status_code: int = Field(..., ge=0, le=599)
    latency_ms: float = Field(..., ge=0.0)
    req_bytes: int = Field(..., ge=0)
    resp_bytes: int = Field(..., ge=0)

    # Additive nullable proxy provenance & timing/byte metadata (v0.8.0 Trace & MCP)
    adapter: str | None = None
    source_id: str | None = None
    mapping_version: str | None = None
    source_coord: str | None = None
    time_basis: str | None = None
    observed_at_ms: int | None = None
    duration_ms: float | None = Field(default=None, ge=0.0)
    first_downstream_byte_ms: float | None = Field(default=None, ge=0.0)
    upstream_connect_ms: float | None = Field(default=None, ge=0.0)
    origin_status: int | None = Field(default=None, ge=0, le=599)
    req_headers_bytes: int | None = Field(default=None, ge=0)
    req_body_bytes: int | None = Field(default=None, ge=0)
    resp_headers_bytes: int | None = Field(default=None, ge=0)
    resp_body_bytes: int | None = Field(default=None, ge=0)
    bytes_basis: str | None = None
    protocol: str | None = None
    tls_version: str | None = None
    response_flags: str | None = None
    retry_count: int | None = Field(default=None, ge=0)
    peer_ip: str | None = None
    ip_trust_basis: str | None = None
    header_fingerprint_basis: str | None = None
    field_availability: dict[str, str] = Field(default_factory=dict)

    @field_validator("method")
    @classmethod
    def _uppercase_method(cls, v: str) -> str:
        return v.upper()


class AlertEvent(BaseModel):
    """Emit-only behavioral anomaly event published to NDJSON and configured webhooks."""

    schema_version: Literal["1.0"] = "1.0"
    alert_id: str = Field(..., min_length=1)
    timestamp_ms: int
    service: str = Field(..., min_length=1)
    actor_id: str = Field(..., min_length=1)
    peer_cluster: str | None = None
    severity: AlertSeverity
    risk_score: float = Field(..., ge=0.0, le=100.0)
    confidence: float = Field(..., ge=0.0, le=1.0)
    categories: list[AlertCategory] = Field(..., min_length=1)
    summary: str = Field(..., min_length=1)
    signals: dict[str, Any] = Field(default_factory=dict)
    sample_routes: list[str] = Field(default_factory=list)
    recommended_hook_action: RecommendedHookAction


class IngestBatchRequest(BaseModel):
    """Batch payload sent by oddleaf-collector to POST /v1/ingest."""

    events: list[TelemetryEvent] = Field(default_factory=list)


class IngestBatchResponse(BaseModel):
    """Response from POST /v1/ingest."""

    accepted: int
    alerts_emitted: int
    alert_ids: list[str] = Field(default_factory=list)
