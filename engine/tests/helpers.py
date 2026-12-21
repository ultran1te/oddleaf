"""Helper factories for synthetic telemetry events in tests."""

from __future__ import annotations

import uuid

from oddleaf_engine.schemas import (
    ExtractedID,
    IDENTITY_SCHEMA_VERSION,
    IdentityCredential,
    IdentityDecision,
    IdentityEvidence,
    IdentityOrigin,
    IdentityPrincipal,
    IdentityRoleEvidence,
    IdentityRoleSource,
    IdentityTenantEvidence,
    TelemetryEvent,
)


def make_verified_identity_evidence(
    *,
    service: str = "app-alpha",
    collector_id: str = "col-test-1",
    source_id: str = "oidc-main",
    source_kind: str = "oidc_jwt",
    trust_domain: str = "default",
    mapping_revision: int = 1,
    principal_id: str | None = "p_test_user_0001",
    issuer_or_namespace: str = "https://idp.example.com",
    credential_id: str | None = None,
    session_id: str | None = None,
    roles: list[str] | None = None,
    role_namespace: str = "realm_access",
    role_pointer: str = "/realm_access/roles",
    active_tenant: str | None = None,
    resource_owner_tenant: str | None = None,
    memberships: list[str] | None = None,
    token_valid: bool | None = True,
    authentication_confirmed: bool = True,
    policy_eligible: bool = True,
    timestamp_ms: int = 1_700_000_000_000,
    expires_at_ms: int | None = None,
    reason_codes: list[str] | None = None,
) -> IdentityEvidence:
    """Build a valid `oddleaf.identity.v1` IdentityEvidence payload for unit/integration fixtures."""
    norm_roles = [r.strip().lower() for r in (roles or []) if r.strip()]
    role_status = "present" if norm_roles else "missing"
    role_sources = (
        [
            IdentityRoleSource(
                namespace=role_namespace,
                pointer=role_pointer,
                roles=norm_roles,
                freshness_ms=timestamp_ms,
                max_age_ms=3_600_000,
                status="present",
            )
        ]
        if norm_roles
        else []
    )
    has_tenant = bool(active_tenant or resource_owner_tenant)
    return IdentityEvidence(
        schema_version=IDENTITY_SCHEMA_VERSION,
        origin=IdentityOrigin(
            collector_id=collector_id,
            source_id=source_id,
            source_kind=source_kind,  # type: ignore[arg-type]
            trust_domain=trust_domain,
            service=service,
            mapping_revision=mapping_revision,
            policy_revision=1,
            capture_time_ms=timestamp_ms,
            verification_time_ms=timestamp_ms,
        ),
        principal=IdentityPrincipal(
            principal_id=principal_id,
            principal_kind="human" if principal_id else "unknown",
            issuer_or_namespace=issuer_or_namespace if principal_id else None,
        ),
        credential=IdentityCredential(
            credential_id=credential_id,
            session_id=session_id,
            presented_kind="bearer_jwt" if source_kind == "oidc_jwt" else "api_token",
        ),
        role_evidence=IdentityRoleEvidence(
            roles=norm_roles,
            sources=role_sources,
            status=role_status,  # type: ignore[arg-type]
        ),
        tenant_evidence=IdentityTenantEvidence(
            issuer_directory=issuer_or_namespace if has_tenant else None,
            memberships=memberships or ([active_tenant] if active_tenant else []),
            active_tenant=active_tenant,
            active_tenant_source="verified_claim" if active_tenant else None,
            resource_owner_tenant=resource_owner_tenant,
            resource_owner_source="verified_app_context" if resource_owner_tenant else None,
            status="present" if has_tenant else "missing",
        ),
        decision=IdentityDecision(
            token_valid=token_valid,
            authentication_confirmed=authentication_confirmed,
            policy_eligible=policy_eligible,
            authority_used=source_kind,
            reason_codes=reason_codes
            or (
                ["verified_oidc_access_token"]
                if source_kind == "oidc_jwt"
                else ["verified_gateway_context"]
            ),
            expires_at_ms=expires_at_ms if expires_at_ms is not None else (timestamp_ms + 3_600_000),
        ),
    )


def make_event(
    *,
    timestamp_ms: int = 1_700_000_000_000,
    service: str = "app-alpha",
    actor_id: str = "tok:user_a",
    actor_type: str = "api_token",
    client_ip: str = "10.0.0.10",
    user_agent: str = "Mozilla/5.0",
    header_fingerprint: str = "hdr:aaaa1111",
    tls_fingerprint: str = "tls:1111",
    method: str = "GET",
    route_template: str = "/api/v1/items/{int}",
    query_keys: list[str] | None = None,
    extracted_ids: list[ExtractedID] | None = None,
    is_doc_or_recon_path: bool = False,
    requested_page_size: int | None = None,
    status_code: int = 200,
    latency_ms: float = 18.0,
    req_bytes: int = 256,
    resp_bytes: int = 1500,
    jwt_sub_hash: str | None = None,
    jwt_role: str | None = None,
    jwt_org_hash: str | None = None,
    jwt_iat_ms: int | None = None,
    identity_evidence: IdentityEvidence | None = None,
) -> TelemetryEvent:
    return TelemetryEvent(
        schema_version="1.0",
        event_id=f"ev_{uuid.uuid4().hex[:12]}",
        timestamp_ms=timestamp_ms,
        service=service,
        actor_id=actor_id,
        actor_type=actor_type,  # type: ignore[arg-type]
        client_ip=client_ip,
        user_agent=user_agent,
        header_fingerprint=header_fingerprint,
        tls_fingerprint=tls_fingerprint,
        method=method,
        route_template=route_template,
        raw_path_depth=len([s for s in route_template.split("/") if s]),
        query_keys=query_keys or [],
        extracted_ids=extracted_ids or [],
        is_doc_or_recon_path=is_doc_or_recon_path,
        requested_page_size=requested_page_size,
        status_code=status_code,
        latency_ms=latency_ms,
        req_bytes=req_bytes,
        resp_bytes=resp_bytes,
        jwt_sub_hash=jwt_sub_hash,
        jwt_role=jwt_role,
        jwt_org_hash=jwt_org_hash,
        jwt_iat_ms=jwt_iat_ms,
        identity_evidence=identity_evidence,
    )
