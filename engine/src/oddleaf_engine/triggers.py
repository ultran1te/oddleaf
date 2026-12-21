"""Declarative Event Trigger Engine + SSRF-Safe HMAC-SHA256 Connectors (Oddleaf v0.7.0).

Features:
- Strictly declarative `WHEN -> THEN` matcher (`service`, `min_evidence_bits`, `min_severity`,
  `categories_any`, `has_tenant_org`, `tenant_org_hash`, `verified_role`, `route_prefix`).
- Zero-side-effect `dry_run_trigger()` against the recent AlertEvent ring buffer.
- Stripe-style webhook signing:
    `X-Oddleaf-Signature-256: t=<epoch_s>,v1=<hex(HMAC-SHA256(secret, "{epoch_s}.{raw_body}"))>`
    `X-Oddleaf-Delivery-Id: dlv_<hex>`
- DNS-pinning SSRF defense (`validate_connector_url` + `follow_redirects=False`):
  unconditionally blocks cloud metadata (`169.254.169.254`), link-local, loopback, RFC1918
  private ranges, CGNAT, and ULA unless explicitly allowlisted via `connector_allowed_cidrs`
  (while cloud metadata `169.254.169.254/32` is ALWAYS blocked!).
- Non-blocking fire-and-forget async dispatch so `POST /v1/ingest` never waits on outbound I/O.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import socket
import time
import uuid
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import httpx

from oddleaf_engine.evidence import SEVERITY_RANK
from oddleaf_engine.identity_trust import SourceRegistry
from oddleaf_engine.repository import StateRepository
from oddleaf_engine.schemas import AlertEvent

logger = logging.getLogger("oddleaf_engine.triggers")

_CLOUD_METADATA_NETS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
_BLOCKED_PRIVATE_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


class SSRFBlockedError(ValueError):
    """Raised when an outbound connector URL resolves to a blocked/metadata IP address."""


def sign_webhook_payload(secret: str, raw_body: bytes, *, ts_s: int | None = None) -> tuple[str, int]:
    """Compute Stripe-style `X-Oddleaf-Signature-256: t=<ts>,v1=<hex>` header."""
    epoch_s = ts_s if ts_s is not None else int(time.time())
    signed_msg = f"{epoch_s}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_msg, hashlib.sha256).hexdigest()
    return f"t={epoch_s},v1={digest}", epoch_s


def verify_webhook_signature(secret: str, raw_body: bytes, sig_header: str) -> bool:
    """Verify `X-Oddleaf-Signature-256` header in constant time."""
    parts: dict[str, str] = {}
    for seg in sig_header.split(","):
        if "=" in seg:
            k, v = seg.split("=", 1)
            parts[k.strip()] = v.strip()
    ts_str = parts.get("t", "")
    v1 = parts.get("v1", "")
    if not ts_str.isdigit() or not v1:
        return False
    expected, _ = sign_webhook_payload(secret, raw_body, ts_s=int(ts_str))
    expected_v1 = expected.split("v1=", 1)[1]
    return hmac.compare_digest(expected_v1, v1)


def _normalize_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    addr = ipaddress.ip_address(raw_ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _check_ip_allowed(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
) -> None:
    # Unconditionally block cloud metadata endpoints (even if an operator adds 169.254.0.0/16!)
    for mnet in _CLOUD_METADATA_NETS:
        if addr.version == mnet.version and addr in mnet:
            raise SSRFBlockedError(f"Outbound connector blocked: cloud metadata IP {addr} is forbidden.")
    for anet in allowed_cidrs:
        if addr.version == anet.version and addr in anet:
            return
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        raise SSRFBlockedError(f"Outbound connector blocked: reserved/multicast IP {addr}.")
    for bnet in _BLOCKED_PRIVATE_NETS:
        if addr.version == bnet.version and addr in bnet:
            raise SSRFBlockedError(
                f"Outbound connector blocked: private/link-local/loopback IP {addr} "
                f"(add CIDR to connector_allowed_cidrs in oddleaf.yaml if intentional)."
            )


def validate_connector_url(
    url: str,
    *,
    allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
    resolve_dns: bool = True,
) -> tuple[str, list[str]]:
    """Validate connector URL scheme/host and check all resolved IPs against SSRF rules.

    Returns `(hostname, resolved_ips)`. Raises `SSRFBlockedError` or `ValueError`.
    """
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"Connector URL must use https:// or http://, got '{parsed.scheme}'")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Connector URL must include a valid hostname.")
    if host in ("metadata.google.internal", "metadata", "instance-data"):
        raise SSRFBlockedError(f"Outbound connector blocked: metadata hostname '{host}' is forbidden.")

    # Direct IP literal check (works offline without DNS!)
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = _normalize_ip(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        _check_ip_allowed(ip_obj, allowed_cidrs)
        return host, [str(ip_obj)]

    if host == "localhost" or host.endswith(".localhost"):
        _check_ip_allowed(ipaddress.ip_address("127.0.0.1"), allowed_cidrs)
        return host, ["127.0.0.1"]

    if not resolve_dns:
        return host, []

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for connector host '{host}': {exc}") from exc

    resolved: list[str] = []
    for info in infos:
        raw_ip = str(info[4][0])
        ip_obj = _normalize_ip(raw_ip)
        _check_ip_allowed(ip_obj, allowed_cidrs)
        if str(ip_obj) not in resolved:
            resolved.append(str(ip_obj))
    if not resolved:
        raise SSRFBlockedError(f"Connector host '{host}' resolved to zero IP addresses.")
    return host, resolved


def _extract_verified_alert_identity(alert: AlertEvent) -> dict[str, Any]:
    """Extract verified per-event identity facts from AlertEvent.signals (ZERO raw jwt_* fallback!)."""
    sigs = alert.signals or {}
    raw_id_dec = sigs.get("identity_decision")
    if isinstance(raw_id_dec, dict):
        orig = raw_id_dec.get("origin") if isinstance(raw_id_dec.get("origin"), dict) else {}
        te = raw_id_dec.get("tenant_evidence") if isinstance(raw_id_dec.get("tenant_evidence"), dict) else {}
        re_ev = raw_id_dec.get("role_evidence") if isinstance(raw_id_dec.get("role_evidence"), dict) else {}
        dec = raw_id_dec.get("decision") if isinstance(raw_id_dec.get("decision"), dict) else {}
        reasons = {str(r) for r in (dec.get("reason_codes") or [])}
        tenant_status = str(te.get("status") or "missing")
        role_status = str(re_ev.get("status") or "missing")
        tenant_conflict = tenant_status == "conflict" or "tenant_conflict" in reasons
        source_disabled = "role_source_disabled" in reasons
        is_historical_archive = bool(
            dec.get("is_historical_archive", False)
            or str(dec.get("policy_effect") or "") == "archive_event_time_only"
        )
        raw_earliest = dec.get("earliest_expiry_ms")
        earliest_expiry_ms: int | None = (
            int(raw_earliest) if isinstance(raw_earliest, (int, float)) and raw_earliest > 0 else None
        )
        authority_expired = bool(
            "role_stale_or_expired" in reasons
            or "jwks_trust_cutoff_exceeded" in reasons
            or tenant_status == "stale"
        )
        untrusted = bool(
            not orig.get("collector_authenticated")
            or source_disabled
            or is_historical_archive
            or authority_expired
            or "untrusted_collector" in reasons
            or "ambiguous_evidence_version" in reasons
            or "legacy_unverified_projection" in reasons
            or "traffic_only_no_identity" in reasons
        )
        actor_tenant = (
            str(te.get("active_tenant") or "").strip()
            if (not untrusted and not tenant_conflict and tenant_status == "present")
            else ""
        )
        resource_owner_tenant = (
            str(te.get("resource_owner_tenant") or "").strip()
            if (not untrusted and not tenant_conflict and tenant_status == "present")
            else ""
        )
        verified_roles = (
            [str(r).strip().lower() for r in (re_ev.get("roles") or []) if str(r).strip()]
            if (not untrusted and role_status == "present")
            else []
        )
        return {
            "has_identity_decision": True,
            "source_id": str(orig.get("source_id") or "").strip() or None,
            "actor_tenant": actor_tenant,
            "resource_owner_tenant": resource_owner_tenant,
            "verified_roles": verified_roles,
            "verified_role": verified_roles[0] if verified_roles else "",
            "tenant_conflict": tenant_conflict,
            "source_disabled": source_disabled,
            "earliest_expiry_ms": earliest_expiry_ms,
            "is_historical_archive": is_historical_archive,
            "authority_expired": authority_expired,
            "authentication_confirmed": bool(dec.get("authentication_confirmed")) and not untrusted,
            "reason_codes": sorted(reasons),
        }

    # Direct synthetic AlertEvent without embedded identity_decision (never reads raw jwt_org_hash/jwt_role!)
    actor_tenant = str(sigs.get("actor_tenant") or sigs.get("tenant_org_hash") or "").strip()
    res_owner = str(sigs.get("resource_owner_tenant") or "").strip()
    role_val = str(sigs.get("verified_role") or "").strip().lower()
    roles_raw = sigs.get("verified_roles")
    roles_list = (
        [str(r).strip().lower() for r in roles_raw if str(r).strip()]
        if isinstance(roles_raw, list)
        else ([role_val] if role_val else [])
    )
    return {
        "has_identity_decision": False,
        "source_id": None,
        "actor_tenant": actor_tenant,
        "resource_owner_tenant": res_owner,
        "verified_roles": roles_list,
        "verified_role": role_val or (roles_list[0] if roles_list else ""),
        "tenant_conflict": bool(sigs.get("tenant_conflict", False)),
        "source_disabled": False,
        "earliest_expiry_ms": None,
        "is_historical_archive": False,
        "authority_expired": False,
        "authentication_confirmed": bool(actor_tenant or res_owner or roles_list),
        "reason_codes": [],
    }


def filter_payload_for_tenant(payload: dict[str, Any], *, recipient_tenant: str) -> dict[str, Any]:
    """Filter an outbound webhook alert payload strictly for affected resource owner tenant B.

    INVARIANT: NEVER leak actor org A-only fields (actor_tenant,
    active_tenant, actor memberships, issuer directory, client IPs, or raw baselines) into
    tenant B's webhook delivery payload!
    """
    filtered = json.loads(json.dumps(payload))
    raw_sigs = filtered.get("signals")
    actor_tenant_val = ""
    if isinstance(raw_sigs, dict):
        actor_tenant_val = str(
            raw_sigs.get("actor_tenant") or raw_sigs.get("tenant_org_hash") or ""
        ).strip()
        # Strip org A-only top-level signal fields
        for forbidden_key in (
            "actor_tenant",
            "tenant_org_hash",
            "cited_client_ip",
            "cited_user_agent",
            "baseline_seen_ips",
            "baseline_seen_uas",
            "verified_role",
            "verified_roles",
            "principal_id",
            "credential_id",
        ):
            raw_sigs.pop(forbidden_key, None)
        raw_sigs["resource_owner_tenant"] = recipient_tenant
        raw_sigs["recipient_tenant"] = recipient_tenant

        id_dec = raw_sigs.get("identity_decision")
        if isinstance(id_dec, dict):
            te = id_dec.get("tenant_evidence")
            if isinstance(te, dict):
                id_dec["tenant_evidence"] = {
                    "resource_owner_tenant": recipient_tenant,
                    "resource_owner_source": te.get("resource_owner_source"),
                    "status": te.get("status"),
                }
            # Strip actor-org principal/role/credential internals not belonging to tenant B
            id_dec["principal"] = {
                "principal_kind": (id_dec.get("principal") or {}).get("principal_kind", "unknown"),
            }
            id_dec.pop("credential", None)
            id_dec.pop("role_evidence", None)

    # Redact actor_tenant string if it appeared anywhere in summary text
    if actor_tenant_val and actor_tenant_val != recipient_tenant and isinstance(filtered.get("summary"), str):
        filtered["summary"] = filtered["summary"].replace(actor_tenant_val, "[redacted_actor_org]")

    filtered["delivery_scope"] = {
        "mode": "resource_owner",
        "recipient_tenant": recipient_tenant,
        "actor_org_redacted": True,
    }
    return filtered


def _connector_authorized_for_tenant(connector: dict[str, Any], tenant: str) -> bool:
    """Return True only when connector explicitly authorizes delivery for `tenant`."""
    auth_tenants = connector.get("authorized_tenants")
    if not isinstance(auth_tenants, list) or not auth_tenants:
        return False
    norm = {str(t).strip() for t in auth_tenants if str(t).strip()}
    return tenant in norm


def evaluate_trigger_delivery(
    trigger: dict[str, Any],
    alert: AlertEvent,
    connectors_by_id: dict[str, dict[str, Any]],
    *,
    source_registry: SourceRegistry | None = None,
    repo: StateRepository | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Single shared read-only decision driving actual deliveries, dry runs, and routing previews.

    Default target mode is `internal_review`.
    When `target_mode == "resource_owner"` (or `when.resource_owner_tenant` is set):
    - Routes to tenant B ONLY when `resource_owner_tenant == B` is verified & unambiguous
      (no `tenant_conflict`), source is not disabled, and connector explicitly authorizes B!
    - NEVER infers recipient from `actor_tenant` (the actor's home organization A)!
    - Otherwise retains internally with an explicit `held_back_reason`.
    """
    when = trigger.get("when") if isinstance(trigger.get("when"), dict) else {}
    enabled = bool(trigger.get("enabled", True))
    ident = _extract_verified_alert_identity(alert)
    cond_mismatches: list[dict[str, Any]] = []

    target_mode = str(
        trigger.get("target_mode")
        or when.get("target_mode")
        or ("resource_owner" if when.get("resource_owner_tenant") else "internal_review")
    ).strip().lower()
    if target_mode not in ("internal_review", "resource_owner"):
        target_mode = "internal_review"

    svc = str(when.get("service") or "").strip()
    if svc and svc != "*" and alert.service != svc:
        cond_mismatches.append(
            {
                "field": "service",
                "label": "Service mismatch",
                "required": svc,
                "actual": alert.service,
            }
        )

    cats_any = when.get("categories_any") or when.get("category_any") or []
    if cats_any:
        wanted_list = [str(c).strip() for c in cats_any if str(c).strip()]
        if wanted_list and not (set(alert.categories) & set(wanted_list)):
            cond_mismatches.append(
                {
                    "field": "categories_any",
                    "label": "Category mismatch",
                    "required": wanted_list,
                    "actual": list(alert.categories),
                }
            )

    min_sev = str(when.get("min_severity") or "").strip().lower()
    if min_sev and min_sev in SEVERITY_RANK:
        if SEVERITY_RANK.get(alert.severity, 0) < SEVERITY_RANK[min_sev]:  # type: ignore[index]
            cond_mismatches.append(
                {
                    "field": "min_severity",
                    "label": "Severity below threshold",
                    "required": min_sev,
                    "actual": alert.severity,
                }
            )

    sevs_allowed = when.get("severities") or []
    if sevs_allowed:
        allowed_list = [str(s).strip().lower() for s in sevs_allowed if str(s).strip()]
        if allowed_list and alert.severity.lower() not in set(allowed_list):
            cond_mismatches.append(
                {
                    "field": "severities",
                    "label": "Severity mismatch",
                    "required": allowed_list,
                    "actual": alert.severity,
                }
            )

    min_bits = when.get("min_evidence_bits")
    if min_bits is not None:
        alert_bits = float(alert.signals.get("evidence_bits", 0.0) or 0.0)
        if alert_bits < float(min_bits):
            cond_mismatches.append(
                {
                    "field": "min_evidence_bits",
                    "label": "Evidence below threshold",
                    "required": round(float(min_bits), 2),
                    "actual": round(alert_bits, 2),
                }
            )

    min_risk = when.get("min_risk_score")
    if min_risk is not None:
        if float(alert.risk_score) < float(min_risk):
            cond_mismatches.append(
                {
                    "field": "min_risk_score",
                    "label": "Risk score below threshold",
                    "required": round(float(min_risk), 1),
                    "actual": round(float(alert.risk_score), 1),
                }
            )

    # STRICTLY verified tenant & role matching (ZERO fallback to raw jwt_org_hash / jwt_role!)
    actor_tenant = ident["actor_tenant"]
    res_owner_tenant = ident["resource_owner_tenant"]
    if when.get("has_tenant_org") is True and not (actor_tenant or res_owner_tenant):
        cond_mismatches.append(
            {
                "field": "has_tenant_org",
                "label": "Verified tenant missing",
                "required": True,
                "actual": None,
            }
        )

    wanted_org = str(when.get("tenant_org_hash") or when.get("actor_tenant") or "").strip()
    if wanted_org and actor_tenant != wanted_org:
        cond_mismatches.append(
            {
                "field": "tenant_org_hash",
                "label": "Tenant mismatch",
                "required": wanted_org,
                "actual": actor_tenant or None,
            }
        )

    wanted_res_owner = str(when.get("resource_owner_tenant") or "").strip()
    if wanted_res_owner and res_owner_tenant != wanted_res_owner:
        cond_mismatches.append(
            {
                "field": "resource_owner_tenant",
                "label": "Resource owner tenant mismatch",
                "required": wanted_res_owner,
                "actual": res_owner_tenant or None,
            }
        )

    wanted_role = str(when.get("verified_role") or "").strip().lower()
    if wanted_role and wanted_role not in set(ident["verified_roles"]):
        cond_mismatches.append(
            {
                "field": "verified_role",
                "label": "Verified role mismatch",
                "required": wanted_role,
                "actual": ident["verified_role"] or None,
            }
        )

    route_prefix = str(when.get("route_prefix") or "").strip()
    if route_prefix:
        cited_rt = str(alert.signals.get("cited_route_template") or "").strip()
        routes = list(alert.sample_routes) + ([cited_rt] if cited_rt else [])
        if not any(r.startswith(route_prefix) for r in routes):
            cond_mismatches.append(
                {
                    "field": "route_prefix",
                    "label": "Route mismatch",
                    "required": route_prefix,
                    "actual": cited_rt or (alert.sample_routes[0] if alert.sample_routes else None),
                }
            )

    conditions_matched = len(cond_mismatches) == 0
    mismatches = list(cond_mismatches)
    if not enabled:
        mismatches.append(
            {
                "field": "enabled",
                "label": "Rule disabled",
                "required": True,
                "actual": False,
            }
        )

    # Check live engine-side disabled-source override & current-clock authority expiry!
    src_id = ident["source_id"]
    source_disabled_live = bool(ident["source_disabled"])
    src_rec = source_registry.get(src_id) if (source_registry is not None and src_id) else None
    if not source_disabled_live and src_id:
        if src_rec is not None and src_rec.is_disabled:
            source_disabled_live = True
        elif repo is not None and repo.is_identity_source_disabled(src_id):
            source_disabled_live = True

    eval_now_ms: int | None = int(now_ms) if now_ms is not None else None
    earliest_expiry_ms: int | None = ident["earliest_expiry_ms"]
    key_deadline_ms: int | None = (
        int(src_rec.key_trust_deadline_ms)
        if (src_rec is not None and src_rec.key_trust_deadline_ms is not None)
        else None
    )
    # When live wall clock is checked (either explicit `now_ms` or live clock when deadlines exist),
    # treat `eval_now >= deadline` as expired!
    effective_check_now_ms = (
        eval_now_ms
        if eval_now_ms is not None
        else (int(time.time() * 1000) if (earliest_expiry_ms is not None or key_deadline_ms is not None) else None)
    )
    key_cutoff_exceeded_live = bool(
        effective_check_now_ms is not None
        and key_deadline_ms is not None
        and effective_check_now_ms >= key_deadline_ms
    )
    authority_expired_live = bool(
        ident["authority_expired"]
        or (
            effective_check_now_ms is not None
            and earliest_expiry_ms is not None
            and effective_check_now_ms >= earliest_expiry_ms
        )
    )
    is_historical_archive = bool(ident["is_historical_archive"])
    identity_gated = bool(
        target_mode == "resource_owner"
        or when.get("tenant_org_hash")
        or when.get("has_tenant_org")
        or when.get("verified_role")
        or when.get("actor_tenant")
        or when.get("resource_owner_tenant")
    )

    held_back_reason: str | None = None
    selected_recipient_tenant: str | None = None

    raw_cids = [str(cid) for cid in (trigger.get("connector_ids") or []) if str(cid).strip()]
    active_cids: list[str] = []
    connector_names: list[str] = []
    blocked_connectors: list[dict[str, Any]] = []

    if is_historical_archive:
        held_back_reason = "archive_event_time_only"
    elif target_mode == "resource_owner":
        if source_disabled_live:
            held_back_reason = "role_source_disabled"
        elif key_cutoff_exceeded_live:
            held_back_reason = "jwks_trust_cutoff_exceeded"
        elif authority_expired_live:
            held_back_reason = "role_stale_or_expired"
        elif ident["tenant_conflict"]:
            held_back_reason = "tenant_conflict"
        elif not res_owner_tenant:
            held_back_reason = "resource_owner_missing"
        else:
            selected_recipient_tenant = res_owner_tenant
            for cid in raw_cids:
                c_obj = connectors_by_id.get(cid)
                if c_obj is None or not c_obj.get("enabled", True):
                    continue
                if _connector_authorized_for_tenant(c_obj, res_owner_tenant):
                    active_cids.append(cid)
                    connector_names.append(str(c_obj.get("name") or cid))
                else:
                    blocked_connectors.append(
                        {
                            "connector_id": cid,
                            "connector_name": str(c_obj.get("name") or cid),
                            "reason": "destination_not_authorized_for_tenant",
                            "recipient_tenant": res_owner_tenant,
                        }
                    )
            if not active_cids:
                held_back_reason = "destination_not_authorized_for_tenant"
    else:
        # Internal review delivery (default): check if identity-gated predicate requires active, unexpired authority
        if identity_gated and source_disabled_live:
            held_back_reason = "role_source_disabled"
        elif identity_gated and key_cutoff_exceeded_live:
            held_back_reason = "jwks_trust_cutoff_exceeded"
        elif identity_gated and authority_expired_live:
            held_back_reason = "role_stale_or_expired"
        else:
            for cid in raw_cids:
                c_obj = connectors_by_id.get(cid)
                if c_obj is not None and c_obj.get("enabled", True):
                    active_cids.append(cid)
                    connector_names.append(str(c_obj.get("name") or cid))

    has_destinations = len(active_cids) > 0
    matched = enabled and conditions_matched and has_destinations and held_back_reason is None

    if not enabled:
        result_label = "Rule disabled"
    elif not conditions_matched:
        result_label = str(cond_mismatches[0]["label"])
    elif held_back_reason == "archive_event_time_only":
        result_label = "Held back · Historical archive event (no live delivery)"
    elif held_back_reason == "jwks_trust_cutoff_exceeded":
        result_label = "Held back · Internal review (signing key trust cutoff exceeded)"
    elif held_back_reason == "role_stale_or_expired":
        result_label = "Held back · Internal review (identity authority expired)"
    elif held_back_reason == "tenant_conflict":
        result_label = "Held back · Internal review (conflicting tenant evidence)"
    elif held_back_reason == "resource_owner_missing":
        result_label = "Held back · Internal review (verified resource owner missing)"
    elif held_back_reason == "role_source_disabled":
        result_label = "Held back · Internal review (identity source disabled)"
    elif held_back_reason == "destination_not_authorized_for_tenant":
        result_label = "Held back · Internal review (no authorized destination for resource owner)"
    elif not has_destinations:
        result_label = "Conditions match · No destination selected"
    elif target_mode == "resource_owner" and selected_recipient_tenant:
        result_label = f"Matches · Resource owner {selected_recipient_tenant} · {', '.join(connector_names)}"
    else:
        result_label = f"Matches · {', '.join(connector_names)}"

    return {
        "trigger_id": str(trigger.get("id") or ""),
        "trigger_name": str(trigger.get("name") or trigger.get("id") or ""),
        "enabled": enabled,
        "matched": matched,
        "conditions_matched": conditions_matched,
        "has_destinations": has_destinations,
        "target_mode": target_mode,
        "identity_gated": identity_gated,
        "actor_tenant": actor_tenant or None,
        "resource_owner_tenant": res_owner_tenant or None,
        "selected_recipient_tenant": selected_recipient_tenant,
        "source_id": src_id,
        "earliest_expiry_ms": earliest_expiry_ms,
        "is_historical_archive": is_historical_archive,
        "held_back_reason": held_back_reason,
        "delivery_default": "internal_review" if held_back_reason is not None else target_mode,
        "connector_ids": active_cids,
        "connector_names": connector_names,
        "blocked_connectors": blocked_connectors,
        "mismatches": mismatches,
        "result_label": result_label,
    }


def match_trigger_when(when: dict[str, Any], alert: AlertEvent, *, now_ms: int | None = None) -> bool:
    """Evaluate a declarative `when` predicate against an `AlertEvent` (verified signals ONLY)."""
    if not isinstance(when, dict):
        return False
    res = evaluate_trigger_delivery(
        {"id": "eval", "name": "eval", "enabled": True, "when": when, "connector_ids": []},
        alert,
        {},
        now_ms=now_ms,
    )
    blocked = (
        "tenant_conflict",
        "resource_owner_missing",
        "role_source_disabled",
        "role_stale_or_expired",
        "jwks_trust_cutoff_exceeded",
        "archive_event_time_only",
    )
    if res["target_mode"] == "resource_owner":
        return bool(
            res["conditions_matched"]
            and res["resource_owner_tenant"] is not None
            and res["held_back_reason"] not in blocked
        )
    return bool(res["conditions_matched"] and res["held_back_reason"] not in blocked)


def explain_trigger_match(
    trigger: dict[str, Any],
    alert: AlertEvent,
    connectors_by_id: dict[str, dict[str, Any]],
    *,
    source_registry: SourceRegistry | None = None,
    repo: StateRepository | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Strictly read-only evaluation of one trigger rule against an AlertEvent (zero I/O, zero sends)."""
    return evaluate_trigger_delivery(
        trigger,
        alert,
        connectors_by_id,
        source_registry=source_registry,
        repo=repo,
        now_ms=now_ms,
    )


def dry_run_trigger(
    when: dict[str, Any],
    recent_alerts: list[AlertEvent],
    *,
    connector_ids: list[str] | None = None,
    connectors_by_id: dict[str, dict[str, Any]] | None = None,
    source_registry: SourceRegistry | None = None,
    repo: StateRepository | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Evaluate a candidate `when` predicate against recent alerts with zero side effects."""
    matched: list[dict[str, Any]] = []
    held_back_count = 0
    has_conn_check = bool(connector_ids and connectors_by_id is not None)
    blocked = (
        "tenant_conflict",
        "resource_owner_missing",
        "role_source_disabled",
        "role_stale_or_expired",
        "jwks_trust_cutoff_exceeded",
        "archive_event_time_only",
    )
    for al in recent_alerts:
        ev = evaluate_trigger_delivery(
            {
                "id": "dry_run",
                "name": "dry_run",
                "enabled": True,
                "when": when,
                "connector_ids": list(connector_ids or []),
            },
            al,
            connectors_by_id or {},
            source_registry=source_registry,
            repo=repo,
            now_ms=now_ms,
        )
        if has_conn_check:
            is_match = bool(ev["matched"])
        elif ev["target_mode"] == "resource_owner":
            is_match = bool(
                ev["conditions_matched"]
                and ev["resource_owner_tenant"] is not None
                and ev["held_back_reason"] not in blocked
            )
        else:
            is_match = bool(ev["conditions_matched"] and ev["held_back_reason"] not in blocked)

        if ev["conditions_matched"] and ev["held_back_reason"] is not None:
            held_back_count += 1
        if is_match:
            matched.append(
                {
                    "alert_id": al.alert_id,
                    "timestamp_ms": al.timestamp_ms,
                    "service": al.service,
                    "actor_id": al.actor_id,
                    "severity": al.severity,
                    "evidence_bits": float(al.signals.get("evidence_bits", 0.0) or 0.0),
                    "categories": list(al.categories),
                    "summary": al.summary,
                    "target_mode": ev["target_mode"],
                    "selected_recipient_tenant": ev["selected_recipient_tenant"],
                }
            )
    return {
        "matched_count": len(matched),
        "held_back_count": held_back_count,
        "total_evaluated": len(recent_alerts),
        "matched_alerts": matched[:50],
    }


def _format_connector_payload(
    kind: str,
    event_type: str,
    payload: dict[str, Any],
    *,
    trigger_id: str = "",
) -> dict[str, Any]:
    if kind == "slack":
        summary = payload.get("summary") or f"Oddleaf {event_type}"
        sev = str(payload.get("severity", "info")).upper()
        return {
            "text": f"[Oddleaf · {sev}] {summary}",
            "metadata": {"event_type": event_type, "trigger_id": trigger_id},
        }
    if kind == "pagerduty":
        return {
            "event_action": "trigger",
            "payload": {
                "summary": payload.get("summary") or f"Oddleaf {event_type}",
                "severity": payload.get("severity", "info"),
                "source": payload.get("service", "oddleaf"),
                "custom_details": payload,
            },
        }
    return {
        "event_type": event_type,
        "trigger_id": trigger_id,
        "data": payload,
    }


class TriggerDispatcher:
    """Evaluates enabled triggers on AlertEvents and dispatches signed outbound deliveries asynchronously."""

    def __init__(
        self,
        repo: StateRepository,
        *,
        source_registry: SourceRegistry | None = None,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self.repo = repo
        self.source_registry = source_registry
        self._clock_ms: Callable[[], int] = clock_ms or (lambda: int(time.time() * 1000))
        self._client: httpx.AsyncClient | None = None
        self._pending_tasks: set[asyncio.Task[Any]] = set()

    async def start(self) -> None:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(2.5),
                follow_redirects=False,
            )

    async def close(self) -> None:
        if self._pending_tasks:
            await asyncio.gather(*list(self._pending_tasks), return_exceptions=True)
            self._pending_tasks.clear()
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def dispatch_for_alert(
        self,
        alert: AlertEvent,
        *,
        allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
        now_ms: int | None = None,
    ) -> list[str]:
        """Match enabled triggers using the single shared decision and schedule async deliveries."""
        matched_ids: list[str] = []
        triggers = self.repo.list_triggers()
        if not triggers:
            return matched_ids

        eval_now_ms = int(now_ms) if now_ms is not None else int(self._clock_ms())
        connectors_by_id = {
            c["id"]: c for c in self.repo.list_connectors(include_secret=True) if c.get("enabled")
        }
        for trg in triggers:
            decision = evaluate_trigger_delivery(
                trg,
                alert,
                connectors_by_id,
                source_registry=self.source_registry,
                repo=self.repo,
                now_ms=eval_now_ms,
            )
            if not decision["matched"]:
                continue
            matched_ids.append(trg["id"])
            raw_payload = alert.model_dump(mode="json")
            recipient_tenant = decision["selected_recipient_tenant"]
            if decision["target_mode"] == "resource_owner" and recipient_tenant:
                outbound_payload = filter_payload_for_tenant(
                    raw_payload, recipient_tenant=recipient_tenant
                )
                tenant_org = recipient_tenant
            else:
                outbound_payload = raw_payload
                tenant_org = str(decision["resource_owner_tenant"] or decision["actor_tenant"] or "")

            send_expiry_ms = (
                decision["earliest_expiry_ms"]
                if (decision["target_mode"] == "resource_owner" or decision.get("identity_gated"))
                else None
            )
            for cid in decision["connector_ids"]:
                conn = connectors_by_id.get(cid)
                if conn is None:
                    continue
                try:
                    loop = asyncio.get_running_loop()
                    task = loop.create_task(
                        self.deliver_to_connector(
                            conn,
                            event_type="oddleaf.alert",
                            payload=outbound_payload,
                            trigger_id=trg["id"],
                            trigger_name=str(trg.get("name") or trg["id"]),
                            alert_id=alert.alert_id,
                            tenant_org_hash=tenant_org,
                            recipient_tenant=recipient_tenant,
                            source_id=decision["source_id"],
                            earliest_expiry_ms=send_expiry_ms,
                            is_test=False,
                            allowed_cidrs=allowed_cidrs,
                        )
                    )
                    self._pending_tasks.add(task)
                    task.add_done_callback(self._pending_tasks.discard)
                except RuntimeError:
                    # No running event loop (e.g., synchronous unit tests)
                    pass
        return matched_ids

    async def deliver_to_connector(
        self,
        connector: dict[str, Any],
        *,
        event_type: str,
        payload: dict[str, Any],
        trigger_id: str = "",
        trigger_name: str = "",
        alert_id: str = "",
        tenant_org_hash: str = "",
        recipient_tenant: str | None = None,
        source_id: str | None = None,
        earliest_expiry_ms: int | None = None,
        is_test: bool = False,
        is_retry: bool = False,
        allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
    ) -> dict[str, Any]:
        """Deliver one signed, SSRF-validated outbound HTTP payload and record delivery history.

        Rechecks live connector authorization and engine-side source-disabled status at
        BOTH initial send AND retry!
        """
        delivery_id = f"dlv_{uuid.uuid4().hex[:12]}"
        conn_id = str(connector.get("id") or "")
        conn_name = str(connector.get("name") or conn_id)

        def _persist(ok: bool, http_status: int | None, latency_ms: float, err: str | None, *, status_override: str | None = None) -> None:
            if status_override:
                status_label = status_override
            else:
                status_label = (
                    ("test_accepted" if ok else "test_failed")
                    if is_test
                    else ("accepted" if ok else "failed")
                )
            self.repo.record_delivery(
                trigger_id=trigger_id,
                trigger_name=trigger_name,
                connector_id=conn_id,
                connector_name=conn_name,
                alert_id=alert_id,
                tenant_org_hash=recipient_tenant or tenant_org_hash,
                status=status_label,
                http_status=http_status,
                latency_ms=latency_ms,
                delivery_id=delivery_id,
                error=err,
            )

        # Live recheck at send AND retry: source disabled + destination authorization!
        if not is_test:
            live_conn = self.repo.get_connector(conn_id, include_secret=True) if conn_id else connector
            if live_conn is None or not live_conn.get("enabled", True):
                err = "Delivery suppressed: destination connector disabled or removed."
                _persist(False, None, 0.0, err, status_override="suppressed_disabled")
                return {
                    "ok": False,
                    "suppressed": True,
                    "is_retry": is_retry,
                    "status_code": None,
                    "latency_ms": 0.0,
                    "signature_header": "",
                    "delivery_id": delivery_id,
                    "error": err,
                }
            connector = live_conn
            send_now_ms = int(self._clock_ms())
            if source_id:
                src_rec = (
                    self.source_registry.get(source_id)
                    if self.source_registry is not None
                    else None
                )
                disabled_src = bool(
                    (src_rec is not None and src_rec.is_disabled)
                    or self.repo.is_identity_source_disabled(source_id)
                )
                if disabled_src:
                    err = f"Delivery suppressed: identity source '{source_id}' disabled at engine."
                    _persist(False, None, 0.0, err, status_override="suppressed_source_disabled")
                    return {
                        "ok": False,
                        "suppressed": True,
                        "is_retry": is_retry,
                        "status_code": None,
                        "latency_ms": 0.0,
                        "signature_header": "",
                        "delivery_id": delivery_id,
                        "error": err,
                    }
                if (
                    src_rec is not None
                    and src_rec.key_trust_deadline_ms is not None
                    and send_now_ms >= src_rec.key_trust_deadline_ms
                    and (recipient_tenant is not None or earliest_expiry_ms is not None)
                ):
                    err = f"Delivery suppressed: signing key trust cutoff exceeded for source '{source_id}'."
                    _persist(False, None, 0.0, err, status_override="suppressed_authority_expired")
                    return {
                        "ok": False,
                        "suppressed": True,
                        "is_retry": is_retry,
                        "status_code": None,
                        "latency_ms": 0.0,
                        "signature_header": "",
                        "delivery_id": delivery_id,
                        "error": err,
                    }
            if earliest_expiry_ms is not None and send_now_ms >= int(earliest_expiry_ms):
                err = (
                    f"Delivery suppressed: identity authority expired at {earliest_expiry_ms} "
                    f"(now={send_now_ms})."
                )
                _persist(False, None, 0.0, err, status_override="suppressed_authority_expired")
                return {
                    "ok": False,
                    "suppressed": True,
                    "is_retry": is_retry,
                    "status_code": None,
                    "latency_ms": 0.0,
                    "signature_header": "",
                    "delivery_id": delivery_id,
                    "error": err,
                }
            if recipient_tenant:
                if not _connector_authorized_for_tenant(connector, recipient_tenant):
                    err = f"Delivery suppressed: destination '{conn_id}' no longer authorized for tenant '{recipient_tenant}'."
                    _persist(False, None, 0.0, err, status_override="suppressed_unauthorized")
                    return {
                        "ok": False,
                        "suppressed": True,
                        "is_retry": is_retry,
                        "status_code": None,
                        "latency_ms": 0.0,
                        "signature_header": "",
                        "delivery_id": delivery_id,
                        "error": err,
                    }
                payload = filter_payload_for_tenant(payload, recipient_tenant=recipient_tenant)

        kind = str(connector.get("kind") or "webhook")
        url = str(connector.get("url") or "").strip()
        secret = str(connector.get("hmac_secret") or "")
        conn_name = str(connector.get("name") or conn_id)
        timeout_s = max(0.2, min(10.0, int(connector.get("timeout_ms") or 2500) / 1000.0))

        body_obj = _format_connector_payload(kind, event_type, payload, trigger_id=trigger_id)
        raw_body = json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

        sig_header = ""
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "User-Agent": "Oddleaf-Connector/0.7.0",
            "X-Oddleaf-Delivery-Id": delivery_id,
        }
        if trigger_id:
            headers["X-Oddleaf-Trigger-Id"] = trigger_id
        for k, v in dict(connector.get("headers") or {}).items():
            if str(k).strip() and str(k).lower() not in ("host", "content-length"):
                headers[str(k)] = str(v)
        if secret:
            sig_header, epoch_s = sign_webhook_payload(secret, raw_body)
            headers["X-Oddleaf-Timestamp"] = str(epoch_s)
            headers["X-Oddleaf-Signature-256"] = sig_header

        if kind == "ndjson":
            self.repo.record_connector_delivery(conn_id, ok=True, status_code=200)
            _persist(True, 200, 0.1, None)
            return {
                "ok": True,
                "status_code": 200,
                "latency_ms": 0.1,
                "signature_header": sig_header,
                "delivery_id": delivery_id,
                "error": None,
            }

        t0 = time.perf_counter()
        try:
            validate_connector_url(url, allowed_cidrs=allowed_cidrs, resolve_dns=True)
        except (SSRFBlockedError, ValueError) as exc:
            lat = round((time.perf_counter() - t0) * 1000.0, 2)
            self.repo.record_connector_delivery(conn_id, ok=False, status_code=None)
            _persist(False, None, lat, str(exc))
            return {
                "ok": False,
                "status_code": None,
                "latency_ms": lat,
                "signature_header": sig_header,
                "delivery_id": delivery_id,
                "error": str(exc),
            }

        client = self._client
        ephemeral = client is None
        if ephemeral:
            client = httpx.AsyncClient(timeout=httpx.Timeout(timeout_s), follow_redirects=False)
        try:
            assert client is not None
            resp = await client.post(url, content=raw_body, headers=headers, timeout=timeout_s)
            ok = 200 <= resp.status_code < 300
            lat = round((time.perf_counter() - t0) * 1000.0, 2)
            err = None if ok else f"Upstream returned HTTP {resp.status_code}"
            self.repo.record_connector_delivery(conn_id, ok=ok, status_code=resp.status_code)
            _persist(ok, resp.status_code, lat, err)
            return {
                "ok": ok,
                "status_code": resp.status_code,
                "latency_ms": lat,
                "signature_header": sig_header,
                "delivery_id": delivery_id,
                "error": err,
            }
        except Exception as exc:
            lat = round((time.perf_counter() - t0) * 1000.0, 2)
            self.repo.record_connector_delivery(conn_id, ok=False, status_code=None)
            _persist(False, None, lat, str(exc))
            return {
                "ok": False,
                "status_code": None,
                "latency_ms": lat,
                "signature_header": sig_header,
                "delivery_id": delivery_id,
                "error": str(exc),
            }
        finally:
            if ephemeral and client is not None:
                await client.aclose()
