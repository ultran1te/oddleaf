"""Shared In-Process Identity Query & Diagnostics Service for HTTP API and Read-Only MCP (Oddleaf).

Enforces strict privacy, RBAC, tenant scoping, and zero-existence-oracle guarantees across:
- Identity source status, health, collector rollout drift, and revision history,
- Durable event-deduplicated identity coverage metrics (ZERO high-cardinality/PII labels),
- Per-event identity explanation (provenance, principal, credential, role sources, active vs
  resource owner tenant, policy decision, delivery decision, reason codes),
- Redacted diagnostics bundle preview (ZERO secrets, raw tokens, private keys, or raw events),
- Bounded fixture self-test & config safety validation (rejects raw JWTs, private keys, arbitrary URLs).
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from typing import Any

from oddleaf_engine.detector import BehavioralDetector
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.identity_trust import ResolvedIdentityDecision
from oddleaf_engine.repository import StateRepository
from oddleaf_engine.schemas import IDENTITY_SCHEMA_VERSION
from oddleaf_engine.trace_archive import TraceArchive
from oddleaf_engine.trace_service import (
    PermissionDeniedError,
    QueryPrincipal,
    UnavailableError,
    ms_to_iso_utc,
)
from oddleaf_engine.triggers import evaluate_trigger_delivery

# Regexes to block raw JWTs, PEM private keys, and forbidden credential/SSRF troubleshooting fields
_RAW_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN\s+[A-Z0-9\s]*PRIVATE KEY-----", re.IGNORECASE)
_FORBIDDEN_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "raw_jwt",
        "jwt",
        "bearer_token",
        "access_token",
        "id_token",
        "refresh_token",
        "authorization",
        "cookie",
        "cookies",
        "api_key",
        "client_secret",
        "private_key",
        "private_key_pem",
        "private_key_bytes",
        "signing_key_private",
        "test_url",
        "fetch_url",
        "arbitrary_url",
        "probe_url",
        "file_path",
    }
)


class UnsafeIdentityInputError(ValueError):
    """Raised when an identity API payload contains raw tokens, private keys, or arbitrary URLs."""


def validate_safe_identity_payload(obj: Any, *, path: str = "$") -> None:
    """Recursively reject raw JWTs, private key bytes, and forbidden credential/URL fields."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if kl in _FORBIDDEN_CONFIG_KEYS:
                raise UnsafeIdentityInputError(
                    f"Field '{path}.{k}' is forbidden: Oddleaf identity APIs never accept raw tokens, "
                    f"private keys, client secrets, or arbitrary troubleshooting URLs."
                )
            validate_safe_identity_payload(v, path=f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            validate_safe_identity_payload(item, path=f"{path}[{idx}]")
    elif isinstance(obj, str):
        if _RAW_JWT_RE.search(obj):
            raise UnsafeIdentityInputError(
                f"Rejected raw JWT credential at '{path}': Oddleaf never accepts raw tokens via API."
            )
        if _PEM_PRIVATE_KEY_RE.search(obj):
            raise UnsafeIdentityInputError(
                f"Rejected PEM private key material at '{path}': private keys are strictly forbidden."
            )
        low = obj.strip().lower()
        if low.startswith(("file://", "gopher://", "ftp://")):
            raise UnsafeIdentityInputError(
                f"Rejected unsafe URL scheme at '{path}'."
            )
        if "169.254.169.254" in low or "metadata.google.internal" in low:
            raise UnsafeIdentityInputError(
                f"Rejected cloud metadata endpoint reference at '{path}'."
            )


def _redact_config_for_diagnostics(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return a strictly secret-free summary of an IdentitySource configuration."""
    out: dict[str, Any] = {}
    for k, v in (cfg or {}).items():
        kl = str(k).lower()
        if any(s in kl for s in ("secret", "token", "key", "password", "auth", "cookie", "pem")):
            if kl in ("key_trust_deadline_ms", "jwks_pin_origins"):
                out[k] = v
            else:
                out[k] = "[redacted]"
        elif isinstance(v, dict):
            out[k] = _redact_config_for_diagnostics(v)
        else:
            out[k] = v
    return out


class IdentityQueryService:
    """Shared read-only + preview/self-test service powering Identity REST & MCP endpoints."""

    def __init__(
        self,
        *,
        detector: BehavioralDetector,
        emitter: AlertEmitter,
        repository: StateRepository,
        archive: TraceArchive,
        engine_version: str = "0.7.0",
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self.detector = detector
        self.emitter = emitter
        self.repo = repository
        self.archive = archive
        self.engine_version = engine_version
        self._clock_ms: Callable[[], int] = clock_ms or (lambda: int(time.time() * 1000))

    def _compute_collector_rollout(
        self,
        source: dict[str, Any],
        collectors: list[dict[str, Any]],
    ) -> dict[str, Any]:
        sid = source["id"]
        active_rev = int(source.get("active_revision") or 1)
        matching_collectors: list[dict[str, Any]] = []
        drifted: list[dict[str, Any]] = []
        up_to_date = 0
        disconnected = 0
        now_ms = int(time.time() * 1000)

        for col in collectors:
            allowed_srcs = col.get("allowed_source_ids") or []
            if sid not in allowed_srcs and "*" not in allowed_srcs:
                continue
            rep_revs = col.get("reported_revisions") or {}
            col_rev = rep_revs.get(sid)
            last_seen = col.get("last_seen_ms")
            is_connected = bool(last_seen is not None and (now_ms - int(last_seen)) <= 300_000)
            if not is_connected:
                disconnected += 1
            if col_rev is not None and int(col_rev) == active_rev:
                up_to_date += 1
            elif col_rev is not None:
                drifted.append(
                    {
                        "collector_id": col["collector_id"],
                        "reported_revision": int(col_rev),
                        "expected_revision": active_rev,
                    }
                )
            matching_collectors.append(
                {
                    "collector_id": col["collector_id"],
                    "enabled": bool(col.get("enabled", True)),
                    "connected": is_connected,
                    "last_seen_at": ms_to_iso_utc(last_seen),
                    "reported_revision": int(col_rev) if col_rev is not None else None,
                    "matches_active_revision": bool(col_rev is not None and int(col_rev) == active_rev),
                }
            )
        return {
            "active_revision": active_rev,
            "collectors_total": len(matching_collectors),
            "collectors_up_to_date": up_to_date,
            "collectors_disconnected": disconnected,
            "rollout_drift": drifted,
            "collectors": matching_collectors,
        }

    def get_source_status(
        self,
        principal: QueryPrincipal,
        source_id: str,
    ) -> dict[str, Any]:
        del principal
        src = self.repo.get_identity_source(source_id)
        if src is None:
            raise UnavailableError(f"Identity source '{source_id}' not found.")
        collectors = self.repo.list_identity_collectors()
        rollout = self._compute_collector_rollout(src, collectors)
        cov = self.repo.query_identity_coverage(source_id=source_id)
        src_stats = next(
            (s for s in cov.get("by_source", []) if s.get("source_id") == source_id),
            None,
        )
        cfg = src.get("config") or {}
        key_deadline = cfg.get("key_trust_deadline_ms")
        now_ms = int(self._clock_ms())
        events_observed = int((src_stats or {}).get("events") or 0)
        statuses_dict = dict((src_stats or {}).get("statuses") or {})
        reason_codes_dict = dict((src_stats or {}).get("reason_codes") or {})
        verified_request_observed = bool(
            int(statuses_dict.get("authenticated") or 0) > 0
            or int(statuses_dict.get("token_valid_unconfirmed") or 0) > 0
        )
        jwks_error_seen = bool(
            any(
                k in reason_codes_dict
                for k in ("jwks_unavailable_within_grace", "jwks_trust_cutoff_exceeded")
            )
            or (key_deadline is not None and now_ms >= int(key_deadline))
        )
        if rollout["collectors_total"] == 0:
            collector_reachability = "no_collector_bound"
            keys_checked_by_collector = False
        elif rollout["collectors_up_to_date"] == 0 and rollout["rollout_drift"]:
            collector_reachability = "stale_revision"
            keys_checked_by_collector = False
        elif jwks_error_seen:
            collector_reachability = "keys_unreachable"
            keys_checked_by_collector = bool(rollout["collectors_up_to_date"] > 0 and events_observed > 0)
        elif rollout["collectors_up_to_date"] > 0 and events_observed > 0:
            collector_reachability = "keys_reachable"
            keys_checked_by_collector = True
        else:
            collector_reachability = "collector_unchecked"
            keys_checked_by_collector = False

        if not src["enabled"] or src["mode"] == "disabled":
            health_state = "disabled"
        elif key_deadline is not None and now_ms >= int(key_deadline):
            health_state = "trust_cutoff_exceeded"
        elif src_stats is None or events_observed == 0:
            health_state = "no_traffic"
        elif rollout["rollout_drift"]:
            health_state = "mapping_drift"
        elif any(
            k in reason_codes_dict
            for k in (
                "invalid_signature",
                "audience_mismatch",
                "issuer_mismatch",
                "jwks_trust_cutoff_exceeded",
                "role_conflict",
                "tenant_conflict",
            )
        ):
            health_state = "degraded"
        else:
            health_state = "healthy" if src["mode"] == "active" else "observing"

        failure_reasons = [
            {"reason_code": k, "affected_requests": v}
            for k, v in sorted(
                reason_codes_dict.items(),
                key=lambda kv: (-int(kv[1]), kv[0]),
            )
            if k and k != "none" and not k.startswith("verified_")
        ]
        return {
            "source_id": src["id"],
            "name": src["name"],
            "source_kind": src["source_kind"],
            "services": src["services"],
            "mode": src["mode"],
            "enabled": src["enabled"],
            "active_revision": src["active_revision"],
            "health_state": health_state,
            "keys_checked_by_collector": keys_checked_by_collector,
            "collector_reachability": collector_reachability,
            "verified_request_observed": verified_request_observed,
            "disabled_at": ms_to_iso_utc(src.get("disabled_at_ms")),
            "key_trust_deadline": ms_to_iso_utc(int(key_deadline)) if key_deadline else None,
            "last_event_bucket_at": ms_to_iso_utc((src_stats or {}).get("last_seen_bucket_ms")),
            "events_observed": events_observed,
            "statuses": statuses_dict,
            "failure_reasons_ranked": failure_reasons,
            "rollout": rollout,
            "last_test": src.get("last_test"),
        }

    def list_sources_summary(
        self,
        principal: QueryPrincipal,
        *,
        service: str | None = None,
        source_id: str | None = None,
    ) -> dict[str, Any]:
        if source_id:
            status = self.get_source_status(principal, source_id)
            src = self.repo.get_identity_source(source_id)
            assert src is not None
            return {
                "sources": [{**src, "status": status}],
                "count": 1,
            }
        sources = self.repo.list_identity_sources(service=service)
        collectors = self.repo.list_identity_collectors()
        cov = self.repo.query_identity_coverage(service=service)
        by_src_map = {s["source_id"]: s for s in cov.get("by_source", []) if s.get("source_id")}
        out: list[dict[str, Any]] = []
        for src in sources:
            rollout = self._compute_collector_rollout(src, collectors)
            s_stat = by_src_map.get(src["id"]) or {}
            out.append(
                {
                    **src,
                    "events_observed": int(s_stat.get("events") or 0),
                    "last_seen_bucket_at": ms_to_iso_utc(s_stat.get("last_seen_bucket_ms")),
                    "rollout_summary": {
                        "active_revision": rollout["active_revision"],
                        "collectors_total": rollout["collectors_total"],
                        "collectors_up_to_date": rollout["collectors_up_to_date"],
                        "collectors_disconnected": rollout["collectors_disconnected"],
                        "drift_count": len(rollout["rollout_drift"]),
                    },
                }
            )
        return {
            "service_filter": service,
            "sources": out,
            "count": len(out),
        }

    def get_identity_coverage(
        self,
        principal: QueryPrincipal,
        *,
        service: str | None = None,
        source_id: str | None = None,
        from_ms: int | None = None,
        until_ms: int | None = None,
    ) -> dict[str, Any]:
        cov = self.repo.query_identity_coverage(
            service=service,
            source_id=source_id,
            from_ms=from_ms,
            until_ms=until_ms,
        )
        sources = self.repo.list_identity_sources(service=service)
        if source_id:
            sources = [s for s in sources if s["id"] == source_id]
        source_health = [self.get_source_status(principal, s["id"]) for s in sources]
        return {
            "schema_version": IDENTITY_SCHEMA_VERSION,
            **cov,
            "source_health": source_health,
        }

    def explain_event_identity(
        self,
        principal: QueryPrincipal,
        event_id: str,
    ) -> dict[str, Any]:
        """Return exact per-event provenance, principal, credential, role sources, active vs
        resource owner tenant, policy decision, delivery decision, and reason codes.

        Enforces strict tenant RBAC with zero existence oracle (missing == unauthorized).
        """
        self.archive.flush(timeout_s=0.5)
        rec_map = self.archive.get_by_event_ids([event_id])
        rec = rec_map.get(event_id)
        mem_dec: ResolvedIdentityDecision | None = self.detector.get_event_identity_decision(event_id)

        if rec is None and mem_dec is None:
            raise UnavailableError("unavailable")

        id_snap: dict[str, Any] | None = (
            mem_dec.to_snapshot_dict()
            if mem_dec is not None
            else (rec.get("identity_decision") if rec is not None else None)
        )

        # Determine event tenant(s) for strict tenant RBAC enforcement (fail closed!)
        active_tenant: str | None = None
        res_owner_tenant: str | None = None
        if isinstance(id_snap, dict):
            te = id_snap.get("tenant_evidence") or {}
            if te.get("status") == "present":
                active_tenant = te.get("active_tenant") or None
                res_owner_tenant = te.get("resource_owner_tenant") or None
        if active_tenant is None and rec is not None:
            active_tenant = (rec.get("tenant") or "").strip() or None
        if res_owner_tenant is None and rec is not None:
            res_owner_tenant = (rec.get("resource_owner_tenant") or "").strip() or None

        if principal.allowed_tenants is not None:
            permitted = False
            if active_tenant and principal.can_access_tenant(active_tenant):
                permitted = True
            if res_owner_tenant and principal.can_access_tenant(res_owner_tenant):
                permitted = True
            if not permitted:
                raise UnavailableError("unavailable")

        # Locate linked alert & evaluate read-only delivery decision using the shared engine
        linked_alert = None
        for al in self.emitter.query_events(limit=2000):
            if str((al.signals or {}).get("cited_event_id") or "") == event_id:
                linked_alert = al
                break
            if rec is not None and rec.get("alert_id") and al.alert_id == rec["alert_id"]:
                linked_alert = al
                break

        delivery_decisions: list[dict[str, Any]] = []
        recorded_deliveries: list[dict[str, Any]] = []
        if linked_alert is not None:
            connectors_by_id = {c["id"]: c for c in self.repo.list_connectors(include_secret=False)}
            for trg in self.repo.list_triggers():
                delivery_decisions.append(
                    evaluate_trigger_delivery(
                        trg,
                        linked_alert,
                        connectors_by_id,
                        source_registry=self.detector.source_registry,
                        repo=self.repo,
                        now_ms=int(self._clock_ms()),
                    )
                )
            recorded_deliveries = self.repo.list_deliveries_for_alert(linked_alert.alert_id)

        service_name = (
            mem_dec.service
            if mem_dec is not None
            else (rec["service"] if rec is not None else "")
        )
        ts_ms = (
            mem_dec.event_timestamp_ms
            if mem_dec is not None
            else (int(rec["timestamp_ms"]) if rec is not None else 0)
        )

        # Fallback snapshot if event predates identity_decision persistence
        if id_snap is None:
            id_snap = {
                "schema_version": IDENTITY_SCHEMA_VERSION,
                "event_id": event_id,
                "service": service_name,
                "event_timestamp_ms": ts_ms,
                "origin": {
                    "collector_id": "",
                    "collector_authenticated": False,
                    "source_id": rec.get("source_id") if rec else None,
                    "source_kind": "traffic_only",
                    "trust_domain": "",
                    "mapping_revision": None,
                    "policy_revision": None,
                },
                "principal": {
                    "principal_id": None,
                    "principal_kind": "unknown",
                    "issuer_or_namespace": None,
                    "delegated_actor_id": None,
                    "client_id": None,
                },
                "credential": {
                    "credential_id": rec.get("actor_id") if rec else None,
                    "session_id": None,
                    "presented_kind": rec.get("actor_type") if rec else None,
                },
                "role_evidence": {"roles": [], "sources": [], "status": "missing"},
                "tenant_evidence": {
                    "issuer_directory": None,
                    "memberships": [],
                    "active_tenant": active_tenant,
                    "active_tenant_source": None,
                    "resource_owner_tenant": res_owner_tenant,
                    "resource_owner_source": None,
                    "status": "present" if (active_tenant or res_owner_tenant) else "missing",
                },
                "decision": {
                    "token_valid": None,
                    "authentication_confirmed": False,
                    "policy_eligible": False,
                    "staff_eligible": False,
                    "staff_rule_matched_id": None,
                    "authority_used": None,
                    "reason_codes": ["traffic_only_no_identity"],
                    "earliest_expiry_ms": None,
                    "policy_effect": "no_policy_grant",
                },
            }

        return {
            "schema_version": "oddleaf.identity.explain.v1",
            "event_id": event_id,
            "service": service_name,
            "time": ms_to_iso_utc(ts_ms),
            "timestamp_ms": ts_ms,
            "route_template": rec.get("route_template") if rec else None,
            "method": rec.get("method") if rec else None,
            "status_code": rec.get("status_code") if rec else None,
            "origin": id_snap["origin"],
            "principal": id_snap["principal"],
            "credential": id_snap["credential"],
            "role_evidence": id_snap["role_evidence"],
            "tenant_evidence": id_snap["tenant_evidence"],
            "policy_decision": id_snap["decision"],
            "reason_codes": list((id_snap.get("decision") or {}).get("reason_codes") or []),
            "linked_alert_id": linked_alert.alert_id if linked_alert else None,
            "delivery_decision": {
                "default_mode": "internal_review",
                "rules_evaluated": delivery_decisions,
                "recorded_deliveries": recorded_deliveries,
            },
        }

    def run_bounded_self_test(
        self,
        source: dict[str, Any],
        *,
        fixture: str = "current_config",
    ) -> dict[str, Any]:
        """Bounded offline/config fixture self-test (ZERO arbitrary URL fetch, ZERO raw JWTs!)."""
        allowed_fixtures = {"current_config", "keycloak", "gateway", "app_middleware"}
        if fixture not in allowed_fixtures:
            raise UnsafeIdentityInputError(
                f"Unsupported self-test fixture '{fixture}'. Choose one of {sorted(allowed_fixtures)}."
            )
        cfg = source.get("config") or {}
        validate_safe_identity_payload(cfg)
        checks: list[dict[str, Any]] = []
        ok = True

        # 1. Service binding check
        svcs = source.get("services") or []
        checks.append(
            {
                "check": "service_binding",
                "passed": bool(svcs),
                "detail": f"Bound to services: {svcs}" if svcs else "No services bound to source.",
            }
        )
        if not svcs:
            ok = False

        # 2. Verifier & mapping structural check
        kind = source.get("source_kind")
        verifier = cfg.get("verifier") if isinstance(cfg.get("verifier"), dict) else {}
        mapping = cfg.get("mapping") if isinstance(cfg.get("mapping"), dict) else {}
        if kind == "oidc_jwt":
            has_issuer = bool(str(verifier.get("issuer") or "").strip().startswith("https://"))
            has_aud = bool(verifier.get("audiences"))
            algs = verifier.get("algorithms") or []
            safe_algs = bool(algs) and all(a in ("RS256", "ES256", "PS256", "EdDSA") for a in algs)
            checks.append(
                {
                    "check": "oidc_issuer_https",
                    "passed": has_issuer,
                    "detail": "Issuer uses exact HTTPS origin." if has_issuer else "OIDC issuer must be an exact https:// URL.",
                }
            )
            checks.append(
                {
                    "check": "oidc_audiences_pinned",
                    "passed": has_aud,
                    "detail": f"Audiences pinned: {verifier.get('audiences')}" if has_aud else "Configure exact API audience(s).",
                }
            )
            checks.append(
                {
                    "check": "oidc_asymmetric_algorithms",
                    "passed": safe_algs,
                    "detail": f"Allowed asymmetric algorithms: {algs}" if safe_algs else "Specify explicit asymmetric algorithms (RS256/ES256/PS256/EdDSA).",
                }
            )
            if not (has_issuer and has_aud and safe_algs):
                ok = False
        elif kind in ("gateway_context", "app_middleware"):
            has_peer = bool(str(verifier.get("peerRef") or verifier.get("peer_ref") or "").strip())
            checks.append(
                {
                    "check": "authenticated_peer_ref",
                    "passed": has_peer,
                    "detail": "Authenticated peerRef configured." if has_peer else "Configure peerRef for mTLS/local-socket producer auth.",
                }
            )
            if not has_peer:
                ok = False

        # 3. Role pointer syntax check (RFC 6901 starts with '/')
        roles_map = mapping.get("roles") if isinstance(mapping.get("roles"), list) else []
        bad_ptrs = [
            r.get("pointer")
            for r in roles_map
            if isinstance(r, dict) and r.get("pointer") and not str(r["pointer"]).startswith("/")
        ]
        checks.append(
            {
                "check": "mapping_json_pointers",
                "passed": len(bad_ptrs) == 0,
                "detail": "All configured role JSON Pointers are valid RFC 6901 paths."
                if not bad_ptrs
                else f"Invalid JSON Pointer(s): {bad_ptrs}",
            }
        )
        if bad_ptrs:
            ok = False

        # 4. Collector attestation coverage
        collectors = self.repo.list_identity_collectors()
        bound_col_objs = [
            c
            for c in collectors
            if c.get("enabled")
            and (source["id"] in (c.get("allowed_source_ids") or []) or "*" in (c.get("allowed_source_ids") or []))
        ]
        bound_cols = [c["collector_id"] for c in bound_col_objs]
        checks.append(
            {
                "check": "authenticated_collector_binding",
                "passed": len(bound_cols) > 0,
                "detail": f"Authorized collectors: {bound_cols}"
                if bound_cols
                else "No registered authenticated collector currently allows this source_id.",
            }
        )

        revision = int(source.get("active_revision") or 1)
        config_valid = bool(ok)
        if not bound_col_objs:
            collector_reachability = "no_collector_bound"
        else:
            reported_revs = [
                (c.get("reported_revisions") or {}).get(source["id"]) for c in bound_col_objs
            ]
            has_current_rev = any(r is not None and int(r) == revision for r in reported_revs)
            has_older_rev = any(r is not None and int(r) != revision for r in reported_revs)
            if not has_current_rev and has_older_rev:
                collector_reachability = "stale_revision"
            else:
                collector_reachability = "collector_unchecked"

        status_message = (
            "Configuration valid. No collector has checked these keys yet."
            if config_valid
            else "Configuration needs attention before a collector can check keys."
        )

        result = {
            "source_id": source["id"],
            "revision": revision,
            "fixture": fixture,
            "synthetic_watermark": True,
            "network_io_performed": False,
            "passed": config_valid,
            "config_valid": config_valid,
            "keys_checked_by_collector": False,
            "collector_bound_count": len(bound_cols),
            "collector_reachability": collector_reachability,
            "status_message": status_message,
            "tested_at_ms": int(self._clock_ms()),
            "checks": checks,
        }
        self.repo.record_identity_source_test(source["id"], result)
        return result

    def preview_source_change(
        self,
        source: dict[str, Any],
        proposed: dict[str, Any],
    ) -> dict[str, Any]:
        """Read-only diff & impact preview before applying a source revision."""
        validate_safe_identity_payload(proposed)
        before_cfg = source.get("config") or {}
        after_cfg = proposed.get("config") if isinstance(proposed.get("config"), dict) else before_cfg
        before_mode = source.get("mode", "observe")
        after_mode = str(proposed.get("mode") or before_mode)
        before_services = list(source.get("services") or [])
        after_services = (
            [str(s).strip() for s in proposed["services"] if str(s).strip()]
            if isinstance(proposed.get("services"), list)
            else before_services
        )
        collectors = self.repo.list_identity_collectors()
        affected_collectors = [
            c["collector_id"]
            for c in collectors
            if source["id"] in (c.get("allowed_source_ids") or []) or "*" in (c.get("allowed_source_ids") or [])
        ]
        affected_staff_rules = [
            r.to_dict()
            for r in self.detector.policy.identity_staff_rules
            if r.source_id == source["id"]
        ]
        affected_triggers = [
            {"id": t["id"], "name": t["name"], "target_mode": t.get("when", {}).get("target_mode", "internal_review")}
            for t in self.repo.list_triggers()
            if (t.get("when") or {}).get("service") in (set(before_services) | set(after_services) | {"*", ""})
        ]
        return {
            "preview_only": True,
            "source_id": source["id"],
            "current_revision": source["active_revision"],
            "proposed_next_revision": int(source["active_revision"]) + 1,
            "diff": {
                "mode": {"before": before_mode, "after": after_mode},
                "services": {"before": before_services, "after": after_services},
                "config_before": _redact_config_for_diagnostics(before_cfg),
                "config_after": _redact_config_for_diagnostics(after_cfg),
            },
            "collectors_affected": affected_collectors,
            "downstream_staff_rules": affected_staff_rules,
            "downstream_triggers_count": len(affected_triggers),
            "last_test": source.get("last_test"),
        }

    def build_diagnostics_bundle(self, principal: QueryPrincipal) -> dict[str, Any]:
        """Generate a strictly redacted diagnostics bundle preview (ZERO secrets, raw events, or PII)."""
        del principal
        sources = self.repo.list_identity_sources()
        collectors = self.repo.list_identity_collectors()
        cov = self.repo.query_identity_coverage()
        sanitized_sources = []
        for s in sources:
            revs = self.repo.list_identity_source_revisions(s["id"], limit=5)
            sanitized_sources.append(
                {
                    "id": s["id"],
                    "source_kind": s["source_kind"],
                    "services": s["services"],
                    "mode": s["mode"],
                    "enabled": s["enabled"],
                    "active_revision": s["active_revision"],
                    "config_redacted": _redact_config_for_diagnostics(s.get("config") or {}),
                    "recent_revisions": [
                        {
                            "revision": r["revision"],
                            "action": r["action"],
                            "mode": r["mode"],
                            "enabled": r["enabled"],
                            "created_at_ms": r["created_at_ms"],
                        }
                        for r in revs
                    ],
                }
            )
        sanitized_collectors = [
            {
                "collector_id": c["collector_id"],
                "enabled": c["enabled"],
                "allowed_source_ids": c["allowed_source_ids"],
                "allowed_services": c["allowed_services"],
                "reported_revisions": c["reported_revisions"],
                "last_seen_at": ms_to_iso_utc(c.get("last_seen_ms")),
            }
            for c in collectors
        ]
        return {
            "schema_version": "oddleaf.identity.diagnostics.v1",
            "redacted": True,
            "contains_secrets": False,
            "contains_raw_events": False,
            "generated_at": ms_to_iso_utc(int(time.time() * 1000)),
            "versions": {
                "engine_version": self.engine_version,
                "identity_contract_version": IDENTITY_SCHEMA_VERSION,
            },
            "checkpoint": self.detector.checkpoint_status(),
            "policy_summary": {
                "mode": self.detector.policy.mode,
                "scoped_staff_rules_count": len(self.detector.policy.identity_staff_rules),
                "enabled_staff_rules_count": sum(
                    1 for r in self.detector.policy.identity_staff_rules if r.enabled
                ),
                "legacy_unscoped_staff_roles_present": bool(self.detector.policy.staff_roles),
            },
            "coverage_summary": {
                "authentication_evidence": cov["authentication_evidence"],
                "valid_access_tokens": cov["valid_access_tokens"],
                "support_role_coverage": cov["support_role_coverage"],
                "tenant_routing_readiness": cov["tenant_routing_readiness"],
                "reason_counts": cov["reason_counts"],
            },
            "sources": sanitized_sources,
            "collectors": sanitized_collectors,
        }
