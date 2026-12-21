"""FastAPI server for Oddleaf / oddleaf-engine v0.7.0 (port 8000).

Endpoints:
- POST /v1/ingest                                  : Ingest TelemetryEvent batches from collector
- GET  /v1/events                                  : Query emitted AlertEvents from the ring buffer
- GET  /v1/actors                                  : Inspect per-actor behavioral fingerprints & drift
- GET  /v1/clusters                                : Inspect per-service peer-group behavioral clusters
- GET  /v1/stats                                   : Engine throughput, latency, alerts, and webhook metrics
- GET  /v1/calibration                             : Self-defining Log-MAD, Conformal & Synthetic Canary state
- GET  /v1/me                                      : Current operator identity, role & RBAC permissions
- GET/POST/PUT/DELETE /v1/triggers (+ /dry-run)    : Declarative WHEN -> THEN triggers & dry-run preview
- GET/POST/PUT/DELETE /v1/connectors (+ /{id}/test): Signed HMAC-SHA256 SSRF-safe outbound connectors
- GET  /v1/logs                                    : Recent zero-PII telemetry event ring buffer
- GET  /v1/audit (+ /verify)                       : Tamper-evident SHA-256 hash-chained operator audit log
- GET/PUT /v1/policy/rbac (+ /evaluate)            : Behavioral ABAC rules + Console RBAC matrix
- POST /v1/feedback (+ /{id}/undo)                 : Unified alert triage feedback + Undo + audit trail
- GET  /v1/stream                                  : Multiplexed SSE stream (alert | log | audit | calibration)
- GET  /v1/overview                                : Time-bucketed telemetry, activity matrix & composition
- GET  /v1/profiles/{service}/{actor_id}           : Full Attacker & Profile Investigation Bundle
- POST /v1/profiles/{service}/{actor_id}/feedback  : Legacy analyst feedback endpoint
- GET  /v1/connections                             : Inverted Pyramid campaigns, Step-0 recon, IDOR & L3
- POST /v1/reset                                   : Reset in-memory behavioral state
- GET  /healthz, /health, /readyz                  : Liveness & readiness probes
- GET  / (and SPA routes)                          : Built Oddleaf Console (console/dist) with strict CSP
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
import math
import mimetypes
import os
import re
import time
from collections import Counter, deque
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from oddleaf_engine.calibration import is_route_baselined
from oddleaf_engine.detector import BehavioralDetector
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.identity_service import (
    IdentityQueryService,
    UnsafeIdentityInputError,
    validate_safe_identity_payload,
)
from oddleaf_engine.identity_trust import CollectorBinding, resolve_event_identity
from oddleaf_engine.dashboard import Dashboard
from oddleaf_engine.introspection import (
    TelemetryOverviewObserver,
    build_connections,
    build_overview,
    build_profile_detail,
    describe_archetype,
    enrich_alert,
    extract_archetype,
    owner_activity,
)
from oddleaf_engine.mcp_server import OddleafMCPServer
from oddleaf_engine.policy import IdentityStaffRule, OddleafPolicy
from oddleaf_engine.repository import RevisionConflictError, StateRepository
from oddleaf_engine.schemas import IngestBatchRequest, IngestBatchResponse, TelemetryEvent
from oddleaf_engine.trace_archive import TraceArchive
from oddleaf_engine.trace_service import (
    QueryPrincipal,
    TraceQueryService,
    TraceServiceError,
)
from oddleaf_engine.triggers import (
    SSRFBlockedError,
    TriggerDispatcher,
    dry_run_trigger,
    explain_trigger_match,
    validate_connector_url,
)

logging.basicConfig(
    level=os.environ.get("ODDLEAF_LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)

ENGINE_VERSION = "0.7.0"

STRICT_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'"
)

_ROLE_RANK: dict[str, int] = {
    "viewer": 1,
    "responder": 2,
    "admin": 3,
}

_DEFAULT_CONSOLE_ROLES: dict[str, dict[str, bool]] = {
    "viewer": {
        "read": True,
        "feedback": False,
        "triggers": False,
        "connectors": False,
        "policy_write": False,
    },
    "responder": {
        "read": True,
        "feedback": True,
        "triggers": False,
        "connectors": False,
        "policy_write": False,
    },
    "admin": {
        "read": True,
        "feedback": True,
        "triggers": True,
        "connectors": True,
        "policy_write": True,
    },
}

_DEFAULT_ABAC_RULES: list[dict[str, Any]] = [
    {
        "id": "abac-support-vpn",
        "name": "Support triage from trusted corporate CIDR",
        "enabled": True,
        "match": {
            "jwt_role_in": ["support", "account_manager", "sre"],
            "ip_in_trusted_cidrs": True,
            "max_cadence_rpm": 30,
        },
        "effect": {
            "allow_cross_tenant": True,
            "cross_tenant_read_prior_bits": -2.4,
        },
        "effect_summary": "Treat cross-tenant reads as expected for matching staff. Continue monitoring unusual activity.",
        "prior_adjustment_bits": -2.4,
    }
]

_ODDLEAF_CONFIG_TAG_RE = re.compile(
    r'<script\s+type="application/json"\s+id="oddleaf-config">.*?</script>',
    re.DOTALL | re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class OperatorIdentity:
    operator: str
    role: Literal["viewer", "responder", "admin"]
    auth_mode: str
    allowed_tenants: frozenset[str] | None = None

    def permissions(self) -> dict[str, bool]:
        return dict(_DEFAULT_CONSOLE_ROLES.get(self.role, _DEFAULT_CONSOLE_ROLES["viewer"]))

    def to_query_principal(self) -> QueryPrincipal:
        return QueryPrincipal(
            operator=self.operator,
            role=self.role,
            allowed_tenants=self.allowed_tenants,
        )


class SSEBroadcaster:
    """Non-blocking bounded fan-out broadcaster for multiplexed `/v1/stream` SSE clients."""

    def __init__(self, max_queue_size: int = 256) -> None:
        self._max_queue_size = max_queue_size
        self._subscribers: set[asyncio.Queue[tuple[int, str, dict[str, Any]]]] = set()
        self._seq: int = 0

    @property
    def active_clients(self) -> int:
        return len(self._subscribers)

    def subscribe(self) -> asyncio.Queue[tuple[int, str, dict[str, Any]]]:
        q: asyncio.Queue[tuple[int, str, dict[str, Any]]] = asyncio.Queue(
            maxsize=self._max_queue_size
        )
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[tuple[int, str, dict[str, Any]]]) -> None:
        self._subscribers.discard(q)

    def publish(self, event_type: str, data: dict[str, Any]) -> None:
        if not self._subscribers:
            return
        self._seq += 1
        item = (self._seq, event_type, data)
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                pass


# ------------------------------------------------------------------
# Request Schemas
# ------------------------------------------------------------------
class AnalystFeedbackRequest(BaseModel):
    action: Literal[
        "unlink_token",
        "unlink_ip",
        "approve_expected",
        "confirm_threat",
        "mark_investigating",
        "mark_false_positive",
    ]
    target_value: str = Field(default="", max_length=512)
    note: str = Field(default="", max_length=1024)


class UnifiedFeedbackRequest(BaseModel):
    alert_id: str = Field(default="", max_length=128)
    service: str = Field(..., min_length=1, max_length=128)
    actor_id: str = Field(..., min_length=1, max_length=256)
    verdict: Literal["confirm_threat", "approve_expected", "false_positive"] | None = None
    action: str | None = Field(default=None, max_length=64)
    note: str = Field(default="", max_length=1024)


class TriggerUpsertRequest(BaseModel):
    id: str | None = Field(default=None, max_length=128)
    name: str = Field(..., min_length=1, max_length=256)
    enabled: bool = True
    when: dict[str, Any] = Field(default_factory=dict)
    connector_ids: list[str] = Field(default_factory=list)
    action_hint: str = Field(default="notify", max_length=64)
    description: str = Field(default="", max_length=1024)


class TriggerDryRunRequest(BaseModel):
    when: dict[str, Any] = Field(default_factory=dict)
    connector_ids: list[str] = Field(default_factory=list)
    name: str = Field(default="", max_length=256)


class ConnectorUpsertRequest(BaseModel):
    id: str | None = Field(default=None, max_length=128)
    name: str = Field(..., min_length=1, max_length=256)
    kind: Literal["webhook", "slack", "pagerduty", "ndjson"] = "webhook"
    url: str = Field(default="", max_length=2048)
    hmac_secret: str | None = Field(default=None, max_length=512)
    headers: dict[str, str] = Field(default_factory=dict)
    authorized_tenants: list[str] = Field(default_factory=list)
    enabled: bool = True
    timeout_ms: int = Field(default=2500, ge=200, le=10_000)


class PolicyRbacUpdateRequest(BaseModel):
    trusted_cidrs: list[str] | None = None
    known_nat_ips: list[str] | None = None
    staff_roles: list[str] | None = None
    sensitive_routes: list[str] | None = None
    connector_allowed_cidrs: list[str] | None = None
    abac_rules: list[dict[str, Any]] | None = None
    console_roles: dict[str, dict[str, bool]] | None = None
    identity_staff_rules: list[dict[str, Any]] | None = None
    mode: Literal["observe", "enforce"] | None = None


class IdentitySourceUpsertRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str | None = Field(default=None, max_length=128)
    name: str = Field(..., min_length=1, max_length=256)
    source_kind: Literal[
        "oidc_jwt",
        "gateway_context",
        "app_middleware",
        "idp_directory",
        "traffic_only",
    ] = "oidc_jwt"
    services: list[str] = Field(default_factory=list)
    trust_domain: str = Field(default="default", max_length=128)
    mode: Literal["observe", "active", "disabled"] = "observe"
    enabled: bool = True
    managed_by: str = Field(default="console", max_length=64)
    config: dict[str, Any] = Field(default_factory=dict)
    if_revision: int | None = Field(default=None, ge=0)
    idempotency_key: str | None = Field(default=None, max_length=128)


class IdentitySourceApplyRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    if_revision: int = Field(..., ge=0)
    idempotency_key: str | None = Field(default=None, max_length=128)
    name: str | None = Field(default=None, max_length=256)
    services: list[str] | None = None
    trust_domain: str | None = Field(default=None, max_length=128)
    mode: Literal["observe", "active", "disabled"] | None = None
    enabled: bool | None = None
    config: dict[str, Any] | None = None


class IdentitySourceRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_revision: int | None = Field(default=None, ge=1)
    to_revision: int | None = Field(default=None, ge=1)
    if_revision: int = Field(..., ge=1)
    idempotency_key: str | None = Field(default=None, max_length=128)


class IdentitySourceDisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="", max_length=512)


class IdentityCollectorRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    collector_id: str = Field(..., min_length=1, max_length=128)
    name: str = Field(default="", max_length=256)
    token: str | None = Field(default=None, min_length=8, max_length=512)
    peer_identity: str = Field(default="", max_length=256)
    allowed_source_ids: list[str] = Field(default_factory=list)
    allowed_services: list[str] = Field(default_factory=list)
    allowed_trust_domains: list[str] = Field(default_factory=lambda: ["default"])
    enabled: bool = True


class PolicyRbacEvaluateRequest(BaseModel):
    jwt_role: str = Field(default="", max_length=128)
    client_ip: str = Field(default="", max_length=128)
    route_template: str = Field(default="", max_length=512)
    cadence_rpm: float = Field(default=10.0, ge=0.0)


class TraceQueryRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    service: str | None = Field(default=None, max_length=128)
    tenant: str | None = Field(default=None, max_length=128)
    actor_id: str | None = Field(default=None, max_length=256)
    alert_id: str | None = Field(default=None, max_length=128)
    from_ts: str | int | None = Field(default=None, alias="from")
    until_ts: str | int | None = Field(default=None, alias="until")
    route_template: str | None = Field(default=None, max_length=256)
    status_class: str | None = Field(default=None, max_length=16)
    client_ref: str | None = Field(default=None, max_length=64)
    after_event_id: str | None = Field(default=None, max_length=128)
    min_resp_bytes: int | None = Field(default=None, ge=0)
    q: str | None = Field(default=None, max_length=256)
    include: list[str] | None = None
    limit: int = Field(default=100, ge=1, le=200)
    cursor: str | None = Field(default=None, max_length=1024)
    snapshot_id: str | None = Field(default=None, max_length=128)


class BatchRequestsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    snapshot_id: str | None = Field(default=None, max_length=128)
    event_ids: list[str] = Field(..., min_length=1)


class ArchiveImportGap(BaseModel):
    from_ms: int = Field(..., ge=0)
    until_ms: int = Field(..., ge=0)
    source_id: str = Field(default="backfill", max_length=96)
    service: str = Field(default="*", max_length=128)
    reason: str = Field(default="incomplete_import", max_length=64)


class ArchiveImportRequest(BaseModel):
    events: list[TelemetryEvent] = Field(default_factory=list)
    coverage_gaps: list[ArchiveImportGap] = Field(default_factory=list)
    dry_run: bool = False
    source_id: str | None = Field(default=None, max_length=96)


# ------------------------------------------------------------------
# Helpers: Console Dist, Base Path, Auth/RBAC, Policy Sync
# ------------------------------------------------------------------
def _resolve_console_dist(explicit: Path | str | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(Path(explicit))
    env_dist = os.environ.get("ODDLEAF_CONSOLE_DIST", "").strip()
    if env_dist:
        candidates.append(Path(env_dist))
    candidates.extend(
        [
            Path("/app/console_dist"),
            Path("/app/console/dist"),
            Path(__file__).resolve().parents[3] / "console" / "dist",
        ]
    )
    for cand in candidates:
        if (cand / "index.html").is_file():
            return cand.resolve()
    return None


def _normalize_base_path(raw: str | None) -> str:
    val = (raw or "").strip()
    if not val or val == "/":
        return ""
    if not val.startswith("/"):
        val = "/" + val
    return val.rstrip("/")


def _inject_oddleaf_config(html: str, base_path: str) -> str:
    cfg_json = json.dumps({"basePath": base_path}, separators=(",", ":"))
    tag = f'<script type="application/json" id="oddleaf-config">{cfg_json}</script>'
    if _ODDLEAF_CONFIG_TAG_RE.search(html):
        return _ODDLEAF_CONFIG_TAG_RE.sub(tag, html, count=1)
    if "</head>" in html:
        return html.replace("</head>", f"  {tag}\n</head>", 1)
    return tag + html


def _parse_cidrs(raw_list: list[str]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw_list:
        s = str(item).strip()
        if not s:
            continue
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def _map_groups_to_role(groups_header: str) -> Literal["viewer", "responder", "admin"]:
    tokens = {g.strip().lower() for g in re.split(r"[,;\s]+", groups_header or "") if g.strip()}
    if tokens & {"admin", "admins", "oddleaf-admin", "security-admin"}:
        return "admin"
    if tokens & {"responder", "responders", "oddleaf-responder", "soc", "oncall", "sre"}:
        return "responder"
    return "viewer"


def _sync_policy_from_overrides(det: BehavioralDetector, overrides: dict[str, Any]) -> None:
    """Apply persisted SQLite policy overrides onto live `det.policy`."""
    pol = det.policy
    if "trusted_cidrs" in overrides and isinstance(overrides["trusted_cidrs"], list):
        pol.trusted_cidrs = _parse_cidrs(overrides["trusted_cidrs"])
    if "known_nat_ips" in overrides and isinstance(overrides["known_nat_ips"], list):
        pol.known_nat_ips = frozenset(str(x).strip() for x in overrides["known_nat_ips"] if str(x).strip())
    if "staff_roles" in overrides and isinstance(overrides["staff_roles"], list):
        pol.staff_roles = frozenset(str(x).strip().lower() for x in overrides["staff_roles"] if str(x).strip())
    if "sensitive_routes" in overrides and isinstance(overrides["sensitive_routes"], list):
        pol.sensitive_routes = tuple(str(x).strip().lower() for x in overrides["sensitive_routes"] if str(x).strip())
    if "connector_allowed_cidrs" in overrides and isinstance(overrides["connector_allowed_cidrs"], list):
        pol.connector_allowed_cidrs = _parse_cidrs(overrides["connector_allowed_cidrs"])
    if "mode" in overrides and str(overrides["mode"]).strip().lower() in ("observe", "enforce"):
        pol.mode = str(overrides["mode"]).strip().lower()  # type: ignore[assignment]
    if "identity_staff_rules" in overrides and isinstance(overrides["identity_staff_rules"], list):
        parsed_rules: list[IdentityStaffRule] = []
        for raw_r in overrides["identity_staff_rules"]:
            if isinstance(raw_r, dict):
                try:
                    parsed_rules.append(IdentityStaffRule.from_dict(raw_r))
                except Exception:
                    continue
        pol.identity_staff_rules = tuple(parsed_rules)


def _extract_prior_adjustment_bits(effect: Any) -> float | None:
    if not isinstance(effect, dict):
        return None
    raw = effect.get("cross_tenant_read_prior_bits")
    if raw is None:
        return None
    try:
        return round(float(raw), 2)
    except (TypeError, ValueError):
        return None


def _format_abac_effect_summary(effect: Any) -> str:
    """Render a structured ABAC `effect` dict into passive emit-only wording (zero enforcement phrasing)."""
    if isinstance(effect, str):
        cleaned = effect.strip()
        if not cleaned or cleaned.lower().startswith("allow "):
            return "Treat cross-tenant reads as expected for matching staff. Continue monitoring unusual activity."
        return cleaned
    if not isinstance(effect, dict) or not effect:
        return "Standard behavioral monitoring applies."
    parts: list[str] = []
    if "allow_cross_tenant" in effect:
        parts.append(
            "Treat cross-tenant reads as expected for matching staff. Continue monitoring unusual activity."
            if bool(effect["allow_cross_tenant"])
            else "Standard tenant-scoped monitoring applies."
        )
    for k, v in effect.items():
        if k in ("allow_cross_tenant", "cross_tenant_read_prior_bits"):
            continue
        label = str(k).replace("_", " ").strip().capitalize()
        parts.append(f"{label}: {v}")
    return " · ".join(parts) if parts else "Standard behavioral monitoring applies."


def _build_policy_rbac_view(det: BehavioralDetector, overrides: dict[str, Any]) -> dict[str, Any]:
    pol: OddleafPolicy = det.policy
    raw_rules = overrides.get("abac_rules")
    if not isinstance(raw_rules, list):
        raw_rules = list(_DEFAULT_ABAC_RULES)
    abac_rules: list[dict[str, Any]] = []
    for item in raw_rules:
        if not isinstance(item, dict):
            continue
        rule = dict(item)
        summary = rule.get("effect_summary")
        if (
            not isinstance(summary, str)
            or not summary.strip()
            or summary.strip().lower().startswith("allow ")
        ):
            rule["effect_summary"] = _format_abac_effect_summary(rule.get("effect"))
        if "prior_adjustment_bits" not in rule:
            rule["prior_adjustment_bits"] = _extract_prior_adjustment_bits(rule.get("effect"))
        abac_rules.append(rule)
    console_roles = overrides.get("console_roles")
    if not isinstance(console_roles, dict):
        console_roles = dict(_DEFAULT_CONSOLE_ROLES)
    return {
        "mode": pol.mode,
        "trusted_cidrs": [str(n) for n in pol.trusted_cidrs],
        "known_nat_ips": sorted(pol.known_nat_ips),
        "staff_roles": sorted(pol.staff_roles),
        "identity_staff_rules": [r.to_dict() for r in pol.identity_staff_rules],
        "sensitive_routes": list(pol.sensitive_routes),
        "connector_allowed_cidrs": [str(n) for n in pol.connector_allowed_cidrs],
        "abac_rules": abac_rules,
        "console_roles": console_roles,
        "calibration": pol.calibration.to_dict(),
    }


_ANALYTICS_RANGES_MS: dict[str, int] = {
    "15m": 15 * 60 * 1000,
    "1h": 60 * 60 * 1000,
    "6h": 6 * 3600 * 1000,
    "24h": 24 * 3600 * 1000,
    "7d": 7 * 24 * 3600 * 1000,
}

_TRAFFIC_GAP_THRESHOLD_S: int = 300


def _build_analytics_snapshot(
    det: BehavioralDetector,
    em: AlertEmitter,
    recent_logs: deque[dict[str, Any]],
    repo: StateRepository,
    service: str | None = None,
    time_range: str = "1h",
) -> dict[str, Any]:
    """Compute live Overview & Grafana-style Coverage analytics across `15m|1h|6h|24h|7d`."""
    norm_range = time_range if time_range in _ANALYTICS_RANGES_MS else "1h"
    range_ms = _ANALYTICS_RANGES_MS[norm_range]

    selected_services = (
        [(service, det.store.services[service])]
        if service and service in det.store.services
        else sorted(det.store.services.items())
    )
    all_alerts = em.query_events(service=service, limit=2000)
    alerts_by_service: Counter[str] = Counter(a.service for a in all_alerts)

    # Determine reference timestamp across active actors & logs
    wall_now_ms = int(time.time() * 1000)
    filtered_logs = [
        row for row in recent_logs if (service is None or row.get("service") == service)
    ]

    last_event_ts_ms: int | None = None
    for row in filtered_logs:
        ts = int(row.get("timestamp_ms") or 0)
        if ts > 0 and (last_event_ts_ms is None or ts > last_event_ts_ms):
            last_event_ts_ms = ts
    for _, svc in selected_services:
        for actor in svc.actors.values():
            if actor.last_seen_ms > 0 and (
                last_event_ts_ms is None or actor.last_seen_ms > last_event_ts_ms
            ):
                last_event_ts_ms = actor.last_seen_ms
    for al in all_alerts:
        if al.timestamp_ms > 0 and (last_event_ts_ms is None or al.timestamp_ms > last_event_ts_ms):
            last_event_ts_ms = al.timestamp_ms

    ref_now_ms = last_event_ts_ms if last_event_ts_ms is not None else wall_now_ms

    active_services: list[dict[str, Any]] = []
    ident_total = 0
    ident_veteran = 0
    ident_established = 0
    ident_probation = 0
    ident_anonymous = 0
    ident_flagged = 0

    total_window_events = 0
    active_actors_in_window = 0
    total_routes_learned = 0
    routes_baselined = 0
    routes_learning = 0
    routes_list: list[dict[str, Any]] = []

    unattr_by_service: Counter[str] = Counter(
        str(r.get("service") or "")
        for r in filtered_logs
        if r.get("actor_type") == "anonymous"
    )

    for svc_name, svc in selected_services:
        emp = det.calibration.empirical_by_service.get(svc_name)
        emp_routes_map = emp.routes if emp is not None else {}
        covered_paths: set[str] = set()
        svc_baselined = 0
        svc_learning = 0
        for rkey, rd in emp_routes_map.items():
            path_part = rkey.split(" ", 1)[1] if " " in rkey else rkey
            covered_paths.add(path_part)
            _, _, b_p50, b_p90, _, b_n = rd.bytes_dist.stats()
            _, _, _, p_p90, _, p_n = rd.page_dist.stats()
            baselined = is_route_baselined(b_n)
            if baselined:
                svc_baselined += 1
            else:
                svc_learning += 1
            routes_list.append(
                {
                    "service": svc_name,
                    "route_template": rkey,
                    "samples": int(b_n),
                    "p50_bytes": round(float(b_p50), 1),
                    "p90_bytes": round(float(b_p90), 1),
                    "p90_page": round(float(p_p90), 1) if p_n else None,
                    "baselined": baselined,
                }
            )
        for krt in sorted(svc.known_routes):
            if krt not in covered_paths:
                b_p50, b_p90, b_n = svc.route_clean_byte_quantiles(krt)
                _, p_p90, p_n = svc.route_clean_page_size_quantiles(krt)
                baselined = is_route_baselined(b_n)
                if baselined:
                    svc_baselined += 1
                else:
                    svc_learning += 1
                routes_list.append(
                    {
                        "service": svc_name,
                        "route_template": krt,
                        "samples": int(b_n),
                        "p50_bytes": round(float(b_p50), 1),
                        "p90_bytes": round(float(b_p90), 1),
                        "p90_page": round(float(p_p90), 1) if (p_n and p_p90 is not None) else None,
                        "baselined": baselined,
                    }
                )
        routes_baselined += svc_baselined
        routes_learning += svc_learning
        routes_learned = svc_baselined + svc_learning
        total_routes_learned += routes_learned

        svc_alert_cnt = max(
            int(alerts_by_service.get(svc_name, 0)),
            sum(int(a.alert_count) for a in svc.actors.values()),
        )
        svc_last_ts = max((a.last_seen_ms for a in svc.actors.values()), default=0) or None
        active_services.append(
            {
                "service": svc_name,
                "events": int(svc.total_events),
                "alerts": svc_alert_cnt,
                "routes_learned": routes_learned,
                "routes_baselined": svc_baselined,
                "routes_learning": svc_learning,
                "actors": len(svc.actors),
                "unattributed_requests": int(unattr_by_service.get(svc_name, 0)),
                "last_event_ts_ms": svc_last_ts,
            }
        )

        for actor in svc.actors.values():
            ident_total += 1
            if actor.alert_count > 0 or actor.last_evidence_bits >= 4.0:
                ident_flagged += 1
            if actor.actor_type == "anonymous":
                ident_anonymous += 1
            elif actor.is_veteran(ref_now_ms):
                ident_veteran += 1
            elif (
                actor.freshly_provisioned
                or actor.probation_weight(ref_now_ms) > 0.0
                or actor.baseline_events < 25
            ):
                ident_probation += 1
            else:
                ident_established += 1

            win_len = len(actor.window)
            total_window_events += win_len
            if win_len > 0:
                active_actors_in_window += 1

    # 24 evenly spaced buckets over the requested range (`15m|1h|6h|24h|7d`)
    num_buckets = 24
    if last_event_ts_ms is None:
        end_ms = wall_now_ms
    elif abs(wall_now_ms - last_event_ts_ms) <= 30 * 24 * 3600 * 1000:
        end_ms = max(wall_now_ms, last_event_ts_ms)
    else:
        # Historical replay / synthetic timestamp far from wall clock: anchor to latest event
        end_ms = last_event_ts_ms
    start_ms = end_ms - range_ms
    bucket_span_f = range_ms / float(num_buckets)

    if norm_range == "7d":
        fmt = "%b %d %H:%M"
    elif norm_range == "15m":
        fmt = "%H:%M:%S"
    else:
        fmt = "%H:%M"

    buckets: list[dict[str, Any]] = []
    lat_sums: list[float] = [0.0] * num_buckets
    lat_counts: list[int] = [0] * num_buckets
    bytes_sums: list[int] = [0] * num_buckets

    for i in range(num_buckets):
        b_ts = int(round(start_ms + i * bucket_span_f))
        lbl = datetime.fromtimestamp(b_ts / 1000.0, tz=timezone.utc).strftime(fmt)
        buckets.append(
            {
                "ts_ms": b_ts,
                "label": lbl,
                "requests": 0,
                "alerts": 0,
                "errors": 0,
                "errors_4xx": 0,
                "errors_5xx": 0,
                "resp_kb": 0.0,
                "avg_latency_ms": 0.0,
                "has_gap": False,
            }
        )

    for row in filtered_logs:
        ts = int(row.get("timestamp_ms") or 0)
        if ts < start_ms or ts > end_ms:
            continue
        idx = min(num_buckets - 1, max(0, int(((ts - start_ms) / float(range_ms)) * num_buckets)))
        buckets[idx]["requests"] += 1
        sc = int(row.get("status_code") or 200)
        if 400 <= sc < 500:
            buckets[idx]["errors_4xx"] += 1
            buckets[idx]["errors"] += 1
        elif sc >= 500:
            buckets[idx]["errors_5xx"] += 1
            buckets[idx]["errors"] += 1
        bytes_sums[idx] += int(row.get("resp_bytes") or 0)
        lat_sums[idx] += float(row.get("latency_ms") or 0.0)
        lat_counts[idx] += 1

    for al in all_alerts:
        ts = int(al.timestamp_ms or 0)
        if ts < start_ms or ts > end_ms:
            continue
        idx = min(num_buckets - 1, max(0, int(((ts - start_ms) / float(range_ms)) * num_buckets)))
        buckets[idx]["alerts"] += 1

    seen_prior_traffic = bool(last_event_ts_ms is not None and last_event_ts_ms < start_ms)
    seen_any = seen_prior_traffic
    for i, b in enumerate(buckets):
        b["resp_kb"] = round(bytes_sums[i] / 1024.0, 2)
        b["avg_latency_ms"] = (
            round(lat_sums[i] / lat_counts[i], 2) if lat_counts[i] > 0 else 0.0
        )
        if b["requests"] > 0:
            seen_any = True
            b["has_gap"] = False
        else:
            b["has_gap"] = seen_any

    # Identity coverage from recent observed telemetry (STRICTLY verified — NEVER raw jwt_org_hash!)
    cov_total = len(filtered_logs)
    cov_auth = sum(1 for r in filtered_logs if r.get("actor_type") != "anonymous")
    cov_org = sum(1 for r in filtered_logs if bool(r.get("verified_tenant")))
    cov_pct = round((cov_auth / cov_total) * 100.0, 1) if cov_total > 0 else 0.0

    # Unreviewed alerts (alerts without an active non-undone feedback verdict)
    reviewed_ids = repo.reviewed_alert_ids()
    unreviewed_alerts_count = sum(1 for al in all_alerts if al.alert_id not in reviewed_ids)

    # Freshness & 4 Overview states (`first_run` | `active_incident` | `traffic_gap` | `quiet`)
    total_events_ingested = (
        sum(item["events"] for item in active_services)
        if service is not None
        else int(det.events_processed)
    )
    total_alerts = len(all_alerts) if service is not None else int(em.total_emitted)

    if last_event_ts_ms is None:
        seconds_since_last_event: int | None = None
    elif abs(wall_now_ms - last_event_ts_ms) <= 30 * 24 * 3600 * 1000:
        seconds_since_last_event = max(0, int(round((wall_now_ms - last_event_ts_ms) / 1000.0)))
    else:
        seconds_since_last_event = 0

    if total_events_ingested <= 0:
        overview_state = "first_run"
    elif unreviewed_alerts_count > 0:
        overview_state = "active_incident"
    elif seconds_since_last_event is not None and seconds_since_last_event >= _TRAFFIC_GAP_THRESHOLD_S:
        overview_state = "traffic_gap"
    else:
        overview_state = "quiet"

    # Destinations summary from connectors + delivery_history
    connectors = repo.list_connectors(include_secret=False)
    deliv_sum = repo.delivery_summary()
    latest_by_conn: dict[str, str] = deliv_sum.get("latest_by_connector") or {}
    failing_count = 0
    for c in connectors:
        if not c.get("enabled"):
            continue
        latest_st = latest_by_conn.get(c["id"])
        if latest_st in ("failed", "test_failed"):
            failing_count += 1
        elif latest_st is None and int(c.get("delivery_err") or 0) > 0 and int(c.get("delivery_ok") or 0) == 0:
            failing_count += 1

    # Calibration health summary
    cal_snap = det.calibration_snapshot(service=service)
    cal_services = cal_snap.get("services") if isinstance(cal_snap, dict) else {}
    canaries_passing = 0
    canaries_total = 0
    services_calibrated = 0
    any_degraded = False
    if isinstance(cal_services, dict) and cal_services:
        for s_info in cal_services.values():
            if not isinstance(s_info, dict):
                continue
            canaries = s_info.get("canaries") or []
            c_tot = len(canaries)
            c_pass = sum(1 for c in canaries if isinstance(c, dict) and c.get("passed"))
            canaries_total += c_tot
            canaries_passing += c_pass
            if c_tot > 0 and c_pass < c_tot:
                any_degraded = True
            if str(s_info.get("status", "")) in ("calibrated", "canary_locked"):
                services_calibrated += 1
        if any_degraded:
            cal_status = "degraded"
        elif services_calibrated > 0:
            cal_status = "healthy"
        else:
            cal_status = "warming"
    else:
        cal_status = "warming"
        canaries_passing = 5
        canaries_total = 5

    overrides = repo.get_policy_overrides()
    has_policy_rules = bool(
        det.policy.trusted_cidrs
        or det.policy.known_nat_ips
        or det.policy.staff_roles
        or det.policy.sensitive_routes
        or overrides
    )

    routes_list.sort(key=lambda r: (bool(r["baselined"]), -int(r["samples"]), r["service"], r["route_template"]))

    return {
        "range": norm_range,
        "overview_state": overview_state,
        "last_event_ts_ms": last_event_ts_ms,
        "seconds_since_last_event": seconds_since_last_event,
        "unreviewed_alerts_count": unreviewed_alerts_count,
        "total_events_ingested": total_events_ingested,
        "total_alerts": total_alerts,
        "avg_process_ms": round(float(det.avg_process_ms), 4),
        "active_services": active_services,
        "identities": {
            "total": ident_total,
            "veteran": ident_veteran,
            "established": ident_established,
            "probation": ident_probation,
            "anonymous": ident_anonymous,
            "flagged": ident_flagged,
        },
        "identity_coverage": {
            "authenticated_requests": cov_auth,
            "unattributed_requests": max(0, cov_total - cov_auth),
            "total_requests": cov_total,
            "pct": cov_pct,
            "with_tenant_org": cov_org,
        },
        "routes_summary": {
            "total": len(routes_list),
            "baselined": routes_baselined,
            "learning": routes_learning,
        },
        "routes_list": routes_list,
        "destinations_summary": {
            "total": len(connectors),
            "enabled": sum(1 for c in connectors if c.get("enabled")),
            "last_accepted_ms": deliv_sum.get("last_accepted_ms"),
            "failing_count": failing_count,
        },
        "sliding_windows": {
            "total_window_events": total_window_events,
            "active_actors_in_window": active_actors_in_window,
            "window_sec": int(round(det.store.window_ms / 1000.0)),
            "routes_learned": total_routes_learned,
        },
        "time_series": buckets,
        "calibration_health": {
            "status": cal_status,
            "canaries_passing": canaries_passing,
            "canaries_total": canaries_total,
            "services_calibrated": services_calibrated,
        },
        "setup_checklist": {
            "has_traffic": det.events_processed > 0,
            "has_connectors": len(connectors) > 0,
            "has_triggers": len(repo.list_triggers()) > 0,
            "has_policy_rules": has_policy_rules,
        },
    }


_DOCKER_LOCAL_BRIDGE_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_dev_local_peer_allowed(
    peer_host: str,
    *,
    allow_remote: bool = False,
    allow_docker_local: bool = False,
) -> bool:
    """Return True iff `peer_host` is permitted under `dev-local` auth mode."""
    if allow_remote:
        return True
    host = (peer_host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if "%" in host:
        host = host.split("%", 1)[0]
    if host in ("127.0.0.1", "::1", "localhost", "testclient"):
        return True
    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return True
    if allow_docker_local:
        return any(addr.version == net.version and addr in net for net in _DOCKER_LOCAL_BRIDGE_NETS)
    return False


def create_app(
    detector: BehavioralDetector | None = None,
    emitter: AlertEmitter | None = None,
    repository: StateRepository | None = None,
    trace_archive: TraceArchive | None = None,
    snapshot_ttl_s: float = 3600.0,
    tenant_scopes: dict[str, set[str] | frozenset[str]] | None = None,
    console_dist: Path | str | None = None,
    base_path: str | None = None,
    auth_mode: str | None = None,
    auth_tokens: dict[str, tuple[str, Literal["viewer", "responder", "admin"]]] | None = None,
    trusted_proxy_cidrs: list[str] | None = None,
    priors_checkpoint_path: Path | str | None = None,
    priors_checkpoint_interval_s: float | None = None,
    clock_ms: Callable[[], int] | None = None,
) -> FastAPI:
    resolved_clock_ms: Callable[[], int] = clock_ms or (lambda: int(time.time() * 1000))
    det = detector or BehavioralDetector()
    em = emitter or AlertEmitter(
        log_to_stdout=os.environ.get("ODDLEAF_ALERT_STDOUT", "true").lower() in ("1", "true", "yes")
    )
    repo = repository or StateRepository()
    archive = trace_archive or TraceArchive(db_path_hint=repo.db_path)
    trace_svc = TraceQueryService(archive=archive, emitter=em, snapshot_ttl_s=snapshot_ttl_s)
    id_svc = IdentityQueryService(
        detector=det,
        emitter=em,
        repository=repo,
        archive=archive,
        engine_version=ENGINE_VERSION,
        clock_ms=resolved_clock_ms,
    )
    mcp_srv = OddleafMCPServer(
        trace_service=trace_svc,
        repository=repo,
        identity_service=id_svc,
    )
    dispatcher = TriggerDispatcher(
        repo,
        source_registry=det.source_registry,
        clock_ms=resolved_clock_ms,
    )
    broadcaster = SSEBroadcaster(max_queue_size=256)
    observer = TelemetryOverviewObserver()
    recent_logs: deque[dict[str, Any]] = deque(maxlen=2_000)
    started_at = time.monotonic()

    # Apply persisted SQLite policy overrides & identity sources on startup
    _sync_policy_from_overrides(det, repo.get_policy_overrides())
    det.source_registry.sync_from_rows(repo.list_identity_sources())

    # Automatic priors restart checkpointing (ODDLEAF_PRIORS_CHECKPOINT_PATH)
    raw_ckpt = (
        str(priors_checkpoint_path).strip()
        if priors_checkpoint_path is not None
        else os.environ.get("ODDLEAF_PRIORS_CHECKPOINT_PATH", "").strip()
    )
    checkpoint_file: Path | None = Path(raw_ckpt) if raw_ckpt else None
    if priors_checkpoint_interval_s is not None:
        checkpoint_interval_s = max(0.1, float(priors_checkpoint_interval_s))
    else:
        try:
            checkpoint_interval_s = max(
                0.5, float(os.environ.get("ODDLEAF_PRIORS_CHECKPOINT_INTERVAL_S", "300"))
            )
        except ValueError:
            checkpoint_interval_s = 300.0

    if checkpoint_file is not None:
        det.priors_checkpoint_path = str(checkpoint_file)
        if checkpoint_file.is_file() and det.priors_last_loaded_at_ms is None:
            try:
                det.load_priors(checkpoint_file)
            except Exception:
                logging.getLogger(__name__).exception(
                    "Failed loading priors checkpoint from %s", checkpoint_file
                )

    resolved_base_path = _normalize_base_path(
        base_path if base_path is not None else os.environ.get("ODDLEAF_BASE_PATH", "")
    )

    # Operator tokens must not double as collector or bootstrap credentials.
    token_map: dict[str, tuple[str, Literal["viewer", "responder", "admin"]]] = dict(auth_tokens or {})
    for env_key, (principal, role) in (
        ("ODDLEAF_ADMIN_TOKEN", ("admin-token", "admin")),
        ("ODDLEAF_RESPONDER_TOKEN", ("responder-token", "responder")),
        ("ODDLEAF_VIEWER_TOKEN", ("viewer-token", "viewer")),
    ):
        val = os.environ.get(env_key, "").strip()
        if val:
            if val in token_map and token_map[val] != (principal, role):
                raise ValueError("Use a different bearer token for each operator role.")
            token_map[val] = (principal, role)  # type: ignore[assignment]

    configured = auth_mode if auth_mode is not None else os.getenv("ODDLEAF_AUTH_MODE", "")
    resolved_auth_mode = configured.strip().lower() or ("local" if token_map else "dashboard")
    if resolved_auth_mode not in {"local", "dev-local", "dashboard", "proxy", "oidc"}:
        raise ValueError("Unknown ODDLEAF_AUTH_MODE")

    reserved = set(token_map)
    for setting in ("ODDLEAF_INGEST_TOKEN", "ODDLEAF_SETUP_CODE", "ODDLEAF_OIDC_CLIENT_SECRET"):
        value = os.environ.get(setting, "").strip()
        if value:
            if value in reserved:
                raise ValueError(f"{setting} must have a dedicated credential.")
            reserved.add(value)
    if any(repo.has_collector_credential(value) for value in reserved):
        raise ValueError("Use separate credentials for registered collectors and engine settings.")

    def audit_signin(account, action: str) -> None:
        repo.append_audit(
            operator=account.name if account else "anonymous",
            operator_role=account.role if account else "none",
            action="auth." + action,
            resource="console",
            diff={"method": account.method} if account else {},
        )

    dashboard = (
        Dashboard(repo.db_path, resolved_base_path, audit_signin)
        if resolved_auth_mode == "dashboard" else None
    )

    env_tenant_raw = os.environ.get("ODDLEAF_TENANT_SCOPE", "").strip()
    env_allowed_tenants: frozenset[str] | None = (
        frozenset(t.strip() for t in env_tenant_raw.split(",") if t.strip())
        if env_tenant_raw
        else None
    )
    dynamic_tenant_scopes: dict[str, frozenset[str]] = {
        str(k): frozenset(v) for k, v in (tenant_scopes or {}).items()
    }

    def _resolve_tenants(operator: str, request: Request, trust_header: bool) -> frozenset[str] | None:
        scope: frozenset[str] | None = env_allowed_tenants
        if operator in dynamic_tenant_scopes:
            op_set = dynamic_tenant_scopes[operator]
            scope = op_set if scope is None else (scope & op_set)
        if trust_header:
            hdr = request.headers.get("x-oddleaf-allowed-tenants", "").strip()
            if hdr:
                hdr_set = frozenset(t.strip() for t in hdr.split(",") if t.strip())
                scope = hdr_set if scope is None else (scope & hdr_set)
        return scope

    raw_proxy_cidrs = (
        trusted_proxy_cidrs
        if trusted_proxy_cidrs is not None
        else [
            c.strip()
            for c in os.environ.get("ODDLEAF_TRUSTED_PROXY_CIDRS", "").split(",")
            if c.strip()
        ]
    )
    proxy_nets = _parse_cidrs(raw_proxy_cidrs)
    ingest_token = os.environ.get("ODDLEAF_INGEST_TOKEN", "").strip()

    def require_trusted_proxy(request: Request) -> None:
        peer_ip = request.client.host if request.client else ""
        if not proxy_nets or not peer_ip:
            raise HTTPException(
                status_code=403,
                detail="Proxy auth fail-closed: ODDLEAF_TRUSTED_PROXY_CIDRS not satisfied.",
            )
        try:
            peer_addr = ipaddress.ip_address(peer_ip)
        except ValueError as exc:
            raise HTTPException(status_code=403, detail="Invalid proxy client IP.") from exc
        if not any(peer_addr.version == n.version and peer_addr in n for n in proxy_nets):
            raise HTTPException(
                status_code=403,
                detail=f"Proxy auth fail-closed: peer {peer_ip} not in ODDLEAF_TRUSTED_PROXY_CIDRS.",
            )

    async def resolve_operator(request: Request) -> OperatorIdentity:
        mode = resolved_auth_mode
        if mode == "dev-local":
            peer_ip = request.client.host if request.client else ""
            allow_remote = os.environ.get("ODDLEAF_ALLOW_REMOTE_DEV_LOCAL", "").strip().lower() in (
                "1",
                "true",
                "yes",
            )
            allow_docker_local = os.environ.get("ODDLEAF_ALLOW_DOCKER_LOCAL_DEV", "").strip().lower() in (
                "1",
                "true",
                "yes",
            )
            if not _is_dev_local_peer_allowed(
                peer_ip,
                allow_remote=allow_remote,
                allow_docker_local=allow_docker_local,
            ):
                raise HTTPException(
                    status_code=403,
                    detail=(
                        f"dev-local auth mode refuses non-loopback peer '{peer_ip or 'unknown'}'. "
                        "Configure ODDLEAF_AUTH_MODE=local with tokens (or set "
                        "ODDLEAF_ALLOW_REMOTE_DEV_LOCAL=true only in isolated dev environments)."
                    ),
                )
            return OperatorIdentity(
                operator="local-admin",
                role="admin",
                auth_mode=mode,
                allowed_tenants=_resolve_tenants("local-admin", request, trust_header=True),
            )

        if dashboard and not request.headers.get("authorization", "").lower().startswith("bearer "):
            basic = getattr(request.state, "basic", None)
            session = dashboard.active(request) if not request.headers.get("authorization") else None
            account = basic or (session.account if session else None)
            if not account:
                raise HTTPException(status_code=401,detail="Sign in to Oddleaf.")
            return OperatorIdentity(operator=account.name, role=account.role,
                auth_mode="basic" if basic else "dashboard-"+account.method,
                allowed_tenants=_resolve_tenants(account.name, request, trust_header=False))

        if mode in ("local","dashboard"):
            auth_hdr = request.headers.get("authorization", "")
            tok = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
            hit = token_map.get(tok)
            if hit is None:
                raise HTTPException(status_code=401, detail="Authentication required (invalid or missing token).")
            return OperatorIdentity(
                operator=hit[0],
                role=hit[1],
                auth_mode=mode,
                allowed_tenants=_resolve_tenants(hit[0], request, trust_header=False),
            )

        if mode == "proxy":
            require_trusted_proxy(request)
            user = (
                request.headers.get("remote-user")
                or request.headers.get("x-forwarded-user")
                or ""
            ).strip()
            if not user:
                raise HTTPException(status_code=401, detail="Missing Remote-User header from trusted proxy.")
            groups = (
                request.headers.get("remote-groups")
                or request.headers.get("x-forwarded-groups")
                or ""
            )
            return OperatorIdentity(
                operator=user,
                role=_map_groups_to_role(groups),
                auth_mode=mode,
                allowed_tenants=_resolve_tenants(user, request, trust_header=True),
            )

        if mode == "oidc":
            user = (
                request.headers.get("x-auth-request-user")
                or request.headers.get("x-forwarded-user")
                or ""
            ).strip()
            if not user:
                auth_hdr = request.headers.get("authorization", "")
                tok = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
                hit = token_map.get(tok)
                if hit is not None:
                    return OperatorIdentity(
                        operator=hit[0],
                        role=hit[1],
                        auth_mode=mode,
                        allowed_tenants=_resolve_tenants(hit[0], request, trust_header=False),
                    )
                raise HTTPException(status_code=401, detail="OIDC authentication required.")
            require_trusted_proxy(request)
            groups = (
                request.headers.get("x-auth-request-groups")
                or request.headers.get("remote-groups")
                or ""
            )
            return OperatorIdentity(
                operator=user,
                role=_map_groups_to_role(groups),
                auth_mode=mode,
                allowed_tenants=_resolve_tenants(user, request, trust_header=True),
            )

        raise HTTPException(status_code=500, detail=f"Unsupported ODDLEAF_AUTH_MODE '{mode}'.")

    def require_role(min_role: Literal["viewer", "responder", "admin"]):
        min_rank = _ROLE_RANK[min_role]

        def _dep(op: OperatorIdentity = Depends(resolve_operator)) -> OperatorIdentity:
            if _ROLE_RANK.get(op.role, 0) < min_rank:
                raise HTTPException(
                    status_code=403,
                    detail=f"Role '{op.role}' cannot perform this action (requires '{min_role}').",
                )
            return op

        return _dep

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await em.start()
        await dispatcher.start()
        archive.start()
        ckpt_task: asyncio.Task[None] | None = None
        if checkpoint_file is not None:
            async def _periodic_checkpoint() -> None:
                while True:
                    await asyncio.sleep(checkpoint_interval_s)
                    try:
                        det.export_priors(checkpoint_file)
                    except Exception:
                        logging.getLogger(__name__).exception(
                            "Periodic priors checkpoint export failed for %s", checkpoint_file
                        )

            ckpt_task = asyncio.create_task(_periodic_checkpoint())
        try:
            yield
        finally:
            if ckpt_task is not None:
                ckpt_task.cancel()
                try:
                    await ckpt_task
                except asyncio.CancelledError:
                    pass
            if checkpoint_file is not None:
                try:
                    det.export_priors(checkpoint_file)
                except Exception:
                    logging.getLogger(__name__).exception(
                        "Shutdown priors checkpoint export failed for %s", checkpoint_file
                    )
            archive.close()
            await dispatcher.close()
            await em.close()
            if dashboard:
                dashboard.accounts.close()
            repo.close()

    app = FastAPI(
        title="Oddleaf Behavioral Engine",
        version=ENGINE_VERSION,
        description=(
            "Investigate API activity, review alerts, "
            "and configure identity sources and delivery."
        ),
        lifespan=lifespan,
    )
    app.state.dashboard = dashboard
    if dashboard:
        dashboard.mount(app)
    else:
        @app.get("/auth/options")
        async def auth_options():
            return {"external": resolved_auth_mode}
    app.state.detector = det
    app.state.emitter = em
    app.state.repository = repo
    app.state.trace_archive = archive
    app.state.trace_service = trace_svc
    app.state.identity_service = id_svc
    app.state.mcp_server = mcp_srv
    app.state.tenant_scopes = dynamic_tenant_scopes
    app.state.dispatcher = dispatcher
    app.state.broadcaster = broadcaster
    app.state.overview_observer = observer
    app.state.recent_logs = recent_logs

    @app.middleware("http")
    async def _security_headers_middleware(request: Request, call_next: Any) -> Response:
        if (
            request.method not in {"GET", "HEAD", "OPTIONS"}
            and request.headers.get("sec-fetch-site") in {"cross-site", "same-site"}
        ):
            return JSONResponse({"detail": "Use the console origin."}, status_code=403)
        if dashboard and request.url.path.startswith("/v1/") and request.url.path != "/v1/ingest":
            try:
                await dashboard.prepare(request)
            except HTTPException as exc:
                return JSONResponse({"detail":exc.detail}, status_code=exc.status_code,
                                    headers={"Cache-Control":"no-store", **(exc.headers or {})})
        resp: Response = await call_next(request)
        if request.url.path.startswith(("/v1/", "/auth/")):
            resp.headers["Cache-Control"] = "no-store, no-cache, no-transform"
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        ctype = (resp.headers.get("content-type") or "").lower()
        if "text/html" in ctype or request.url.path == "/":
            resp.headers["Content-Security-Policy"] = STRICT_CSP_HEADER
        return resp

    def _audit_and_broadcast(
        op: OperatorIdentity, action: str, resource: str, diff: dict[str, Any]
    ) -> dict[str, Any]:
        entry = repo.append_audit(
            operator=op.operator,
            operator_role=op.role,
            action=action,
            resource=resource,
            diff=diff,
        )
        broadcaster.publish("audit", entry)
        return entry

    # ------------------------------------------------------------------
    # Liveness & Readiness Probes
    # ------------------------------------------------------------------
    @app.get("/healthz")
    @app.get("/health")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "oddleaf-engine", "version": ENGINE_VERSION}

    @app.get("/readyz")
    async def readyz() -> dict[str, object]:
        db_ok = repo.health_check()
        if not db_ok:
            raise HTTPException(status_code=503, detail="State repository unavailable")
        return {
            "status": "ready",
            "version": ENGINE_VERSION,
            "db_ok": db_ok,
            "events_processed": det.events_processed,
        }

    # ------------------------------------------------------------------
    # Data Plane Ingest
    # ------------------------------------------------------------------
    def _record_identity_coverage_for_event(
        ev: TelemetryEvent,
        id_dec: Any,
        *,
        has_ro_trigger_for_service: bool = False,
    ) -> None:
        raw_rcs = tuple(id_dec.reason_codes) if (id_dec is not None and id_dec.reason_codes) else ()
        rcs = set(raw_rcs) if raw_rcs else ({"traffic_only_no_identity"} if ev.identity_evidence is None else set())

        # Choose primary reason code for bounded-cardinality bucket:
        # - Never mark verified events with empty reason_codes as `traffic_only_no_identity`!
        # - Prefer actionable non-`verified_*` reason codes (e.g. `missing_role_claim`) over
        #   informational `verified_*` prefixes so role/mapping gaps rank accurately in status views.
        if ev.identity_evidence is None:
            primary_rc = raw_rcs[0] if raw_rcs else "traffic_only_no_identity"
        elif raw_rcs:
            non_verified = next((c for c in raw_rcs if not c.startswith("verified_")), None)
            primary_rc = non_verified if non_verified is not None else raw_rcs[0]
        else:
            primary_rc = "none"

        # Align status strictly with `repository.ALLOWED_COVERAGE_BUCKET_STATUSES`
        if "role_source_disabled" in rcs:
            status = "disabled"
        elif "role_conflict" in rcs or "tenant_conflict" in rcs:
            status = "conflict"
        elif any(
            x in rcs
            for x in (
                "role_stale_or_expired",
                "token_expired",
                "jwks_trust_cutoff_exceeded",
                "assertion_stale",
            )
        ):
            status = "expired"
        elif any(
            x in rcs
            for x in (
                "untrusted_collector",
                "collector_scope_mismatch",
                "ambiguous_evidence_version",
                "invalid_signature",
                "audience_mismatch",
                "issuer_mismatch",
                "gateway_auth_failed_or_missing",
                "invalid_token_class_id_token",
                "invalid_token_class_refresh_token",
                "disallowed_algorithm",
                "unsupported_token_profile",
            )
        ):
            status = "unverified"
        elif (
            id_dec is not None
            and id_dec.collector_authenticated
            and id_dec.authentication_confirmed
        ):
            status = "authenticated"
        elif (
            id_dec is not None
            and id_dec.collector_authenticated
            and id_dec.token_valid is True
        ):
            status = "token_valid_unconfirmed"
        elif ev.identity_evidence is None:
            status = "traffic_only"
        else:
            status = "unverified"

        is_public = bool(ev.actor_type == "anonymous" and ev.identity_evidence is None)
        is_denied = bool(ev.status_code in (401, 403))
        auth_confirmed = bool(id_dec is not None and id_dec.authentication_confirmed)
        token_presented = bool(
            ev.identity_evidence is not None
            and (
                ev.identity_evidence.origin.source_kind == "oidc_jwt"
                or ev.identity_evidence.decision.token_valid is not None
            )
        )
        token_valid = bool(
            id_dec is not None
            and id_dec.token_valid is True
            and id_dec.collector_authenticated
        )
        role_present = bool(
            id_dec is not None
            and id_dec.role_status == "present"
            and len(id_dec.roles) > 0
        )
        has_support_role = bool(id_dec is not None and id_dec.staff_eligible)
        in_support_cohort = False
        if id_dec is not None and id_dec.source_id:
            src_rec = det.source_registry.get(id_dec.source_id)
            if src_rec is not None:
                cohort_routes = src_rec.config.get("support_cohort_routes")
                if isinstance(cohort_routes, list) and ev.route_template in cohort_routes:
                    in_support_cohort = True

        tenant_routing_required = bool(
            has_ro_trigger_for_service
            or (
                id_dec is not None
                and (
                    id_dec.resource_owner_tenant is not None
                    or id_dec.tenant_status == "conflict"
                )
            )
        )
        tenant_routing_ready = bool(
            tenant_routing_required
            and id_dec is not None
            and id_dec.collector_authenticated
            and id_dec.authentication_confirmed
            and not id_dec.is_historical_archive
            and id_dec.tenant_status == "present"
            and bool(id_dec.resource_owner_tenant or id_dec.active_tenant)
            and "tenant_conflict" not in rcs
            and "role_source_disabled" not in rcs
        )
        tenant_routing_held_back = bool(tenant_routing_required and not tenant_routing_ready)

        repo.record_identity_coverage_event(
            timestamp_ms=ev.timestamp_ms,
            service=ev.service,
            source_id=(id_dec.source_id if id_dec is not None else None) or "",
            status=status,
            reason_code=primary_rc,
            is_public=is_public,
            is_denied=is_denied,
            auth_confirmed=auth_confirmed,
            token_presented=token_presented,
            token_valid=token_valid,
            token_expired="token_expired" in rcs,
            token_wrong_audience="audience_mismatch" in rcs,
            token_unsupported=("unsupported_token_profile" in rcs or "ambiguous_evidence_version" in rcs),
            token_unavailable=(
                "jwks_unavailable_within_grace" in rcs or "jwks_trust_cutoff_exceeded" in rcs
            ),
            role_present=role_present,
            has_support_role=has_support_role,
            in_support_cohort=in_support_cohort,
            tenant_routing_required=tenant_routing_required,
            tenant_routing_ready=tenant_routing_ready,
            tenant_routing_held_back=tenant_routing_held_back,
        )

    @app.post("/v1/ingest", response_model=IngestBatchResponse)
    async def ingest(batch: IngestBatchRequest, request: Request) -> IngestBatchResponse:
        auth_hdr = request.headers.get("authorization", "")
        bearer_tok = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        collector_hdr = request.headers.get("x-oddleaf-collector-id", "").strip()

        # Authenticate collector if credentials are provided
        col_rec: dict[str, Any] | None = None
        if collector_hdr and bearer_tok:
            first_sid: str | None = None
            first_rev: int | None = None
            for ev in batch.events:
                if ev.identity_evidence is not None and ev.identity_evidence.origin.source_id:
                    first_sid = ev.identity_evidence.origin.source_id
                    first_rev = ev.identity_evidence.origin.mapping_revision
                    break
            col_rec = repo.authenticate_identity_collector(
                collector_hdr,
                bearer_tok,
                reported_source_id=first_sid,
                reported_revision=first_rev,
            )

        # A failed collector login must never silently downgrade into anonymous traffic.
        if col_rec is None:
            if collector_hdr:
                raise HTTPException(status_code=401, detail="Invalid collector credentials.")
            if ingest_token:
                if not hmac.compare_digest(bearer_tok.encode(), ingest_token.encode()):
                    raise HTTPException(status_code=401, detail="Invalid ingest token.")
            elif resolved_auth_mode == "dev-local":
                await resolve_operator(request)  # Apply the same peer restrictions as the console.
            else:
                raise HTTPException(status_code=401, detail="Collector authentication required.")

        if col_rec is not None:
            batch_binding: CollectorBinding | None = CollectorBinding(
                collector_id=col_rec["collector_id"],
                authenticated=True,
                allowed_source_ids=frozenset(col_rec["allowed_source_ids"]),
                allowed_services=frozenset(col_rec["allowed_services"]),
                allowed_trust_domains=frozenset(col_rec["allowed_trust_domains"]),
            )
            # Record any additional source revisions reported in this batch
            seen_revs: set[tuple[str, int]] = set()
            for ev in batch.events:
                if (
                    ev.identity_evidence is not None
                    and ev.identity_evidence.origin.source_id
                    and ev.identity_evidence.origin.mapping_revision is not None
                ):
                    pair = (
                        ev.identity_evidence.origin.source_id,
                        int(ev.identity_evidence.origin.mapping_revision),
                    )
                    if pair not in seen_revs:
                        seen_revs.add(pair)
                        repo.authenticate_identity_collector(
                            collector_hdr,
                            bearer_tok,
                            reported_source_id=pair[0],
                            reported_revision=pair[1],
                        )
        else:
            batch_binding = None

        ro_services: set[str] = set()
        for trg in repo.list_triggers():
            if not trg.get("enabled", True):
                continue
            when_obj = trg.get("when") or {}
            if str(when_obj.get("target_mode") or "").strip().lower() == "resource_owner":
                ro_services.add(str(when_obj.get("service") or "*"))

        alert_ids: list[str] = []
        for ev in batch.events:
            eval_now_ms = int(resolved_clock_ms())
            alert = det.process_event(ev, collector_binding=batch_binding, now_ms=eval_now_ms)
            id_dec = det.get_event_identity_decision(ev.event_id)
            observer.record(ev, alert)
            svc = det.store.services.get(ev.service)
            actor = svc.resolve_actor(ev.actor_id) if svc is not None else None
            ev_bits = round(float(actor.last_evidence_bits), 3) if actor is not None else 0.0

            baseline_snap: dict[str, Any] | None = None
            if svc is not None:
                bp50, bp90, bcnt = svc.route_clean_byte_quantiles(ev.route_template, method=ev.method)
                if bcnt >= 5:
                    baseline_snap = {
                        "p50_bytes": round(float(bp50), 1),
                        "p90_bytes": round(float(bp90), 1),
                        "samples": int(bcnt),
                    }
            # NEVER fall back to legacy unsigned jwt_org_hash for trace archive partitioning!
            projected_rec = archive.enqueue_event(
                ev,
                alert_id=alert.alert_id if alert is not None else None,
                baseline_snapshot=baseline_snap,
                verified_tenant=None,
                identity_decision=id_dec,
            )
            _record_identity_coverage_for_event(
                ev,
                id_dec,
                has_ro_trigger_for_service=(ev.service in ro_services or "*" in ro_services),
            )

            verified_active_tenant = (
                id_dec.active_tenant
                if (id_dec is not None and id_dec.tenant_status == "present")
                else None
            )
            verified_res_owner = (
                id_dec.resource_owner_tenant
                if (id_dec is not None and id_dec.tenant_status == "present")
                else None
            )
            log_row = {
                "event_id": ev.event_id,
                "timestamp_ms": ev.timestamp_ms,
                "service": ev.service,
                "actor_id": ev.actor_id,
                "actor_type": ev.actor_type,
                "client_ip": ev.client_ip,
                "client_ref": projected_rec.get("client_ref"),
                "network_ref": projected_rec.get("network_ref"),
                "method": ev.method,
                "route_template": ev.route_template,
                "status_code": ev.status_code,
                "origin_status": ev.origin_status,
                "resp_bytes": ev.resp_bytes,
                "bytes_basis": projected_rec.get("bytes_basis"),
                "latency_ms": ev.latency_ms,
                "duration_ms": projected_rec.get("duration_ms"),
                "requested_page_size": ev.requested_page_size,
                "user_agent": ev.user_agent,
                "jwt_role": ev.jwt_role,
                "jwt_org_hash": ev.jwt_org_hash,
                "verified_tenant": verified_active_tenant,
                "resource_owner_tenant": verified_res_owner,
                "verified_role": id_dec.primary_verified_role if id_dec is not None else None,
                "principal_id": id_dec.principal_id if id_dec is not None else None,
                "authentication_confirmed": bool(id_dec is not None and id_dec.authentication_confirmed),
                "identity_source_id": id_dec.source_id if id_dec is not None else None,
                "identity_reason_codes": list(id_dec.reason_codes) if id_dec is not None else [],
                "evidence_bits": ev_bits,
                "adr003_frozen": bool(alert is not None or ev_bits >= 4.0),
                "alert_id": alert.alert_id if alert is not None else None,
            }
            recent_logs.append(log_row)
            broadcaster.publish("log", log_row)
            if alert is not None:
                em.emit(alert)
                alert_ids.append(alert.alert_id)
                dispatcher.dispatch_for_alert(
                    alert,
                    allowed_cidrs=det.policy.connector_allowed_cidrs,
                    now_ms=eval_now_ms,
                )
                broadcaster.publish("alert", alert.model_dump(mode="json"))
        return IngestBatchResponse(
            accepted=len(batch.events),
            alerts_emitted=len(alert_ids),
            alert_ids=alert_ids,
        )

    # ------------------------------------------------------------------
    # Identity / Auth Introspection
    # ------------------------------------------------------------------
    @app.get("/v1/me")
    async def get_me(request: Request, op: OperatorIdentity = Depends(require_role("viewer"))) -> dict[str, object]:
        return {
            "operator": op.operator,
            "role": op.role,
            "auth_mode": op.auth_mode,
            "permissions": op.permissions(),
            **({"idle_seconds":dashboard.idle} if dashboard and op.auth_mode.startswith("dashboard-") else {}),
        }

    # ------------------------------------------------------------------
    # Existing Read Endpoints (100% backwards-compatible)
    # ------------------------------------------------------------------
    @app.get("/v1/events")
    async def get_events(
        service: str | None = Query(default=None),
        actor_id: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        category: str | None = Query(default=None),
        since_ms: int | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=2000),
        enrich: bool = Query(default=False),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        events = em.query_events(
            service=service,
            actor_id=actor_id,
            severity=severity,
            category=category,
            since_ms=since_ms,
            limit=limit,
        )
        alert_ids = [e.alert_id for e in events]
        deliv_map = repo.delivery_summaries_by_alert(alert_ids)
        verdict_map = repo.latest_verdicts_by_alert(alert_ids)
        default_deliv = {
            "status": "unmatched",
            "http_status": None,
            "connector_name": None,
            "ts_ms": None,
            "count": 0,
        }
        payload: list[dict[str, Any]] = []
        for e in events:
            row = enrich_alert(e) if enrich else e.model_dump(mode="json")
            row["delivery_summary"] = deliv_map.get(e.alert_id, default_deliv)
            v_info = verdict_map.get(e.alert_id)
            row["verdict"] = v_info["verdict"] if v_info is not None else None
            payload.append(row)
        return {
            "events": payload,
            "count": len(events),
            "total_emitted": em.total_emitted,
        }

    @app.get("/v1/alerts/{alert_id}/context")
    async def get_alert_context(
        alert_id: str,
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        """Strictly read-only investigation context for one alert (never triggers outbound sends)."""
        all_alerts = em.query_events(limit=2000)
        target = next((a for a in all_alerts if a.alert_id == alert_id), None)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found")

        deliveries = repo.list_deliveries_for_alert(alert_id)
        deliv_map = repo.delivery_summaries_by_alert([alert_id])
        verdict_map = repo.latest_verdicts_by_alert([a.alert_id for a in all_alerts])

        alert_payload = enrich_alert(target)
        alert_payload["delivery_summary"] = deliv_map.get(
            alert_id,
            {
                "status": "unmatched",
                "http_status": None,
                "connector_name": None,
                "ts_ms": None,
                "count": 0,
            },
        )
        t_verdict = verdict_map.get(alert_id)
        alert_payload["verdict"] = t_verdict["verdict"] if t_verdict is not None else None

        # Read-only routing preview against all saved triggers (zero network I/O)
        triggers = repo.list_triggers()
        connectors_by_id = {c["id"]: c for c in repo.list_connectors(include_secret=False)}
        routing_preview = {
            "preview_only": True,
            "nothing_sent": True,
            "rules": [
                explain_trigger_match(
                    trg,
                    target,
                    connectors_by_id,
                    source_registry=det.source_registry,
                    repo=repo,
                    now_ms=int(resolved_clock_ms()),
                )
                for trg in triggers
            ],
        }

        # Related requests for same (service, actor_id) around alert.timestamp_ms
        same_actor_alerts = [
            a for a in all_alerts if a.service == target.service and a.actor_id == target.actor_id
        ]
        alerts_by_ev_id = {
            str(a.signals.get("cited_event_id")): a
            for a in same_actor_alerts
            if a.signals.get("cited_event_id")
        }
        alerts_by_id = {a.alert_id: a for a in same_actor_alerts}
        alerts_by_ts: dict[int, list[Any]] = {}
        for a in same_actor_alerts:
            alerts_by_ts.setdefault(a.timestamp_ms, []).append(a)

        actor_logs = [
            dict(row)
            for row in recent_logs
            if row.get("service") == target.service and row.get("actor_id") == target.actor_id
        ]
        actor_logs.sort(key=lambda r: int(r.get("timestamp_ms") or 0))

        cited_ev_id = str(target.signals.get("cited_event_id") or "").strip()
        exact_ev_match = bool(
            cited_ev_id and any(str(r.get("event_id") or "") == cited_ev_id for r in actor_logs)
        )
        exact_alert_id_match = any(str(r.get("alert_id") or "") == target.alert_id for r in actor_logs)
        ts_exact_rows = [
            r for r in actor_logs if int(r.get("timestamp_ms") or 0) == target.timestamp_ms
        ]
        unambiguous_ts_match = (not cited_ev_id) and (len(ts_exact_rows) == 1)
        reliable_association = bool(exact_ev_match or exact_alert_id_match or unambiguous_ts_match)

        annotated: list[dict[str, Any]] = []
        for row in actor_logs:
            ev_id = str(row.get("event_id") or "")
            ts = int(row.get("timestamp_ms") or 0)
            row_alert_id = str(row.get("alert_id") or "")

            linked_al = None
            if row_alert_id and row_alert_id in alerts_by_id:
                linked_al = alerts_by_id[row_alert_id]
            elif ev_id and ev_id in alerts_by_ev_id:
                linked_al = alerts_by_ev_id[ev_id]
            elif unambiguous_ts_match and ts == target.timestamp_ms:
                linked_al = target
            elif ts in alerts_by_ts and len(alerts_by_ts[ts]) == 1 and not alerts_by_ts[ts][0].signals.get("cited_event_id"):
                linked_al = alerts_by_ts[ts][0]

            is_this_alert = (
                (exact_ev_match and ev_id == cited_ev_id)
                or (row_alert_id == target.alert_id)
                or (unambiguous_ts_match and ts == target.timestamp_ms)
            )
            if is_this_alert:
                relation = "this_alert"
                linked_id: str | None = target.alert_id
                linked_sev: str | None = target.severity
            elif linked_al is not None:
                relation = "earlier_alert" if ts <= target.timestamp_ms else "later_alert"
                linked_id = linked_al.alert_id
                linked_sev = linked_al.severity
            elif ts <= target.timestamp_ms:
                relation = "before_alert"
                linked_id = None
                linked_sev = None
            else:
                relation = "after_alert"
                linked_id = None
                linked_sev = None

            annotated.append(
                {
                    **row,
                    "relation": relation,
                    "linked_alert_id": linked_id,
                    "linked_alert_severity": linked_sev,
                }
            )

        # Comparing multiple resource owners requires an unrestricted operator.
        ownership = (
            owner_activity(actor_logs, cited_ev_id, det)
            if _op.allowed_tenants is None and exact_ev_match else None
        )
        # Expand short multi-customer incidents without truncating the later requests.
        window_limit = 20 if ownership else 8
        window_rows = [
            r
            for r in annotated
            if abs(int(r.get("timestamp_ms") or 0) - target.timestamp_ms) <= 60_000
        ]
        if window_rows:
            if len(window_rows) > window_limit:
                ranked = sorted(
                    range(len(window_rows)),
                    key=lambda idx: (
                        0
                        if window_rows[idx]["relation"] == "this_alert"
                        else (1 if window_rows[idx]["relation"] in ("earlier_alert", "later_alert") else 2),
                        abs(int(window_rows[idx].get("timestamp_ms") or 0) - target.timestamp_ms),
                    ),
                )[:window_limit]
                ranked.sort()
                related_items = [window_rows[i] for i in ranked]
            else:
                related_items = window_rows
        else:
            ranked_fb = sorted(
                range(len(annotated)),
                key=lambda idx: abs(int(annotated[idx].get("timestamp_ms") or 0) - target.timestamp_ms),
            )[:6]
            ranked_fb.sort()
            related_items = [annotated[i] for i in ranked_fb]

        burst_rows = related_items
        denied_rows = [r for r in burst_rows if int(r.get("status_code") or 200) in (401, 403)]
        err_4xx_rows = [r for r in burst_rows if 400 <= int(r.get("status_code") or 200) < 500]
        denied_times = [int(r.get("timestamp_ms") or 0) for r in denied_rows]
        err_4xx_times = [int(r.get("timestamp_ms") or 0) for r in err_4xx_rows]
        burst_times = [int(r.get("timestamp_ms") or 0) for r in burst_rows]

        denied_span_ms = (max(denied_times) - min(denied_times)) if len(denied_times) >= 2 else 0
        if len(denied_times) >= 2:
            span_ms = denied_span_ms
        elif len(err_4xx_times) >= 2:
            span_ms = max(err_4xx_times) - min(err_4xx_times)
        elif len(burst_times) >= 2:
            span_ms = max(burst_times) - min(burst_times)
        else:
            span_ms = 0

        dom_source = denied_rows if len(denied_rows) >= 2 else burst_rows
        dom_route_counts = Counter(
            str(r.get("route_template") or "") for r in dom_source if r.get("route_template")
        )
        all_route_counts = Counter(
            str(r.get("route_template") or "") for r in burst_rows if r.get("route_template")
        )
        burst_summary = {
            "total_requests": len(burst_rows),
            "denied_count": len(denied_rows),
            "errors_4xx": len(err_4xx_rows),
            "errors_5xx": sum(1 for r in burst_rows if int(r.get("status_code") or 200) >= 500),
            "total_resp_bytes": sum(int(r.get("resp_bytes") or 0) for r in burst_rows),
            "unique_routes": len(all_route_counts),
            "span_ms": span_ms,
            "denied_span_ms": denied_span_ms,
            "before_count": sum(1 for r in annotated if r["relation"] in ("before_alert", "earlier_alert")),
            "after_count": sum(1 for r in annotated if r["relation"] in ("after_alert", "later_alert")),
            "dominant_route": dom_route_counts.most_common(1)[0][0] if dom_route_counts else None,
        }

        related_requests = {
            "total_related_count": len(actor_logs),
            "reliable_association": reliable_association,
            "burst_summary": burst_summary,
            "items": related_items,
        }

        svc_obj = det.store.services.get(target.service)
        actor_obj = svc_obj.resolve_actor(target.actor_id) if svc_obj is not None else None
        actor_context = {
            "tenant_org_hash": target.signals.get("tenant_org_hash"),
            "actor_tenant": target.signals.get("actor_tenant"),
            "resource_owner_tenant": target.signals.get("resource_owner_tenant"),
            "verified_role": target.signals.get("verified_role"),
            "principal_id": target.signals.get("principal_id")
            or (actor_obj.verified_principal_id if actor_obj is not None else None),
            "identity_decision": target.signals.get("identity_decision"),
            "trust_tier": (
                "anonymous"
                if actor_obj.actor_type == "anonymous"
                else (
                    "veteran"
                    if actor_obj.is_veteran(actor_obj.last_seen_ms)
                    else (
                        "probation"
                        if (
                            actor_obj.freshly_provisioned
                            or actor_obj.probation_weight(actor_obj.last_seen_ms) > 0.0
                            or actor_obj.baseline_events < 25
                        )
                        else "established"
                    )
                )
            )
            if actor_obj is not None
            else None,
        }

        # Comparable alerts: strict exact (service, actor_id, tenant_org_hash) isolation!
        target_org = str(target.signals.get("tenant_org_hash") or "").strip()
        target_cats = set(target.categories)
        target_ctx = {str(f) for f in (target.signals.get("context_shift_flags") or [])}

        comparable_alerts: list[dict[str, Any]] = []
        for other in same_actor_alerts:
            if other.alert_id == target.alert_id:
                continue
            other_org = str(other.signals.get("tenant_org_hash") or "").strip()
            if other_org != target_org:
                continue
            other_cats = set(other.categories)
            other_ctx = {str(f) for f in (other.signals.get("context_shift_flags") or [])}
            ov = verdict_map.get(other.alert_id)
            comparable_alerts.append(
                {
                    "alert_id": other.alert_id,
                    "timestamp_ms": other.timestamp_ms,
                    "severity": other.severity,
                    "risk_score": other.risk_score,
                    "evidence_bits": float(other.signals.get("evidence_bits", 0.0) or 0.0),
                    "verdict": ov["verdict"] if ov is not None else None,
                    "shared_categories": sorted(target_cats & other_cats),
                    "added_categories": sorted(target_cats - other_cats),
                    "removed_categories": sorted(other_cats - target_cats),
                    "shared_context_flags": sorted(target_ctx & other_ctx),
                    "added_context_flags": sorted(target_ctx - other_ctx),
                    "cited_route_template": other.signals.get("cited_route_template")
                    or (other.sample_routes[0] if other.sample_routes else None),
                    "cited_status_code": other.signals.get("cited_status_code"),
                    "cited_resp_bytes": other.signals.get("cited_resp_bytes"),
                }
            )
        comparable_alerts.sort(key=lambda c: abs(int(c["timestamp_ms"]) - target.timestamp_ms))

        snap = trace_svc.create_snapshot(_op.to_query_principal())
        cited_rt = target.signals.get("cited_route_template") or (
            target.sample_routes[0] if target.sample_routes else None
        )
        return {
            "alert": alert_payload,
            "actor_context": actor_context,
            "snapshot_id": snap.snapshot_id,
            "cited_event_id": cited_ev_id or None,
            "exact_association": reliable_association,
            "trace_scope": {
                "service": target.service,
                "tenant": actor_context.get("tenant_org_hash"),
                "actor_id": target.actor_id,
                "route_template": cited_rt,
            },
            "deliveries": deliveries,
            "routing_preview": routing_preview,
            "related_requests": related_requests,
            "owner_activity": ownership,
            "comparable_alerts": comparable_alerts,
        }

    # ------------------------------------------------------------------
    # Trace Archive, Request Inspector, Coverage Sources & Read-Only MCP
    # ------------------------------------------------------------------
    @app.post("/v1/traces/query")
    async def post_traces_query(
        payload: TraceQueryRequest,
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        try:
            return trace_svc.query_trace(
                op.to_query_principal(),
                service=payload.service,
                tenant=payload.tenant,
                actor_id=payload.actor_id,
                alert_id=payload.alert_id,
                from_ts=payload.from_ts,
                until_ts=payload.until_ts,
                route_template=payload.route_template,
                status_class=payload.status_class,
                client_ref=payload.client_ref,
                after_event_id=payload.after_event_id,
                min_resp_bytes=payload.min_resp_bytes,
                q=payload.q,
                include=payload.include,
                limit=payload.limit,
                cursor=payload.cursor,
                snapshot_id=payload.snapshot_id,
            )
        except TraceServiceError as exc:
            raise HTTPException(
                status_code=exc.http_status,
                detail={"error": exc.code, "message": str(exc)},
            ) from exc

    @app.get("/v1/requests/{event_id}")
    async def get_trace_request(
        event_id: str,
        snapshot_id: str | None = Query(default=None),
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        try:
            return trace_svc.get_request(
                op.to_query_principal(),
                event_id,
                snapshot_id=snapshot_id,
            )
        except TraceServiceError as exc:
            raise HTTPException(
                status_code=exc.http_status,
                detail={"error": exc.code, "message": str(exc)},
            ) from exc

    @app.post("/v1/requests/batch")
    async def post_trace_requests_batch(
        payload: BatchRequestsRequest,
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        try:
            return trace_svc.get_requests_batch(
                op.to_query_principal(),
                payload.event_ids,
                snapshot_id=payload.snapshot_id,
            )
        except TraceServiceError as exc:
            raise HTTPException(
                status_code=exc.http_status,
                detail={"error": exc.code, "message": str(exc)},
            ) from exc

    @app.get("/v1/coverage/sources")
    async def get_coverage_sources(
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return trace_svc.get_coverage_sources(op.to_query_principal())

    @app.get("/v1/coverage/sources/{source_id:path}")
    async def get_coverage_source_detail(
        source_id: str,
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        try:
            return trace_svc.get_coverage_sources(op.to_query_principal(), source_id=source_id)
        except TraceServiceError as exc:
            raise HTTPException(
                status_code=exc.http_status,
                detail={"error": exc.code, "message": str(exc)},
            ) from exc

    @app.post("/v1/archive/import")
    async def post_archive_import(
        payload: ArchiveImportRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        """Archive-only backfill import. NEVER emits alerts, updates baselines, or fires webhooks.

        Historical events with verified `oddleaf.identity.v1` evidence receive event-time provenance
        only (`is_archive_import=True`, ZERO present-day policy grants or delivery). Legacy unsigned
        `jwt_org_hash` / `jwt_role` fields NEVER receive verified tenant or role provenance.
        """
        decisions_by_event: dict[str, Any] = {}
        for ev in payload.events:
            if ev.identity_evidence is None:
                continue
            orig_cid = (ev.identity_evidence.origin.collector_id or "").strip()
            col_row = repo.get_identity_collector(orig_cid) if orig_cid else None
            if col_row is not None and col_row.get("enabled", True):
                arch_binding: CollectorBinding | None = CollectorBinding(
                    collector_id=col_row["collector_id"],
                    authenticated=True,
                    allowed_source_ids=frozenset(col_row["allowed_source_ids"]),
                    allowed_services=frozenset(col_row["allowed_services"]),
                    allowed_trust_domains=frozenset(col_row["allowed_trust_domains"]),
                )
            else:
                arch_binding = det.default_collector_binding
            decisions_by_event[ev.event_id] = resolve_event_identity(
                ev,
                collector_binding=arch_binding,
                source_registry=det.source_registry,
                policy=det.policy,
                now_ms=ev.timestamp_ms,
                is_archive_import=True,
                deployment_id=det.deployment_id,
            )
        try:
            result = archive.import_records(
                payload.events,
                coverage_gaps=[g.model_dump() for g in payload.coverage_gaps],
                dry_run=payload.dry_run,
                source_id_override=payload.source_id,
                identity_decisions_by_event=decisions_by_event,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if not payload.dry_run:
            _audit_and_broadcast(
                op,
                "archive.import",
                str(result.get("source_id") or "backfill"),
                {
                    "events_scanned": result["events_scanned"],
                    "inserted": result["inserted"],
                    "duplicates_skipped": result["duplicates_skipped"],
                    "gaps_recorded": result["gaps_recorded"],
                },
            )
        return result

    @app.post("/v1/mcp")
    async def post_mcp_jsonrpc(
        request: Request,
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> Response:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Invalid JSON body."},
                },
            )
        if not isinstance(body, dict):
            return JSONResponse(
                status_code=400,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "JSON-RPC request must be an object."},
                },
            )
        out = mcp_srv.handle_jsonrpc(body, op.to_query_principal())
        if out is None:
            return Response(status_code=204)
        return JSONResponse(status_code=200, content=out)

    @app.get("/v1/actors")
    async def get_actors(
        service: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=2000),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        rows = det.list_actors(service=service, limit=limit)
        return {
            "actors": rows,
            "count": len(rows),
        }

    @app.get("/v1/clusters")
    async def get_clusters(
        service: str | None = Query(default=None),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        rows = det.clusters.all_clusters(service=service)
        enriched = [
            {
                **row,
                "archetype": extract_archetype(str(row.get("label", ""))),
                "description": describe_archetype(str(row.get("label", ""))),
            }
            for row in rows
        ]
        return {
            "clusters": enriched,
            "count": len(enriched),
        }

    @app.get("/v1/stats")
    async def get_stats(
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        active_services = sorted(det.store.services.keys())
        active_actors = sum(len(svc.actors) for svc in det.store.services.values())
        linked_rotations = sum(svc.linked_rotations_count for svc in det.store.services.values())
        pyramid_campaigns = sum(
            int(p.get("campaigns_detected", 0) or 0) for p in det.pyramids.snapshot_all()
        )
        clusters_count = len(det.clusters.all_clusters())
        return {
            "uptime_s": round(time.monotonic() - started_at, 2),
            "events_ingested": det.events_processed,
            "alerts_emitted": em.total_emitted,
            "alerts_by_severity": dict(det.alerts_by_severity),
            "alerts_by_category": dict(det.alerts_by_category),
            "active_services": len(active_services),
            "services": active_services,
            "active_actors": active_actors,
            "linked_rotations_count": linked_rotations,
            "pyramid_campaigns_detected": pyramid_campaigns,
            "clusters_count": clusters_count,
            "sequence_model_steps": det.seq_models.total_train_steps(),
            "avg_process_ms": round(det.avg_process_ms, 4),
            "version": ENGINE_VERSION,
            "onboarding_cohorts": {
                svc_name: svc.onboarding.snapshot() for svc_name, svc in det.store.services.items()
            },
            "calibration": det.calibration_snapshot(),
            "policy": det.policy.to_dict(),
            "sse_clients_active": broadcaster.active_clients,
            "triggers_count": len(repo.list_triggers()),
            "connectors_count": len(repo.list_connectors()),
            "webhook_urls_count": len(em.webhook_urls),
            "webhook_success": em.webhook_success,
            "webhook_errors": em.webhook_errors,
            "file_write_errors": em.file_write_errors,
        }

    @app.get("/v1/calibration")
    async def get_calibration(
        service: str | None = Query(default=None),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return det.calibration_snapshot(service=service)

    @app.get("/v1/overview")
    async def get_overview(
        service: str | None = Query(default=None),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return build_overview(
            detector=det,
            emitter=em,
            observer=observer,
            started_at_uptime_s=time.monotonic() - started_at,
            service=service,
        )

    @app.get("/v1/analytics")
    async def get_analytics(
        service: str | None = Query(default=None),
        time_range: Literal["15m", "1h", "6h", "24h", "7d"] = Query(default="1h", alias="range"),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return _build_analytics_snapshot(
            det=det,
            em=em,
            recent_logs=recent_logs,
            repo=repo,
            service=service,
            time_range=time_range,
        )

    # ------------------------------------------------------------------
    # v0.7.0 DX Routes: Triggers, Connectors, Logs, Audit, RBAC/ABAC, Feedback, SSE
    # ------------------------------------------------------------------
    @app.get("/v1/triggers")
    async def list_triggers(
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        items = repo.list_triggers()
        return {"triggers": items, "count": len(items)}

    @app.post("/v1/triggers")
    async def create_trigger(
        payload: TriggerUpsertRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        created = repo.upsert_trigger(payload.model_dump())
        _audit_and_broadcast(op, "trigger.create", created["id"], {"trigger": created})
        return created

    @app.put("/v1/triggers/{trigger_id}")
    async def update_trigger(
        trigger_id: str,
        payload: TriggerUpsertRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        before = repo.get_trigger(trigger_id)
        updated = repo.upsert_trigger(payload.model_dump(), trigger_id=trigger_id)
        _audit_and_broadcast(
            op, "trigger.update", trigger_id, {"before": before, "after": updated}
        )
        return updated

    @app.delete("/v1/triggers/{trigger_id}")
    async def delete_trigger(
        trigger_id: str,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        before = repo.get_trigger(trigger_id)
        if before is None or not repo.delete_trigger(trigger_id):
            raise HTTPException(status_code=404, detail=f"Trigger '{trigger_id}' not found")
        _audit_and_broadcast(op, "trigger.delete", trigger_id, {"deleted": before})
        return {"status": "deleted", "id": trigger_id}

    @app.post("/v1/triggers/dry-run")
    async def trigger_dry_run(
        payload: TriggerDryRunRequest,
        _op: OperatorIdentity = Depends(require_role("responder")),
    ) -> dict[str, object]:
        recent = em.query_events(limit=2000)
        connectors_by_id = {c["id"]: c for c in repo.list_connectors(include_secret=False)}
        return dry_run_trigger(
            payload.when,
            recent,
            connector_ids=payload.connector_ids,
            connectors_by_id=connectors_by_id,
            source_registry=det.source_registry,
            repo=repo,
            now_ms=int(resolved_clock_ms()),
        )

    @app.get("/v1/connectors")
    async def list_connectors(
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        items = repo.list_connectors(include_secret=False)
        return {"connectors": items, "count": len(items)}

    @app.post("/v1/connectors")
    async def create_connector(
        payload: ConnectorUpsertRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        if payload.kind != "ndjson":
            try:
                validate_connector_url(
                    payload.url,
                    allowed_cidrs=det.policy.connector_allowed_cidrs,
                    resolve_dns=False,
                )
            except (SSRFBlockedError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        created = repo.upsert_connector(payload.model_dump())
        _audit_and_broadcast(op, "connector.create", created["id"], {"connector": created})
        return created

    @app.put("/v1/connectors/{connector_id}")
    async def update_connector(
        connector_id: str,
        payload: ConnectorUpsertRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        if payload.kind != "ndjson":
            try:
                validate_connector_url(
                    payload.url,
                    allowed_cidrs=det.policy.connector_allowed_cidrs,
                    resolve_dns=False,
                )
            except (SSRFBlockedError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        before = repo.get_connector(connector_id, include_secret=False)
        updated = repo.upsert_connector(payload.model_dump(), connector_id=connector_id)
        _audit_and_broadcast(
            op, "connector.update", connector_id, {"before": before, "after": updated}
        )
        return updated

    @app.delete("/v1/connectors/{connector_id}")
    async def delete_connector(
        connector_id: str,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        before = repo.get_connector(connector_id, include_secret=False)
        if before is None or not repo.delete_connector(connector_id):
            raise HTTPException(status_code=404, detail=f"Connector '{connector_id}' not found")
        _audit_and_broadcast(op, "connector.delete", connector_id, {"deleted": before})
        return {"status": "deleted", "id": connector_id}

    @app.post("/v1/connectors/{connector_id}/test")
    async def test_connector(
        connector_id: str,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        conn = repo.get_connector(connector_id, include_secret=True)
        if conn is None:
            raise HTTPException(status_code=404, detail=f"Connector '{connector_id}' not found")
        result = await dispatcher.deliver_to_connector(
            conn,
            event_type="oddleaf.connector.test",
            payload={
                "service": "oddleaf-control-plane",
                "severity": "info",
                "summary": f"Synthetic connectivity & HMAC-SHA256 test ping for connector '{conn['name']}'",
                "ts_ms": int(time.time() * 1000),
            },
            trigger_id="test_ping",
            trigger_name="Connector Test Notification",
            is_test=True,
            allowed_cidrs=det.policy.connector_allowed_cidrs,
        )
        _audit_and_broadcast(
            op,
            "connector.test",
            connector_id,
            {"ok": result["ok"], "status_code": result["status_code"], "error": result["error"]},
        )
        return result

    @app.get("/v1/deliveries")
    async def list_deliveries(
        limit: int = Query(default=100, ge=1, le=1000),
        connector_id: str | None = Query(default=None),
        status: str | None = Query(default=None),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return repo.list_deliveries(limit=limit, connector_id=connector_id, status=status)

    @app.get("/v1/logs")
    async def get_logs(
        service: str | None = Query(default=None),
        actor_id: str | None = Query(default=None),
        status_min: int | None = Query(default=None, ge=100, le=599),
        attribution: Literal["all", "unattributed", "attributed"] = Query(default="all"),
        q: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=2000),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        q_low = (q or "").strip().lower()
        out: list[dict[str, Any]] = []
        total_matching = 0
        for row in reversed(recent_logs):
            if service and row["service"] != service:
                continue
            if actor_id and row["actor_id"] != actor_id:
                continue
            if status_min is not None and int(row["status_code"]) < status_min:
                continue
            is_unattr = (
                row.get("actor_type") == "anonymous"
                or str(row.get("actor_id") or "").startswith("anon:")
            )
            if attribution == "unattributed" and not is_unattr:
                continue
            if attribution == "attributed" and is_unattr:
                continue
            if q_low:
                hay = (
                    f"{row['service']} {row['actor_id']} {row['method']} "
                    f"{row['route_template']} {row['client_ip']} {row['status_code']}"
                ).lower()
                if q_low not in hay:
                    continue
            total_matching += 1
            if len(out) < limit:
                out.append(row)
        return {
            "logs": out,
            "count": len(out),
            "total_matching": total_matching,
            "buffer_size": len(recent_logs),
        }

    @app.get("/v1/audit")
    async def get_audit(
        limit: int = Query(default=200, ge=1, le=2000),
        action: str | None = Query(default=None),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        entries, head_hash = repo.list_audit(limit=limit, action=action)
        return {
            "entries": entries,
            "count": len(entries),
            "head_hash": head_hash,
        }

    @app.get("/v1/audit/verify")
    async def verify_audit(
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return repo.verify_chain()

    @app.get("/v1/policy/rbac")
    async def get_policy_rbac(
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return _build_policy_rbac_view(det, repo.get_policy_overrides())

    @app.put("/v1/policy/rbac")
    async def update_policy_rbac(
        payload: PolicyRbacUpdateRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        before = _build_policy_rbac_view(det, repo.get_policy_overrides())
        updates = {k: v for k, v in payload.model_dump().items() if v is not None}
        overrides = repo.set_policy_overrides(updates)
        _sync_policy_from_overrides(det, overrides)
        after = _build_policy_rbac_view(det, overrides)
        _audit_and_broadcast(
            op, "policy.rbac.update", "policy/rbac", {"before": before, "after": after}
        )
        return after

    @app.post("/v1/policy/rbac/evaluate")
    async def evaluate_policy_rbac(
        payload: PolicyRbacEvaluateRequest,
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        view = _build_policy_rbac_view(det, repo.get_policy_overrides())
        role = payload.jwt_role.strip().lower()
        ip = payload.client_ip.strip()
        in_trusted = det.policy.is_trusted_ip(ip)
        is_staff = det.policy.is_staff_role(role)
        is_nat = det.policy.is_known_nat_ip(ip)

        for rule in view["abac_rules"]:
            if not isinstance(rule, dict) or not rule.get("enabled", True):
                continue
            m = rule.get("match") or {}
            roles_in = {str(r).strip().lower() for r in (m.get("jwt_role_in") or [])}
            if roles_in and role not in roles_in:
                continue
            if m.get("ip_in_trusted_cidrs") is True and not in_trusted:
                continue
            max_rpm = m.get("max_cadence_rpm")
            if max_rpm is not None and payload.cadence_rpm > float(max_rpm):
                continue
            eff = rule.get("effect") or {}
            return {
                "matched": True,
                "matched_rule_id": rule.get("id"),
                "matched_rule_name": rule.get("name") or rule.get("id"),
                "ip_in_trusted_cidrs": in_trusted,
                "is_staff_role": is_staff,
                "is_known_nat_ip": is_nat,
                "effect": eff,
                "effect_summary": rule.get("effect_summary") or _format_abac_effect_summary(eff),
                "prior_adjustment_bits": _extract_prior_adjustment_bits(eff),
                "reason": (
                    f"Matched ABAC rule '{rule.get('id')}' "
                    f"(role='{role}', trusted_cidr={in_trusted}, cadence={payload.cadence_rpm:.0f} rpm)."
                ),
            }

        if is_staff and (not det.policy.trusted_cidrs or in_trusted):
            eff_staff = {"allow_cross_tenant": True, "cross_tenant_read_prior_bits": -2.0}
            return {
                "matched": True,
                "matched_rule_id": "builtin-staff-cohort",
                "matched_rule_name": "Static staff_roles policy",
                "ip_in_trusted_cidrs": in_trusted,
                "is_staff_role": True,
                "is_known_nat_ip": is_nat,
                "effect": eff_staff,
                "effect_summary": _format_abac_effect_summary(eff_staff),
                "prior_adjustment_bits": -2.0,
                "reason": f"Role '{role}' is in staff_roles with trusted CIDR check passed.",
            }

        eff_default = {"allow_cross_tenant": False, "cross_tenant_read_prior_bits": 0.0}
        return {
            "matched": False,
            "matched_rule_id": None,
            "matched_rule_name": None,
            "ip_in_trusted_cidrs": in_trusted,
            "is_staff_role": is_staff,
            "is_known_nat_ip": is_nat,
            "effect": eff_default,
            "effect_summary": _format_abac_effect_summary(eff_default),
            "prior_adjustment_bits": 0.0,
            "reason": (
                f"No ABAC exemption matched for role='{role or 'none'}', ip='{ip or 'none'}' "
                f"(trusted_cidr={in_trusted}); standard behavioral scoring applies."
            ),
        }

    @app.post("/v1/feedback")
    async def post_unified_feedback(
        payload: UnifiedFeedbackRequest,
        op: OperatorIdentity = Depends(require_role("responder")),
    ) -> dict[str, object]:
        raw_verdict = payload.verdict or payload.action or ""
        verdict_map = {
            "confirm_threat": ("confirm_threat", "confirm_threat"),
            "approve_expected": ("approve_expected", "approve_expected"),
            "false_positive": ("false_positive", "mark_false_positive"),
            "mark_false_positive": ("false_positive", "mark_false_positive"),
        }
        mapped = verdict_map.get(raw_verdict)
        if mapped is None:
            raise HTTPException(
                status_code=422,
                detail="verdict must be one of: confirm_threat, approve_expected, false_positive",
            )
        norm_verdict, det_action = mapped
        svc = det.store.services.get(payload.service)
        actor = svc.resolve_actor(payload.actor_id) if svc is not None else None
        profile_id = actor.actor_id if actor is not None else payload.actor_id
        key = (payload.service, profile_id)
        _, cal = det.calibration.get(payload.service)
        prev_state: dict[str, Any] = {
            "profile_verdict": det.profile_verdicts.get(key),
            "analyst_approved_cross_tenant": bool(actor.analyst_approved_cross_tenant) if actor else False,
            "confirmed_canaries": list(cal.confirmed_canaries),
        }

        det.apply_analyst_feedback(
            service=payload.service,
            actor_id=payload.actor_id,
            action=det_action,
            note=payload.note,
        )
        # Ensure confirm_threat pins a canary even if alert came from synthetic/archived actor
        if norm_verdict == "confirm_threat" and actor is None and payload.alert_id:
            matched_al = next(
                (a for a in em.query_events(limit=2000) if a.alert_id == payload.alert_id), None
            )
            if matched_al is not None:
                bits = float(matched_al.signals.get("evidence_bits", 0.0) or 0.0)
                if bits > 0:
                    cal.register_confirmed_threat_canary(
                        f"analyst_confirmed:{profile_id}", bits
                    )

        rec = repo.create_feedback(
            alert_id=payload.alert_id,
            service=payload.service,
            actor_id=profile_id,
            verdict=norm_verdict,
            note=payload.note,
            actor_user=op.operator,
            previous_state=prev_state,
        )
        audit_entry = _audit_and_broadcast(
            op,
            f"feedback.{norm_verdict}",
            f"{payload.service}/{profile_id}",
            {
                "feedback_id": rec["id"],
                "alert_id": payload.alert_id,
                "verdict": norm_verdict,
                "note": payload.note,
            },
        )
        broadcaster.publish("calibration", det.calibration_snapshot(service=payload.service))
        return {
            "id": rec["id"],
            "alert_id": rec["alert_id"],
            "service": rec["service"],
            "actor_id": rec["actor_id"],
            "verdict": rec["verdict"],
            "note": rec["note"],
            "undone": rec["undone"],
            "created_at_ms": rec["created_at_ms"],
            "audit_seq": audit_entry["seq"],
        }

    @app.post("/v1/feedback/{feedback_id}/undo")
    async def undo_feedback(
        feedback_id: str,
        op: OperatorIdentity = Depends(require_role("responder")),
    ) -> dict[str, object]:
        rec = repo.get_feedback(feedback_id)
        if rec is None:
            raise HTTPException(status_code=404, detail=f"Feedback '{feedback_id}' not found")
        if rec["undone"]:
            raise HTTPException(status_code=409, detail=f"Feedback '{feedback_id}' already undone")

        prev_state = rec.get("previous_state") or {}
        service = rec["service"]
        actor_id = rec["actor_id"]
        key = (service, actor_id)
        if prev_state.get("profile_verdict") is None:
            det.profile_verdicts.pop(key, None)
        else:
            det.profile_verdicts[key] = prev_state["profile_verdict"]

        svc = det.store.services.get(service)
        actor = svc.resolve_actor(actor_id) if svc is not None else None
        if actor is not None:
            actor.analyst_approved_cross_tenant = bool(prev_state.get("analyst_approved_cross_tenant", False))

        _, cal = det.calibration.get(service)
        if isinstance(prev_state.get("confirmed_canaries"), list):
            cal.confirmed_canaries = [
                (str(c[0]), float(c[1]))
                for c in prev_state["confirmed_canaries"]
                if isinstance(c, (list, tuple)) and len(c) >= 2
            ]
            cal.recalibrate()

        repo.mark_feedback_undone(feedback_id)
        audit_entry = _audit_and_broadcast(
            op,
            "feedback.undo",
            f"{service}/{actor_id}",
            {"feedback_id": feedback_id, "reverted_verdict": rec["verdict"]},
        )
        broadcaster.publish("calibration", det.calibration_snapshot(service=service))
        return {
            "id": feedback_id,
            "undone": True,
            "reverted_verdict": rec["verdict"],
            "audit_seq": audit_entry["seq"],
        }

    @app.get("/v1/stream")
    async def sse_stream(
        request: Request,
        once: bool = Query(default=False, description="Emit initial calibration frame and close (test helper)."),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> StreamingResponse:
        def authorized() -> bool:
            if dashboard and _op.auth_mode.startswith("dashboard-"):
                return dashboard.active(request) is not None
            if dashboard and _op.auth_mode == "basic":
                return dashboard.accounts.current(request.state.basic)
            return True

        q = broadcaster.subscribe()

        async def _event_gen() -> AsyncIterator[str]:
            try:
                init_payload = json.dumps(det.calibration_snapshot(), separators=(",", ":"))
                yield f"event: calibration\nid: 0\ndata: {init_payload}\n\n"
                if once:
                    return
                while True:
                    if not authorized() or await request.is_disconnected():
                        break
                    try:
                        seq, ev_type, data = await asyncio.wait_for(q.get(), timeout=15.0)
                        if not authorized():
                            break
                        body = json.dumps(data, separators=(",", ":"))
                        yield f"event: {ev_type}\nid: {seq}\ndata: {body}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                broadcaster.unsubscribe(q)

        return StreamingResponse(
            _event_gen(),
            media_type="text/event-stream",
            headers={
                "X-Accel-Buffering": "no",
                "Cache-Control": "no-cache, no-transform",
                "Connection": "keep-alive",
            },
        )

    # ------------------------------------------------------------------
    # Profile Investigation, Connections & Reset
    # ------------------------------------------------------------------
    @app.post("/v1/profiles/{service}/{actor_id:path}/feedback")
    async def post_profile_feedback(
        service: str,
        actor_id: str,
        payload: AnalystFeedbackRequest,
        op: OperatorIdentity = Depends(require_role("responder")),
    ) -> dict[str, object]:
        svc = det.store.services.get(service)
        actor = svc.resolve_actor(actor_id) if svc is not None else None
        if actor is None:
            raise HTTPException(status_code=404, detail=f"Profile {service}/{actor_id} not found")
        result = det.apply_analyst_feedback(
            service=service,
            actor_id=actor_id,
            action=payload.action,
            target_value=payload.target_value,
            note=payload.note,
        )
        key = (service, actor.actor_id)
        _audit_and_broadcast(
            op,
            f"profile.feedback.{payload.action}",
            f"{service}/{actor.actor_id}",
            {"action": payload.action, "target_value": payload.target_value, "note": payload.note},
        )
        return {
            **result,
            "verdict_info": det.profile_verdicts.get(key),
            "unlinked_edges": list(det.unlinked_edges.get(key, [])),
        }

    @app.get("/v1/profiles/{service}/{actor_id:path}")
    async def get_profile(
        service: str,
        actor_id: str,
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        detail = build_profile_detail(
            detector=det,
            emitter=em,
            service=service,
            actor_id=actor_id,
        )
        if detail is None:
            raise HTTPException(status_code=404, detail=f"Profile {service}/{actor_id} not found")
        return detail

    @app.get("/v1/connections")
    async def get_connections(
        service: str | None = Query(default=None),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return build_connections(detector=det, service=service)

    # ------------------------------------------------------------------
    # Identity Sources, Coverage, Explain, Diagnostics & Collectors (Oddleaf Identity v1)
    # ------------------------------------------------------------------
    def _validate_identity_body_or_400(data: Any) -> None:
        try:
            validate_safe_identity_payload(data)
        except UnsafeIdentityInputError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/v1/identity/sources")
    async def get_identity_sources(
        service: str | None = Query(default=None),
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return id_svc.list_sources_summary(op.to_query_principal(), service=service)

    @app.post("/v1/identity/sources")
    async def create_identity_source(
        payload: IdentitySourceUpsertRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        raw = payload.model_dump()
        _validate_identity_body_or_400(raw)
        try:
            created = repo.create_or_update_identity_source(
                raw,
                source_id=payload.id,
                actor=op.operator,
                if_revision=payload.if_revision,
                idempotency_key=payload.idempotency_key,
                action="create",
            )
        except RevisionConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "revision_conflict",
                    "message": str(exc),
                    "current_revision": exc.current_revision,
                    "current_config": exc.current_config,
                },
            ) from exc
        det.source_registry.sync_from_rows(repo.list_identity_sources())
        _audit_and_broadcast(
            op,
            "identity.source.create",
            created["id"],
            {
                "source_kind": created["source_kind"],
                "services": created["services"],
                "mode": created["mode"],
                "active_revision": created["active_revision"],
            },
        )
        return created

    @app.get("/v1/identity/sources/{source_id}")
    async def get_identity_source(
        source_id: str,
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        src = repo.get_identity_source(source_id)
        if src is None:
            raise HTTPException(status_code=404, detail=f"Identity source '{source_id}' not found")
        return src

    @app.put("/v1/identity/sources/{source_id}")
    async def update_identity_source(
        source_id: str,
        payload: IdentitySourceUpsertRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        raw = payload.model_dump()
        _validate_identity_body_or_400(raw)
        try:
            updated = repo.create_or_update_identity_source(
                raw,
                source_id=source_id,
                actor=op.operator,
                if_revision=payload.if_revision,
                idempotency_key=payload.idempotency_key,
                action="update",
            )
        except RevisionConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "revision_conflict",
                    "message": str(exc),
                    "current_revision": exc.current_revision,
                    "current_config": exc.current_config,
                },
            ) from exc
        det.source_registry.sync_from_rows(repo.list_identity_sources())
        _audit_and_broadcast(
            op,
            "identity.source.update",
            source_id,
            {
                "mode": updated["mode"],
                "enabled": updated["enabled"],
                "active_revision": updated["active_revision"],
            },
        )
        return updated

    @app.delete("/v1/identity/sources/{source_id}")
    async def delete_identity_source(
        source_id: str,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        before = repo.get_identity_source(source_id)
        if before is None or not repo.delete_identity_source(source_id):
            raise HTTPException(status_code=404, detail=f"Identity source '{source_id}' not found")
        det.source_registry.sync_from_rows(repo.list_identity_sources())
        _audit_and_broadcast(
            op,
            "identity.source.delete",
            source_id,
            {"deleted_revision": before["active_revision"]},
        )
        return {"status": "deleted", "id": source_id}

    @app.get("/v1/identity/sources/{source_id}/status")
    async def get_identity_source_status(
        source_id: str,
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        try:
            return id_svc.get_source_status(op.to_query_principal(), source_id)
        except TraceServiceError as exc:
            raise HTTPException(
                status_code=exc.http_status,
                detail={"error": exc.code, "message": str(exc)},
            ) from exc

    @app.get("/v1/identity/sources/{source_id}/revisions")
    async def get_identity_source_revisions(
        source_id: str,
        limit: int = Query(default=50, ge=1, le=200),
        _op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        if repo.get_identity_source(source_id) is None:
            raise HTTPException(status_code=404, detail=f"Identity source '{source_id}' not found")
        revs = repo.list_identity_source_revisions(source_id, limit=limit)
        return {"source_id": source_id, "revisions": revs, "count": len(revs)}

    @app.post("/v1/identity/sources/{source_id}/test")
    async def test_identity_source(
        source_id: str,
        request: Request,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        src = repo.get_identity_source(source_id)
        if src is None:
            raise HTTPException(status_code=404, detail=f"Identity source '{source_id}' not found")
        body: dict[str, Any] = {}
        raw_bytes = await request.body()
        if raw_bytes:
            try:
                parsed = json.loads(raw_bytes)
            except json.JSONDecodeError as exc:
                raise HTTPException(status_code=400, detail="Invalid JSON body.") from exc
            if not isinstance(parsed, dict):
                raise HTTPException(status_code=400, detail="Request body must be a JSON object.")
            body = parsed
        _validate_identity_body_or_400(body)
        allowed_test_keys = {"fixture"}
        unknown_keys = set(body.keys()) - allowed_test_keys
        if unknown_keys:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Unsupported self-test parameter(s): {sorted(unknown_keys)}. "
                    "Bounded self-test accepts only 'fixture' (never arbitrary URLs, raw tokens, or keys)."
                ),
            )
        fixture = str(body.get("fixture") or "current_config").strip()
        try:
            res = id_svc.run_bounded_self_test(src, fixture=fixture)
        except UnsafeIdentityInputError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _audit_and_broadcast(
            op,
            "identity.source.test",
            source_id,
            {"fixture": fixture, "passed": res["passed"]},
        )
        return res

    @app.post("/v1/identity/sources/{source_id}/preview")
    async def preview_identity_source(
        source_id: str,
        request: Request,
        _op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        src = repo.get_identity_source(source_id)
        if src is None:
            raise HTTPException(status_code=404, detail=f"Identity source '{source_id}' not found")
        raw_bytes = await request.body()
        proposed: dict[str, Any] = {}
        if raw_bytes:
            try:
                parsed = json.loads(raw_bytes)
            except json.JSONDecodeError as exc:
                raise HTTPException(status_code=400, detail="Invalid JSON body.") from exc
            if not isinstance(parsed, dict):
                raise HTTPException(status_code=400, detail="Preview body must be a JSON object.")
            proposed = parsed
        _validate_identity_body_or_400(proposed)
        return id_svc.preview_source_change(src, proposed)

    @app.post("/v1/identity/sources/{source_id}/apply")
    async def apply_identity_source(
        source_id: str,
        payload: IdentitySourceApplyRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        if repo.get_identity_source(source_id) is None:
            raise HTTPException(status_code=404, detail=f"Identity source '{source_id}' not found")
        raw = payload.model_dump(exclude_none=True)
        _validate_identity_body_or_400(raw)
        try:
            applied = repo.create_or_update_identity_source(
                raw,
                source_id=source_id,
                actor=op.operator,
                if_revision=payload.if_revision,
                idempotency_key=payload.idempotency_key,
                action="apply",
            )
        except RevisionConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "revision_conflict",
                    "message": str(exc),
                    "current_revision": exc.current_revision,
                    "current_config": exc.current_config,
                },
            ) from exc
        det.source_registry.sync_from_rows(repo.list_identity_sources())
        _audit_and_broadcast(
            op,
            "identity.source.apply",
            source_id,
            {
                "mode": applied["mode"],
                "enabled": applied["enabled"],
                "active_revision": applied["active_revision"],
                "idempotent_replay": bool(applied.get("idempotent_replay", False)),
            },
        )
        return applied

    @app.post("/v1/identity/sources/{source_id}/rollback")
    async def rollback_identity_source(
        source_id: str,
        payload: IdentitySourceRollbackRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        if repo.get_identity_source(source_id) is None:
            raise HTTPException(status_code=404, detail=f"Identity source '{source_id}' not found")
        target_rev = payload.target_revision if payload.target_revision is not None else payload.to_revision
        if target_rev is None:
            raise HTTPException(
                status_code=400,
                detail="Specify target_revision (or to_revision) to roll back to.",
            )
        try:
            rolled = repo.rollback_identity_source(
                source_id,
                target_revision=target_rev,
                if_revision=payload.if_revision,
                actor=op.operator,
                idempotency_key=payload.idempotency_key,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RevisionConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "revision_conflict",
                    "message": str(exc),
                    "current_revision": exc.current_revision,
                    "current_config": exc.current_config,
                },
            ) from exc
        det.source_registry.sync_from_rows(repo.list_identity_sources())
        _audit_and_broadcast(
            op,
            "identity.source.rollback",
            source_id,
            {
                "target_revision": target_rev,
                "active_revision": rolled["active_revision"],
                "mode": rolled["mode"],
                "enabled": rolled["enabled"],
            },
        )
        return rolled

    @app.post("/v1/identity/sources/{source_id}/disable")
    async def disable_identity_source(
        source_id: str,
        payload: IdentitySourceDisableRequest | None = None,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        reason = payload.reason if payload is not None else ""
        disabled = repo.disable_identity_source(source_id, actor=op.operator, reason=reason)
        if disabled is None:
            raise HTTPException(status_code=404, detail=f"Identity source '{source_id}' not found")
        # Immediate engine-side kill switch even if collector is disconnected!
        det.source_registry.sync_from_rows(repo.list_identity_sources())
        _audit_and_broadcast(
            op,
            "identity.source.disable",
            source_id,
            {"reason": reason, "active_revision": disabled["active_revision"]},
        )
        return disabled

    @app.get("/v1/identity/coverage")
    async def get_identity_coverage(
        service: str | None = Query(default=None),
        source_id: str | None = Query(default=None),
        from_ms: int | None = Query(default=None, ge=0),
        until_ms: int | None = Query(default=None, ge=0),
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return id_svc.get_identity_coverage(
            op.to_query_principal(),
            service=service,
            source_id=source_id,
            from_ms=from_ms,
            until_ms=until_ms,
        )

    @app.get("/v1/identity/events/{event_id}/explain")
    async def explain_identity_event(
        event_id: str,
        op: OperatorIdentity = Depends(require_role("responder")),
    ) -> dict[str, object]:
        try:
            return id_svc.explain_event_identity(op.to_query_principal(), event_id)
        except TraceServiceError as exc:
            raise HTTPException(
                status_code=exc.http_status,
                detail={"error": exc.code, "message": str(exc)},
            ) from exc

    @app.get("/v1/identity/diagnostics")
    async def get_identity_diagnostics(
        op: OperatorIdentity = Depends(require_role("viewer")),
    ) -> dict[str, object]:
        return id_svc.build_diagnostics_bundle(op.to_query_principal())

    @app.get("/v1/identity/collectors")
    async def list_identity_collectors(
        _op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        items = repo.list_identity_collectors()
        return {"collectors": items, "count": len(items)}

    @app.post("/v1/identity/collectors")
    async def register_identity_collector(
        payload: IdentityCollectorRegisterRequest,
        op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, object]:
        if payload.token and payload.token.strip() in reserved:
            raise HTTPException(status_code=400, detail="Use a dedicated collector credential.")
        # Validate no raw JWT/private key leaked into collector metadata
        _validate_identity_body_or_400(
            {
                "collector_id": payload.collector_id,
                "name": payload.name,
                "peer_identity": payload.peer_identity,
                "allowed_source_ids": payload.allowed_source_ids,
                "allowed_services": payload.allowed_services,
                "allowed_trust_domains": payload.allowed_trust_domains,
            }
        )
        try:
            rec = repo.upsert_identity_collector(
                collector_id=payload.collector_id,
                name=payload.name,
                token=payload.token,
                peer_identity=payload.peer_identity,
                allowed_source_ids=payload.allowed_source_ids,
                allowed_services=payload.allowed_services,
                allowed_trust_domains=payload.allowed_trust_domains,
                enabled=payload.enabled,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _audit_and_broadcast(
            op,
            "identity.collector.register",
            rec["collector_id"],
            {
                "allowed_source_ids": rec["allowed_source_ids"],
                "allowed_services": rec["allowed_services"],
                "allowed_trust_domains": rec["allowed_trust_domains"],
                "enabled": rec["enabled"],
            },
        )
        return rec

    @app.post("/v1/reset")
    async def reset_engine(
        truncate_log: bool = Query(default=False),
        clear_config: bool = Query(default=False),
        _op: OperatorIdentity = Depends(require_role("admin")),
    ) -> dict[str, str]:
        det.reset()
        em.reset(truncate_log=truncate_log)
        observer.reset()
        recent_logs.clear()
        archive.reset()
        trace_svc.reset()
        repo.reset_runtime_data(clear_config=clear_config)
        det.source_registry.sync_from_rows(repo.list_identity_sources())
        return {"status": "reset"}

    # ------------------------------------------------------------------
    # Static Console SPA Serving (console/dist) with ODDLEAF_BASE_PATH & Fallback
    # ------------------------------------------------------------------
    def _render_console_index() -> HTMLResponse:
        dist_dir = _resolve_console_dist(console_dist)
        if dist_dir is not None:
            index_file = dist_dir / "index.html"
            raw_html = index_file.read_text(encoding="utf-8")
            injected = _inject_oddleaf_config(raw_html, resolved_base_path)
            return HTMLResponse(
                content=injected,
                headers={"Cache-Control": "no-cache"},
            )
        return HTMLResponse("<p>Build the Oddleaf console with <code>npm ci &amp;&amp; npm run build</code> in <code>console/</code>.</p>")

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return _render_console_index()

    @app.get("/assets/{asset_path:path}")
    async def serve_console_asset(asset_path: str) -> Response:
        dist_dir = _resolve_console_dist(console_dist)
        if dist_dir is None:
            raise HTTPException(status_code=404, detail="Console assets not built")
        assets_root = (dist_dir / "assets").resolve()
        target = (assets_root / asset_path).resolve()
        if not target.is_relative_to(assets_root) or not target.is_file():
            raise HTTPException(status_code=404, detail="Asset not found")
        media_type, _ = mimetypes.guess_type(str(target))
        return FileResponse(
            path=target,
            media_type=media_type or "application/octet-stream",
            headers={"Cache-Control": "public, max-age=31536000, immutable"},
        )

    @app.get("/{spa_path:path}")
    async def serve_console_root_or_spa(spa_path: str) -> Response:
        # Never swallow API or probe routes
        if spa_path.startswith("v1/") or spa_path in ("v1", "health", "healthz", "readyz"):
            raise HTTPException(status_code=404, detail="Not found")
        dist_dir = _resolve_console_dist(console_dist)
        if dist_dir is not None and spa_path:
            candidate = (dist_dir / spa_path).resolve()
            if candidate.is_relative_to(dist_dir) and candidate.is_file():
                media_type, _ = mimetypes.guess_type(str(candidate))
                return FileResponse(
                    path=candidate,
                    media_type=media_type or "application/octet-stream",
                    headers={"Cache-Control": "public, max-age=3600"},
                )
        return _render_console_index()

    return app


app = create_app()


def main() -> None:
    host = os.environ.get("ODDLEAF_ENGINE_HOST", "127.0.0.1")
    port = int(os.environ.get("ODDLEAF_ENGINE_PORT", "8000"))
    uvicorn.run("oddleaf_engine.api:app", host=host, port=port, log_level="info", proxy_headers=False, access_log=False)


if __name__ == "__main__":
    main()
