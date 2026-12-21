"""Shared In-Process Trace Query Service backing HTTP APIs and Read-Only MCP Tools (Oddleaf).

Guarantees Console === HTTP === MCP consistency by serving both FastAPI routes and MCP
tools from the exact same query engine, snapshot watermarks, tenant isolation checks,
HMAC-bound pagination cursors, and privacy-safe `trace.request.v1` formatting.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.trace_archive import TRACKED_SOURCE_FIELDS, TraceArchive

DEFAULT_SNAPSHOT_TTL_S: float = 3600.0
MAX_TRACE_LIMIT: int = 200
MAX_BATCH_EVENT_IDS: int = 25
MAX_RESPONSE_BYTES: int = 131_072  # 128 KB server-side byte budget

DEFAULT_REQUEST_LIMITS: tuple[str, ...] = (
    "Response content and recipient unknown",
    "A shared client fingerprint does not identify a person",
)


class TraceServiceError(Exception):
    code: str = "trace_error"
    http_status: int = 400


class SnapshotExpiredError(TraceServiceError):
    code = "snapshot_expired"
    http_status = 410


class InvalidCursorError(TraceServiceError):
    code = "invalid_cursor"
    http_status = 400


class TraceValidationError(TraceServiceError):
    code = "invalid_arguments"
    http_status = 400


class PermissionDeniedError(TraceServiceError):
    code = "permission_denied"
    http_status = 403


class UnavailableError(TraceServiceError):
    code = "unavailable"
    http_status = 404


@dataclass(frozen=True)
class QueryPrincipal:
    operator: str
    role: Literal["viewer", "responder", "admin"]
    allowed_tenants: frozenset[str] | None = None  # None => all tenants authorized

    def can_access_tenant(self, tenant: str | None) -> bool:
        if self.allowed_tenants is None:
            return True
        norm = (tenant or "").strip()
        if not norm:
            return False
        return norm in self.allowed_tenants

    def tenants_digest(self) -> str:
        if self.allowed_tenants is None:
            return "*"
        return ",".join(sorted(self.allowed_tenants))


@dataclass
class TraceSnapshot:
    snapshot_id: str
    as_of_ms: int
    created_at_ms: int
    expires_at_ms: int
    principal_id: str
    allowed_tenants: frozenset[str] | None


def ms_to_iso_utc(ts_ms: int | None) -> str | None:
    if ts_ms is None:
        return None
    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_iso_utc_to_ms(raw: str | int | None) -> int | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, int):
        return raw
    s = str(raw).strip()
    if not s:
        return None
    if s.isdigit():
        return int(s)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError as exc:
        raise TraceValidationError(f"Invalid ISO-8601 UTC timestamp '{raw}'") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(round(dt.timestamp() * 1000.0))


def _status_class_matches(status_code: int, status_class: str | None) -> bool:
    if not status_class:
        return True
    sc = status_class.strip().lower()
    if sc == "2xx":
        return 200 <= status_code < 300
    if sc == "3xx":
        return 300 <= status_code < 400
    if sc == "4xx":
        return 400 <= status_code < 500
    if sc == "5xx":
        return 500 <= status_code < 600
    raise TraceValidationError(f"Unsupported status_class '{status_class}' (use 2xx, 3xx, 4xx, or 5xx)")


def _human_bytes(n: int) -> str:
    val = max(0, int(n))
    if val >= 1_000_000:
        return f"{val / 1_000_000:.1f} MB"
    if val >= 1_000:
        return f"{val / 1_000:.1f} KB"
    return f"{val:,} B"


def _utc_date_str(ts_ms: int) -> str:
    return datetime.fromtimestamp(max(0, int(ts_ms)) / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")


def _route_family_stem(route_template: str) -> str:
    """Derive a generic route family stem (e.g. `/api/v1/admin/orgs/export_3` -> `/api/v1/admin/orgs/export`)."""
    raw = (route_template or "/").split("?", 1)[0].rstrip("/") or "/"
    parts = [p for p in raw.split("/") if p]
    if not parts:
        return "/"
    last = parts[-1]
    if last.startswith("{") and last.endswith("}"):
        if len(parts) >= 2:
            return "/" + "/".join(parts[:-1])
        return raw
    if "_" in last:
        prefix = last.split("_", 1)[0]
        if len(prefix) >= 3 and prefix.isalpha():
            return "/" + "/".join(parts[:-1] + [prefix])
    return raw


def _route_labels(route_template: str) -> tuple[str, str]:
    """Return `(contextual_label, short_label)` derived purely from route path segments."""
    stem = _route_family_stem(route_template)
    raw_segs = [p for p in stem.split("/") if p]
    skip = {"api", "v1", "v2", "v3", "collections", "records", "orgs", "users", "user"}
    clean_segs: list[str] = []
    for seg in raw_segs:
        if seg.startswith("{") and seg.endswith("}"):
            continue
        low = seg.lower().replace("-", " ").replace("_", " ").strip()
        if not low or low in skip:
            continue
        clean_segs.append(low)
    if not clean_segs:
        return "endpoint", "endpoint"
    short_lbl = clean_segs[-1]
    if "admin" in clean_segs[:-1] and short_lbl != "admin":
        return f"admin {short_lbl}", short_lbl
    return short_lbl, short_lbl


def _pluralize_label(label: str, count: int) -> str:
    if count == 1:
        return label
    if label.endswith(("s", "x", "z", "ch", "sh")):
        return f"{label}es"
    return f"{label}s"


def _format_gap_duration(from_ms: int, until_ms: int) -> str:
    dur_ms = max(0, int(until_ms) - int(from_ms))
    if dur_ms >= 3_600_000:
        hours = max(1, int(round(dur_ms / 3_600_000.0)))
        return f"{hours}h"
    mins = max(1, int(round(dur_ms / 60_000.0)))
    return f"{mins}m"


def _adapter_source_field_map(adapter: str) -> dict[str, str]:
    low = (adapter or "").lower()
    if low == "envoy_als":
        return {
            "timestamp": "common_properties.start_time",
            "method": "request.request_method",
            "route_template": "request.path (normalized)",
            "status_code": "response.response_code",
            "origin_status": "response.upstream_response_code",
            "resp_bytes": "response.response_headers_bytes + response_body_bytes",
            "req_bytes": "request.request_headers_bytes + request_body_bytes",
            "duration_ms": "common_properties.time_to_last_downstream_tx_byte",
            "first_downstream_byte_ms": "common_properties.time_to_first_downstream_tx_byte",
            "upstream_connect_ms": "common_properties.time_to_first_upstream_tx_byte",
            "protocol": "protocol_version",
            "tls_version": "common_properties.tls_properties.tls_version",
            "client_ref": "header_name_set + tls_properties (HMAC)",
            "network_ref": "common_properties.downstream_remote_address (/24 HMAC)",
        }
    if low.startswith("nginx"):
        return {
            "timestamp": "time_iso8601 / msec",
            "method": "request_method",
            "route_template": "request_uri (normalized)",
            "status_code": "status",
            "origin_status": "upstream_status",
            "resp_bytes": "bytes_sent / body_bytes_sent",
            "req_bytes": "request_length",
            "duration_ms": "request_time (s -> ms)",
            "first_downstream_byte_ms": "upstream_header_time",
            "upstream_connect_ms": "upstream_connect_time",
            "protocol": "server_protocol",
            "tls_version": "ssl_protocol",
            "client_ref": "header_name_set (HMAC)",
            "network_ref": "remote_addr (/24 HMAC)",
        }
    if low.startswith("traefik"):
        return {
            "timestamp": "StartUTC",
            "method": "RequestMethod",
            "route_template": "RequestPath (normalized)",
            "status_code": "DownstreamStatus",
            "origin_status": "OriginStatus",
            "resp_bytes": "DownstreamContentSize",
            "req_bytes": "RequestContentSize",
            "duration_ms": "Duration (ns -> ms)",
            "first_downstream_byte_ms": "not_emitted",
            "upstream_connect_ms": "OriginDuration (ns -> ms)",
            "protocol": "RequestProtocol",
            "tls_version": "TLSVersion",
            "client_ref": "header_name_set + tls (HMAC)",
            "network_ref": "ClientHost (/24 HMAC)",
        }
    if low.startswith("caddy"):
        return {
            "timestamp": "ts",
            "method": "request.method",
            "route_template": "request.uri (normalized)",
            "status_code": "status",
            "origin_status": "upstream_status",
            "resp_bytes": "size",
            "req_bytes": "request.headers.Content-Length",
            "duration_ms": "duration (s -> ms)",
            "first_downstream_byte_ms": "not_emitted",
            "upstream_connect_ms": "not_emitted",
            "protocol": "request.proto",
            "tls_version": "request.tls.version",
            "client_ref": "header_name_set + tls (HMAC)",
            "network_ref": "request.remote_ip (/24 HMAC)",
        }
    return {
        "timestamp": "timestamp_ms",
        "method": "method",
        "route_template": "route_template",
        "status_code": "status_code",
        "origin_status": "origin_status",
        "resp_bytes": "resp_bytes",
        "req_bytes": "req_bytes",
        "duration_ms": "duration_ms / latency_ms",
        "first_downstream_byte_ms": "first_downstream_byte_ms",
        "upstream_connect_ms": "upstream_connect_ms",
        "protocol": "protocol",
        "tls_version": "tls_version",
        "client_ref": "header_fingerprint + tls_fingerprint (HMAC)",
        "network_ref": "client_ip (/24 HMAC)",
    }


def _trust_label(ip_trust_basis: str | None) -> str:
    if ip_trust_basis == "trusted_proxy_xff":
        return "trusted_proxy_forwarded"
    if ip_trust_basis == "untrusted_forwarded_ignored":
        return "socket_peer_only_forwarded_ignored"
    return "observed_at_proxy"


class TraceQueryService:
    """Single shared service powering Trace HTTP endpoints & Read-Only MCP tools."""

    def __init__(
        self,
        *,
        archive: TraceArchive,
        emitter: AlertEmitter,
        snapshot_ttl_s: float = DEFAULT_SNAPSHOT_TTL_S,
        cursor_secret: str | None = None,
    ) -> None:
        self.archive = archive
        self.emitter = emitter
        self.snapshot_ttl_s = snapshot_ttl_s
        self._cursor_key = (cursor_secret or "oddleaf-trace-cursor-v1").encode("utf-8")
        self._lock = threading.RLock()
        self._snapshots: dict[str, TraceSnapshot] = {}
        self._snap_seq: int = 0

    def reset(self) -> None:
        with self._lock:
            self._snapshots.clear()
            self._snap_seq = 0

    # ------------------------------------------------------------------
    # Snapshot Watermarks
    # ------------------------------------------------------------------
    def create_snapshot(
        self,
        principal: QueryPrincipal,
        *,
        as_of_ms: int | None = None,
        ttl_s: float | None = None,
    ) -> TraceSnapshot:
        now_ms = int(time.time() * 1000)
        eff_ttl = self.snapshot_ttl_s if ttl_s is None else ttl_s
        # Anchor watermark to max(now_ms, newest archived/alert timestamp) so historical
        # seeded or replayed datasets are cleanly visible within the watermark.
        _, newest_ts = self.archive.time_bounds()
        if as_of_ms is None:
            eff_as_of = max(now_ms, newest_ts or 0)
        else:
            eff_as_of = int(as_of_ms)

        day_tag = datetime.fromtimestamp(now_ms / 1000.0, tz=timezone.utc).strftime("%Y%m%d")
        with self._lock:
            self._snap_seq += 1
            sid = f"snap_{day_tag}_{self._snap_seq:02d}_{uuid.uuid4().hex[:4]}"
            snap = TraceSnapshot(
                snapshot_id=sid,
                as_of_ms=eff_as_of,
                created_at_ms=now_ms,
                expires_at_ms=now_ms + int(round(eff_ttl * 1000.0)),
                principal_id=principal.operator,
                allowed_tenants=principal.allowed_tenants,
            )
            self._snapshots[sid] = snap
            # Prune expired snapshots if table grows large
            if len(self._snapshots) > 512:
                expired = [k for k, v in self._snapshots.items() if now_ms > v.expires_at_ms]
                for k in expired:
                    self._snapshots.pop(k, None)
            return snap

    def resolve_snapshot(
        self,
        snapshot_id: str | None,
        principal: QueryPrincipal,
        *,
        allow_create: bool = True,
    ) -> TraceSnapshot:
        if not snapshot_id:
            if not allow_create:
                raise SnapshotExpiredError("Missing snapshot_id.")
            return self.create_snapshot(principal)

        now_ms = int(time.time() * 1000)
        with self._lock:
            snap = self._snapshots.get(snapshot_id)
        if snap is None or now_ms > snap.expires_at_ms:
            raise SnapshotExpiredError(
                f"Snapshot '{snapshot_id}' is unknown or expired; start a new query to refresh."
            )
        # Re-check principal authorization against current principal (fail-closed on revocation!)
        if snap.principal_id != principal.operator:
            raise PermissionDeniedError("Snapshot belongs to a different operator principal.")
        if principal.allowed_tenants is not None:
            if snap.allowed_tenants is None:
                # Principal was narrowed/revoked after snapshot creation -> narrow live enforcement
                return TraceSnapshot(
                    snapshot_id=snap.snapshot_id,
                    as_of_ms=snap.as_of_ms,
                    created_at_ms=snap.created_at_ms,
                    expires_at_ms=snap.expires_at_ms,
                    principal_id=snap.principal_id,
                    allowed_tenants=principal.allowed_tenants,
                )
            if not snap.allowed_tenants.issubset(principal.allowed_tenants):
                return TraceSnapshot(
                    snapshot_id=snap.snapshot_id,
                    as_of_ms=snap.as_of_ms,
                    created_at_ms=snap.created_at_ms,
                    expires_at_ms=snap.expires_at_ms,
                    principal_id=snap.principal_id,
                    allowed_tenants=snap.allowed_tenants & principal.allowed_tenants,
                )
        return snap

    # ------------------------------------------------------------------
    # HMAC-Bound Cursors
    # ------------------------------------------------------------------
    def _scope_filter_digest(self, scope: dict[str, Any], filters: dict[str, Any]) -> str:
        raw = json.dumps({"scope": scope, "filters": filters}, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def _encode_cursor(
        self,
        *,
        snapshot_id: str,
        principal: QueryPrincipal,
        digest: str,
        ts_ms: int,
        event_id: str,
    ) -> str:
        payload = {
            "s": snapshot_id,
            "p": principal.operator,
            "t": principal.tenants_digest(),
            "d": digest,
            "ts": ts_ms,
            "id": event_id,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._cursor_key, raw, hashlib.sha256).hexdigest()[:24]
        token = base64.urlsafe_b64encode(raw).decode("ascii")
        return f"{token}.{sig}"

    def _decode_cursor(
        self,
        cursor: str,
        *,
        snapshot_id: str,
        principal: QueryPrincipal,
        digest: str,
    ) -> tuple[int, str]:
        if "." not in cursor:
            raise InvalidCursorError("Malformed pagination cursor.")
        token, sig = cursor.rsplit(".", 1)
        try:
            raw = base64.urlsafe_b64decode(token.encode("ascii"))
            expected = hmac.new(self._cursor_key, raw, hashlib.sha256).hexdigest()[:24]
        except Exception as exc:
            raise InvalidCursorError("Malformed pagination cursor encoding.") from exc
        if not hmac.compare_digest(expected, sig):
            raise InvalidCursorError("Cursor signature verification failed.")
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise InvalidCursorError("Malformed cursor JSON payload.") from exc
        if (
            data.get("s") != snapshot_id
            or data.get("p") != principal.operator
            or data.get("t") != principal.tenants_digest()
            or data.get("d") != digest
        ):
            raise InvalidCursorError(
                "Cursor does not match current snapshot, principal, scope, or filters."
            )
        return int(data["ts"]), str(data["id"])

    # ------------------------------------------------------------------
    # 1) Alert Lookup (`oddleaf_get_alert` + alert context enrichment)
    # ------------------------------------------------------------------
    def get_alert_summary(
        self,
        principal: QueryPrincipal,
        alert_id: str,
        *,
        snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        self.archive.flush(timeout_s=0.5)
        all_alerts = self.emitter.query_events(limit=2000)
        target = next((a for a in all_alerts if a.alert_id == alert_id), None)
        if target is None:
            raise UnavailableError("unavailable")

        tenant = (str(target.signals.get("tenant_org_hash") or "").strip()) or None
        if not principal.can_access_tenant(tenant):
            raise UnavailableError("unavailable")

        snap = self.resolve_snapshot(snapshot_id, principal, allow_create=True)
        cited_ev_id = str(target.signals.get("cited_event_id") or "").strip() or None
        exact_assoc = False
        if cited_ev_id:
            found = self.archive.get_by_event_ids([cited_ev_id], as_of_ms=snap.as_of_ms)
            exact_assoc = cited_ev_id in found

        route_tpl = str(
            target.signals.get("cited_route_template")
            or (target.sample_routes[0] if target.sample_routes else "")
        ) or None

        return {
            "alert_id": target.alert_id,
            "cited_event_id": cited_ev_id,
            "exact_association": exact_assoc,
            "at": ms_to_iso_utc(target.timestamp_ms),
            "timestamp_ms": target.timestamp_ms,
            "service": target.service,
            "actor_id": target.actor_id,
            "tenant": tenant,
            "snapshot_id": snap.snapshot_id,
            "route_template": route_tpl,
            "severity": target.severity,
            "risk_score": target.risk_score,
            "categories": list(target.categories),
            "summary": target.summary,
            "trace_scope": {
                "service": target.service,
                "tenant": tenant,
                "actor_id": target.actor_id,
                "route_template": route_tpl,
            },
        }

    # ------------------------------------------------------------------
    # 2) Trace Query (`POST /v1/traces/query` + `oddleaf_trace`)
    # ------------------------------------------------------------------
    def _format_trace_item(self, rec: dict[str, Any]) -> dict[str, Any]:
        return {
            "event_id": rec["event_id"],
            "time": ms_to_iso_utc(int(rec["timestamp_ms"])),
            "timestamp_ms": int(rec["timestamp_ms"]),
            "actor_id": rec["actor_id"],
            "principal_id": rec.get("principal_id"),
            "credential_id": rec.get("credential_id"),
            "service": rec["service"],
            "tenant": rec["tenant"] or None,
            "resource_owner_tenant": rec.get("resource_owner_tenant") or None,
            "client_ref": rec["client_ref"],
            "network_ref": rec["network_ref"],
            "method": rec["method"],
            "route_template": rec["route_template"],
            "status_code": int(rec["status_code"]),
            "origin_status": rec["origin_status"],
            "resp_bytes": int(rec["resp_bytes"]),
            "bytes_basis": rec["bytes_basis"],
            "duration_ms": rec["duration_ms"],
            "alert_id": rec["alert_id"],
        }

    def _build_moments(
        self,
        context_records: list[dict[str, Any]],
        scoped_gaps: list[dict[str, Any]],
        *,
        anchored_route: str | None = None,
        anchored_alert_ts_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Build chronological forensic Key moments strictly from structured trace & alert facts."""
        moments: list[dict[str, Any]] = []
        if not context_records and not scoped_gaps:
            return moments

        sev_rank_map = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        alert_sev_by_id = {
            a.alert_id: sev_rank_map.get(a.severity, 0)
            for a in self.emitter.query_events(limit=2000)
        }

        # 1) New client signatures (beyond the first observed client_ref)
        seen_clients: set[str] = set()
        for rec in context_records:
            cref = rec.get("client_ref")
            if cref and cref not in seen_clients:
                seen_clients.add(cref)
                if len(seen_clients) > 1:
                    ts = int(rec["timestamp_ms"])
                    moments.append(
                        {
                            "kind": "new_client",
                            "time": ms_to_iso_utc(ts),
                            "timestamp_ms": ts,
                            "date": _utc_date_str(ts),
                            "event_id": rec["event_id"],
                            "alert_id": None,
                            "client_ref": cref,
                            "title": "New client signature",
                            "detail": f"Client {cref} first observed",
                        }
                    )

        # 2) First denied request (401/403)
        for rec in context_records:
            sc = int(rec["status_code"])
            if sc in (401, 403):
                ts = int(rec["timestamp_ms"])
                ctx_lbl, _ = _route_labels(rec["route_template"])
                moments.append(
                    {
                        "kind": "first_denied",
                        "time": ms_to_iso_utc(ts),
                        "timestamp_ms": ts,
                        "date": _utc_date_str(ts),
                        "event_id": rec["event_id"],
                        "alert_id": rec.get("alert_id"),
                        "client_ref": rec.get("client_ref"),
                        "title": f"First denied {ctx_lbl}",
                        "detail": f"HTTP {sc} · {rec.get('client_ref') or 'unattributed'}",
                    }
                )
                break

        # 3) Collection gaps
        for g in scoped_gaps:
            dur_lbl = _format_gap_duration(int(g["from_ms"]), int(g["until_ms"]))
            reason = str(g.get("reason") or "collector_offline")
            sid = str(g.get("source_id") or "collector")
            detail_txt = f"{sid} offline" if reason == "collector_offline" else f"{sid} · {reason.replace('_', ' ')}"
            moments.append(
                {
                    "kind": "gap",
                    "time": g["from"],
                    "timestamp_ms": int(g["from_ms"]),
                    "date": _utc_date_str(int(g["from_ms"])),
                    "event_id": None,
                    "alert_id": None,
                    "title": f"Collection gap · {dur_lbl}",
                    "detail": detail_txt,
                }
            )

        # 4) Collapse dense alert bursts (same service/actor/route family within 60s)
        alert_recs = [r for r in context_records if r.get("alert_id")]
        clusters: list[list[dict[str, Any]]] = []
        for rec in alert_recs:
            stem = _route_family_stem(rec["route_template"])
            ts = int(rec["timestamp_ms"])
            placed = False
            for cl in clusters:
                last = cl[-1]
                if (
                    last["service"] == rec["service"]
                    and last["actor_id"] == rec["actor_id"]
                    and _route_family_stem(last["route_template"]) == stem
                    and (ts - int(last["timestamp_ms"])) <= 60_000
                ):
                    cl.append(rec)
                    placed = True
                    break
            if not placed:
                clusters.append([rec])

        burst_min_ts: int | None = None
        burst_max_ts: int | None = None
        for cl in clusters:
            primary = max(
                cl,
                key=lambda r: (
                    alert_sev_by_id.get(str(r.get("alert_id") or ""), 0),
                    int(r["timestamp_ms"]),
                ),
            )
            stem = _route_family_stem(primary["route_template"])
            c_min = min(int(r["timestamp_ms"]) for r in cl)
            c_max = max(int(r["timestamp_ms"]) for r in cl)
            burst_min_ts = c_min if burst_min_ts is None else min(burst_min_ts, c_min)
            burst_max_ts = c_max if burst_max_ts is None else max(burst_max_ts, c_max)

            nearby_same_stem = [
                r
                for r in context_records
                if _route_family_stem(r["route_template"]) == stem
                and (c_min - 10_000) <= int(r["timestamp_ms"]) <= (c_max + 10_000)
            ]
            denied_burst = [
                r for r in nearby_same_stem if int(r["status_code"]) in (401, 403)
            ]
            ctx_lbl, short_lbl = _route_labels(primary["route_template"])
            p_ts = int(primary["timestamp_ms"])

            if len(denied_burst) >= 2:
                d_times = [int(r["timestamp_ms"]) for r in denied_burst]
                span_s = max(1, int(round((max(d_times) - min(d_times)) / 1000.0)))
                title = f"{len(denied_burst)} denied {_pluralize_label(ctx_lbl, len(denied_burst))} in {span_s}s"
                detail = f"HTTP {denied_burst[0]['status_code']} · {primary.get('client_ref') or 'unattributed'}"
            elif int(primary["resp_bytes"]) >= 10_000 and 200 <= int(primary["status_code"]) < 300:
                title = f"Large {short_lbl} response · {_human_bytes(int(primary['resp_bytes']))}"
                detail = f"HTTP {primary['status_code']} · {primary['route_template']}"
            else:
                cnt_lbl = f"{len(cl)} alerts" if len(cl) > 1 else "flagged activity"
                title = f"{ctx_lbl.capitalize()} {cnt_lbl}"
                detail = f"HTTP {primary['status_code']} · {primary['route_template']}"

            moments.append(
                {
                    "kind": "alert_burst",
                    "time": ms_to_iso_utc(p_ts),
                    "timestamp_ms": p_ts,
                    "date": _utc_date_str(p_ts),
                    "event_id": primary["event_id"],
                    "alert_id": primary.get("alert_id"),
                    "client_ref": primary.get("client_ref"),
                    "title": title,
                    "detail": detail,
                }
            )

        # 5) Surface 2xx responses on alerted/denied route families (before & after alert)
        alerted_stems = {
            _route_family_stem(r["route_template"])
            for r in context_records
            if r.get("alert_id") or int(r["status_code"]) in (401, 403)
        }
        if anchored_route:
            alerted_stems.add(_route_family_stem(anchored_route))

        ref_alert_min = burst_min_ts if burst_min_ts is not None else anchored_alert_ts_ms
        ref_alert_max = burst_max_ts if burst_max_ts is not None else anchored_alert_ts_ms

        success_on_family = [
            r
            for r in context_records
            if 200 <= int(r["status_code"]) < 300
            and not r.get("alert_id")
            and _route_family_stem(r["route_template"]) in alerted_stems
        ]

        if ref_alert_min is not None:
            pre_2xx = [r for r in success_on_family if int(r["timestamp_ms"]) < ref_alert_min]
            post_2xx = [r for r in success_on_family if int(r["timestamp_ms"]) > (ref_alert_max or ref_alert_min)]
        else:
            pre_2xx = success_on_family
            post_2xx = []

        if pre_2xx:
            first_pre = pre_2xx[0]
            ts = int(first_pre["timestamp_ms"])
            _, short_lbl = _route_labels(first_pre["route_template"])
            moments.append(
                {
                    "kind": "success_before_alert",
                    "time": ms_to_iso_utc(ts),
                    "timestamp_ms": ts,
                    "date": _utc_date_str(ts),
                    "event_id": first_pre["event_id"],
                    "alert_id": None,
                    "client_ref": first_pre.get("client_ref"),
                    "title": f"First successful {short_lbl} request · {_human_bytes(int(first_pre['resp_bytes']))}",
                    "detail": f"HTTP {first_pre['status_code']} · {first_pre['route_template']} · {first_pre.get('client_ref') or 'unattributed'}",
                }
            )
            # If there was a much larger pre-alert 2xx later, surface it too (up to 1 extra)
            if len(pre_2xx) > 1:
                largest_pre = max(pre_2xx[1:], key=lambda r: int(r["resp_bytes"]))
                if int(largest_pre["resp_bytes"]) > int(first_pre["resp_bytes"]) * 2:
                    ts2 = int(largest_pre["timestamp_ms"])
                    _, short_lbl2 = _route_labels(largest_pre["route_template"])
                    moments.append(
                        {
                            "kind": "success_before_alert",
                            "time": ms_to_iso_utc(ts2),
                            "timestamp_ms": ts2,
                            "date": _utc_date_str(ts2),
                            "event_id": largest_pre["event_id"],
                            "alert_id": None,
                            "client_ref": largest_pre.get("client_ref"),
                            "title": f"Large {short_lbl2} response before alert · {_human_bytes(int(largest_pre['resp_bytes']))}",
                            "detail": f"HTTP {largest_pre['status_code']} · {largest_pre['route_template']} · {largest_pre.get('client_ref') or 'unattributed'}",
                        }
                    )

        for rec in post_2xx[:3]:
            ts = int(rec["timestamp_ms"])
            _, short_lbl = _route_labels(rec["route_template"])
            moments.append(
                {
                    "kind": "success_after_alert",
                    "time": ms_to_iso_utc(ts),
                    "timestamp_ms": ts,
                    "date": _utc_date_str(ts),
                    "event_id": rec["event_id"],
                    "alert_id": None,
                    "client_ref": rec.get("client_ref"),
                    "title": f"Successful {short_lbl} response after alert · {_human_bytes(int(rec['resp_bytes']))}",
                    "detail": f"HTTP {rec['status_code']} · {rec['route_template']} · {rec.get('client_ref') or 'unattributed'}",
                }
            )

        moments.sort(key=lambda m: (int(m["timestamp_ms"]), str(m.get("kind") or "")))
        return moments[:40]

    def query_trace(
        self,
        principal: QueryPrincipal,
        *,
        service: str | None = None,
        tenant: str | None = None,
        actor_id: str | None = None,
        alert_id: str | None = None,
        from_ts: str | int | None = None,
        until_ts: str | int | None = None,
        route_template: str | None = None,
        status_class: str | None = None,
        client_ref: str | None = None,
        after_event_id: str | None = None,
        min_resp_bytes: int | None = None,
        q: str | None = None,
        include: list[str] | None = None,
        limit: int = 100,
        cursor: str | None = None,
        snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        self.archive.flush(timeout_s=0.5)

        if limit < 1 or limit > MAX_TRACE_LIMIT:
            raise TraceValidationError(f"limit must be between 1 and {MAX_TRACE_LIMIT}.")

        snap = self.resolve_snapshot(snapshot_id, principal, allow_create=True)
        eff_allowed_tenants = snap.allowed_tenants

        anchored_alert_id: str | None = None
        anchored_event_id: str | None = None
        anchored_route: str | None = None
        anchored_alert_ts_ms: int | None = None
        strict_tenant = False

        req_service = (service or "").strip() or None
        req_tenant = (tenant or "").strip() or None
        req_actor = (actor_id or "").strip() or None

        if alert_id:
            al_info = self.get_alert_summary(principal, alert_id, snapshot_id=snap.snapshot_id)
            anchored_alert_id = al_info["alert_id"]
            anchored_event_id = al_info["cited_event_id"]
            anchored_route = al_info["route_template"]
            anchored_alert_ts_ms = int(al_info["timestamp_ms"])
            req_service = req_service or al_info["service"]
            req_actor = req_actor or al_info["actor_id"]
            if req_tenant is None:
                req_tenant = al_info["tenant"]
                # Unknown tenant on alert stays strictly isolated from named tenants
                strict_tenant = True

        if req_tenant is not None and not principal.can_access_tenant(req_tenant):
            raise PermissionDeniedError(f"Principal is not authorized for tenant '{req_tenant}'.")
        if req_tenant is not None:
            strict_tenant = True

        # Parse time range [from_ms, until_ms)
        parsed_until = parse_iso_utc_to_ms(until_ts)
        parsed_from = parse_iso_utc_to_ms(from_ts)
        if parsed_until is None:
            parsed_until = snap.as_of_ms + 1
        if parsed_from is None:
            parsed_from = max(0, parsed_until - 30 * 86_400_000)
        if parsed_from >= parsed_until:
            raise TraceValidationError("'from' timestamp must be strictly earlier than 'until'.")

        include_set = set(include or ["coverage", "daily", "moments", "requests", "clients"])
        valid_includes = {"coverage", "daily", "moments", "requests", "clients", "related_tokens"}
        unknown_inc = include_set - valid_includes
        if unknown_inc:
            raise TraceValidationError(f"Unsupported include sections: {sorted(unknown_inc)}")

        # Validate status_class upfront
        if status_class:
            _status_class_matches(200, status_class)

        # Fetch full scoped CONTEXT records (before request filters!)
        context_records = self.archive.query_records(
            service=req_service,
            tenant=req_tenant,
            strict_tenant=strict_tenant,
            allowed_tenants=eff_allowed_tenants,
            actor_id=req_actor,
            from_ms=parsed_from,
            until_ms=parsed_until,
            as_of_ms=snap.as_of_ms,
        )

        # Resolve optional after_event_id anchor (strictly excludes the triggering event itself!)
        after_ts_cutoff: tuple[int, str] | None = None
        after_anchor_missing = False
        if after_event_id:
            anchor_rec = next((r for r in context_records if r["event_id"] == after_event_id), None)
            if anchor_rec is None:
                looked = self.archive.get_by_event_ids([after_event_id], as_of_ms=snap.as_of_ms)
                cand = looked.get(after_event_id)
                if cand is not None and principal.can_access_tenant(cand.get("tenant") or None):
                    anchor_rec = cand
            if anchor_rec is not None:
                after_ts_cutoff = (int(anchor_rec["timestamp_ms"]), str(anchor_rec["event_id"]))
            else:
                # Fallback: check if an alert_id or cited_event_id matches a live alert
                al_hit = next(
                    (
                        a
                        for a in self.emitter.query_events(limit=2000)
                        if a.alert_id == after_event_id
                        or str(a.signals.get("cited_event_id") or "") == after_event_id
                    ),
                    None,
                )
                if al_hit is not None and principal.can_access_tenant(
                    (str(al_hit.signals.get("tenant_org_hash") or "").strip()) or None
                ):
                    after_ts_cutoff = (int(al_hit.timestamp_ms), str(after_event_id))
                else:
                    after_anchor_missing = True

        # Apply request filters to compute MATCHING records
        rt_filter = (route_template or "").strip() or None
        cli_filter = (client_ref or "").strip() or None
        q_low = (q or "").strip().lower()
        if min_resp_bytes is not None and int(min_resp_bytes) < 0:
            raise TraceValidationError("min_resp_bytes must be >= 0.")

        matching_records: list[dict[str, Any]] = []
        if not after_anchor_missing:
            for rec in context_records:
                if rt_filter and rec["route_template"] != rt_filter:
                    continue
                if status_class and not _status_class_matches(int(rec["status_code"]), status_class):
                    continue
                if cli_filter and rec.get("client_ref") != cli_filter:
                    continue
                if min_resp_bytes is not None and int(rec["resp_bytes"]) < int(min_resp_bytes):
                    continue
                if after_ts_cutoff is not None:
                    rec_ts = int(rec["timestamp_ms"])
                    rec_eid = str(rec["event_id"])
                    anchor_ts, anchor_eid = after_ts_cutoff
                    if rec_eid == after_event_id or not (
                        rec_ts > anchor_ts or (rec_ts == anchor_ts and rec_eid > anchor_eid)
                    ):
                        continue
                if q_low:
                    hay = (
                        f"{rec['event_id']} {rec['method']} {rec['route_template']} "
                        f"{rec['status_code']} {rec.get('client_ref') or ''} {rec.get('alert_id') or ''}"
                    ).lower()
                    if q_low not in hay:
                        continue
                matching_records.append(rec)

        scope_obj = {
            "service": req_service,
            "tenant": req_tenant,
            "actor_id": req_actor,
            "from": ms_to_iso_utc(parsed_from),
            "until": ms_to_iso_utc(parsed_until),
            "anchored_alert_id": anchored_alert_id,
            "anchored_event_id": anchored_event_id,
        }
        filters_obj = {
            "route_template": rt_filter,
            "status_class": status_class.lower() if status_class else None,
            "client_ref": cli_filter,
            "after_event_id": after_event_id,
            "min_resp_bytes": int(min_resp_bytes) if min_resp_bytes is not None else None,
            "q": q_low or None,
        }
        cf_digest = self._scope_filter_digest(scope_obj, filters_obj)

        # Coverage & gaps intersecting [parsed_from, parsed_until)
        arch_stats = self.archive.stats()
        oldest_ms = arch_stats["oldest_searchable_ts_ms"]
        newest_ms = arch_stats["newest_searchable_ts_ms"]
        raw_gaps = arch_stats["coverage_gaps"]
        scoped_gaps: list[dict[str, Any]] = []
        for g in raw_gaps:
            g_from = int(g.get("from_ms") or 0)
            g_until = int(g.get("until_ms") or 0)
            g_svc = str(g.get("service") or "*")
            if req_service and g_svc != "*" and g_svc != req_service:
                continue
            if g_until <= parsed_from or g_from >= parsed_until:
                continue
            scoped_gaps.append(
                {
                    "from": ms_to_iso_utc(max(g_from, parsed_from)),
                    "until": ms_to_iso_utc(min(g_until, parsed_until)),
                    "from_ms": max(g_from, parsed_from),
                    "until_ms": min(g_until, parsed_until),
                    "reason": str(g.get("reason") or "collector_offline"),
                    "source_id": str(g.get("source_id") or "default"),
                }
            )
        scoped_gaps.sort(key=lambda x: x["from_ms"])

        if self.archive.mode == "recent_only":
            cov_state = "recent_only"
        elif oldest_ms is None:
            cov_state = "unavailable"
        elif scoped_gaps or oldest_ms > parsed_from + 86_400_000:
            cov_state = "partial"
        else:
            cov_state = "complete"

        coverage_obj = {
            "state": cov_state,
            "available_from": ms_to_iso_utc(oldest_ms),
            "available_until": ms_to_iso_utc(newest_ms),
            "gaps": [
                {
                    "from": g["from"],
                    "until": g["until"],
                    "reason": g["reason"],
                    "source_id": g["source_id"],
                }
                for g in scoped_gaps
            ],
        }

        # Daily UTC buckets
        daily_out: list[dict[str, Any]] = []
        if "daily" in include_set:
            start_dt = datetime.fromtimestamp(parsed_from / 1000.0, tz=timezone.utc).replace(
                hour=0, minute=0, second=0, microsecond=0
            )
            end_dt = datetime.fromtimestamp(max(parsed_from, parsed_until - 1) / 1000.0, tz=timezone.utc).replace(
                hour=0, minute=0, second=0, microsecond=0
            )
            # Cap day generation to 90 days to protect CPU/payload
            total_days = min(90, max(1, (end_dt - start_dt).days + 1))
            day_map: dict[str, dict[str, Any]] = {}
            for offset in range(total_days):
                d = start_dt + timedelta(days=offset)
                ds = d.strftime("%Y-%m-%d")
                d_start_ms = int(d.timestamp() * 1000)
                d_end_ms = d_start_ms + 86_400_000
                gap_hit = next(
                    (g for g in scoped_gaps if g["from_ms"] < d_end_ms and g["until_ms"] > d_start_ms),
                    None,
                )
                day_map[ds] = {
                    "date": ds,
                    "total": 0,
                    "matching": 0,
                    "clients": set(),
                    "alerts": 0,
                    "has_gap": gap_hit is not None,
                    "gap_reason": gap_hit["reason"] if gap_hit else None,
                }
            matching_ids = {r["event_id"] for r in matching_records}
            for rec in context_records:
                ds = datetime.fromtimestamp(int(rec["timestamp_ms"]) / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")
                bucket = day_map.get(ds)
                if bucket is None:
                    continue
                bucket["total"] += 1
                if rec["event_id"] in matching_ids:
                    bucket["matching"] += 1
                if rec.get("client_ref"):
                    bucket["clients"].add(rec["client_ref"])
                if rec.get("alert_id"):
                    bucket["alerts"] += 1
            for ds in sorted(day_map.keys()):
                b = day_map[ds]
                daily_out.append(
                    {
                        "date": b["date"],
                        "total": b["total"],
                        "matching": b["matching"],
                        "clients": len(b["clients"]),
                        "alerts": b["alerts"],
                        "has_gap": b["has_gap"],
                        "gap_reason": b["gap_reason"],
                    }
                )

        # Clients comparison
        clients_out: list[dict[str, Any]] = []
        if "clients" in include_set:
            by_cli: dict[str, dict[str, Any]] = {}
            for rec in context_records:
                cref = rec.get("client_ref") or "unattributed"
                st = by_cli.get(cref)
                ts = int(rec["timestamp_ms"])
                if st is None:
                    st = {
                        "client_ref": rec.get("client_ref"),
                        "network_ref": rec.get("network_ref"),
                        "first_seen_ms": ts,
                        "last_seen_ms": ts,
                        "total_requests": 0,
                        "export_attempts": 0,
                        "status_2xx": 0,
                        "status_4xx": 0,
                    }
                    by_cli[cref] = st
                st["first_seen_ms"] = min(st["first_seen_ms"], ts)
                st["last_seen_ms"] = max(st["last_seen_ms"], ts)
                st["total_requests"] += 1
                rt_low = str(rec["route_template"]).lower()
                if "export" in rt_low or "download" in rt_low or (anchored_route and rec["route_template"] == anchored_route):
                    st["export_attempts"] += 1
                sc = int(rec["status_code"])
                if 200 <= sc < 300:
                    st["status_2xx"] += 1
                elif 400 <= sc < 500:
                    st["status_4xx"] += 1
            for st in sorted(by_cli.values(), key=lambda x: (-x["total_requests"], x["first_seen_ms"])):
                clients_out.append(
                    {
                        "client_ref": st["client_ref"],
                        "network_ref": st["network_ref"],
                        "first_seen": ms_to_iso_utc(st["first_seen_ms"]),
                        "last_seen": ms_to_iso_utc(st["last_seen_ms"]),
                        "total_requests": st["total_requests"],
                        "export_attempts": st["export_attempts"],
                        "status_2xx": st["status_2xx"],
                        "status_4xx": st["status_4xx"],
                    }
                )

        # Deterministic Forensic Key Moments
        moments_out: list[dict[str, Any]] = []
        if "moments" in include_set:
            moments_out = self._build_moments(
                context_records,
                scoped_gaps,
                anchored_route=anchored_route,
                anchored_alert_ts_ms=anchored_alert_ts_ms,
            )

        # Related tokens: separate actors sharing exact non-null client_ref within SAME authorized service & non-null tenant ONLY!
        related_tokens_out: list[dict[str, Any]] = []
        if "related_tokens" in include_set and req_service and req_tenant and req_actor:
            actor_clients = {r["client_ref"] for r in context_records if r.get("client_ref")}
            for cref in sorted(actor_clients):
                peer_recs = self.archive.query_records(
                    service=req_service,
                    tenant=req_tenant,
                    strict_tenant=True,
                    allowed_tenants=eff_allowed_tenants,
                    client_ref=cref,
                    from_ms=parsed_from,
                    until_ms=parsed_until,
                    as_of_ms=snap.as_of_ms,
                )
                by_peer: dict[str, list[dict[str, Any]]] = {}
                for pr in peer_recs:
                    if pr["actor_id"] != req_actor:
                        by_peer.setdefault(pr["actor_id"], []).append(pr)
                for peer_actor, precs in sorted(by_peer.items(), key=lambda kv: -len(kv[1])):
                    p_times = [int(r["timestamp_ms"]) for r in precs]
                    peer_nets = {r.get("network_ref") for r in precs if r.get("network_ref")}
                    actor_nets = {
                        r.get("network_ref")
                        for r in context_records
                        if r.get("client_ref") == cref and r.get("network_ref")
                    }
                    counter_ev = (
                        "Different coarse network prefix observed; shared client signature does not prove same person."
                        if (peer_nets and actor_nets and not (peer_nets & actor_nets))
                        else "Shared header/TLS signature within same service and tenant; does not prove same person or token alias."
                    )
                    related_tokens_out.append(
                        {
                            "actor_id": peer_actor,
                            "client_ref": cref,
                            "request_count": len(precs),
                            "overlap_window": {
                                "from": ms_to_iso_utc(min(p_times)),
                                "until": ms_to_iso_utc(max(p_times)),
                            },
                            "reason": f"Shared exact client signature {cref} in {req_service} ({req_tenant})",
                            "counterevidence": counter_ev,
                            "is_explicit_alias": False,
                        }
                    )

        # Paginated items with HMAC-bound cursor + byte budget enforcement
        items_out: list[dict[str, Any]] = []
        next_cursor: str | None = None
        truncated = False
        if "requests" in include_set:
            start_after: tuple[int, str] | None = None
            if cursor:
                start_after = self._decode_cursor(
                    cursor, snapshot_id=snap.snapshot_id, principal=principal, digest=cf_digest
                )
            remaining_rows = [
                r
                for r in matching_records
                if start_after is None or (int(r["timestamp_ms"]), str(r["event_id"])) > start_after
            ]
            byte_acc = 0
            for idx, rec in enumerate(remaining_rows):
                if len(items_out) >= limit:
                    truncated = True
                    break
                fmt_item = self._format_trace_item(rec)
                est_bytes = len(json.dumps(fmt_item, separators=(",", ":")))
                if items_out and (byte_acc + est_bytes) > MAX_RESPONSE_BYTES:
                    truncated = True
                    break
                items_out.append(fmt_item)
                byte_acc += est_bytes
            if truncated and items_out:
                last = items_out[-1]
                next_cursor = self._encode_cursor(
                    snapshot_id=snap.snapshot_id,
                    principal=principal,
                    digest=cf_digest,
                    ts_ms=int(last["timestamp_ms"]),
                    event_id=str(last["event_id"]),
                )

        limits_list = list(DEFAULT_REQUEST_LIMITS)
        if cov_state in ("partial", "recent_only"):
            limits_list.append("Coverage is incomplete across the requested interval; absence of records does not prove absence of traffic.")

        return {
            "schema_version": "trace.query.v1",
            "snapshot_id": snap.snapshot_id,
            "as_of": ms_to_iso_utc(snap.as_of_ms),
            "storage_mode": self.archive.mode,
            "scope": scope_obj,
            "context_total": len(context_records),
            "matching_count": len(matching_records),
            "coverage": coverage_obj,
            "daily": daily_out,
            "moments": moments_out,
            "clients": clients_out,
            "related_tokens": related_tokens_out,
            "items": items_out,
            "truncated": truncated,
            "next_cursor": next_cursor,
            "limits": limits_list,
        }

    # ------------------------------------------------------------------
    # 3) Single & Batch Request Inspector (`GET /v1/requests/{id}`, `POST /v1/requests/batch`)
    # ------------------------------------------------------------------
    def _build_field_sources(self, rec: dict[str, Any]) -> list[dict[str, Any]]:
        adapter = str(rec.get("adapter") or "collector_http")
        mapping_v = str(rec.get("mapping_version") or "v1")
        src_map = _adapter_source_field_map(adapter)
        avail: dict[str, str] = rec.get("availability") or {}
        trust = _trust_label(rec.get("ip_trust_basis"))

        rows_spec = [
            ("timestamp", "Timestamp (UTC)", ms_to_iso_utc(int(rec["timestamp_ms"])), rec.get("time_basis") or "request_start", "available"),
            ("method", "HTTP method", rec["method"], "uppercase", "available"),
            ("route_template", "Route template", rec["route_template"], "id_normalized_query_stripped", "available"),
            ("status_code", "Downstream status", rec["status_code"], "integer", "available"),
            ("origin_status", "Origin status", rec["origin_status"], "integer", "available" if rec["origin_status"] is not None else avail.get("origin_status", "not_emitted")),
            ("resp_bytes", "Response bytes", rec["resp_bytes"], rec.get("bytes_basis") or "unknown", "available"),
            ("req_bytes", "Request bytes", rec["req_bytes"], rec.get("bytes_basis") or "unknown", "available"),
            ("duration_ms", "Total duration (ms)", rec["duration_ms"], "float_ms", "available" if rec["duration_ms"] is not None else avail.get("duration_ms", "not_emitted")),
            ("first_downstream_byte_ms", "First downstream byte (ms)", rec["first_downstream_byte_ms"], "float_ms", "available" if rec["first_downstream_byte_ms"] is not None else avail.get("first_downstream_byte", "not_emitted")),
            ("upstream_connect_ms", "Upstream connect (ms)", rec["upstream_connect_ms"], "float_ms", "available" if rec["upstream_connect_ms"] is not None else avail.get("upstream_connect", "not_emitted")),
            ("protocol", "Protocol", rec["protocol"], "literal", "available" if rec["protocol"] else avail.get("protocol", "not_emitted")),
            ("tls_version", "TLS version", rec["tls_version"], "literal", "available" if rec["tls_version"] else avail.get("tls_version", "not_emitted")),
            ("client_ref", "Client signature", rec["client_ref"], rec.get("client_basis") or "hmac_v1", "available" if rec["client_ref"] else avail.get("client_ref", "not_emitted")),
            ("network_ref", "Coarse network", rec["network_ref"], "subnet_hmac_v1", "available" if rec["network_ref"] else "not_emitted"),
            ("request_body", "Request body", None, "dropped_at_collector", "excluded"),
            ("response_body", "Response body", None, "dropped_at_collector", "excluded"),
            ("credentials", "Credentials / headers", None, "dropped_at_collector", "excluded"),
        ]
        out: list[dict[str, Any]] = []
        for fkey, label, val, transform, f_avail in rows_spec:
            out.append(
                {
                    "field": fkey,
                    "label": label,
                    "value": val,
                    "source_adapter": adapter,
                    "source_field": src_map.get(fkey, fkey),
                    "mapping_version": mapping_v,
                    "trust": trust,
                    "transform": transform,
                    "availability": f_avail,
                }
            )
        return out

    def _format_full_request(
        self,
        rec: dict[str, Any],
        *,
        snapshot_id: str,
        include_context: bool = False,
        principal: QueryPrincipal | None = None,
        as_of_ms: int | None = None,
    ) -> dict[str, Any]:
        avail = dict(rec.get("availability") or {})
        avail["request_body"] = "excluded"
        avail["response_body"] = "excluded"
        avail["credentials"] = "excluded"
        if rec.get("origin_status") is None:
            avail.setdefault("origin_status", "not_emitted")
        if rec.get("duration_ms") is None:
            avail.setdefault("duration_ms", "not_emitted")
        if rec.get("first_downstream_byte_ms") is None:
            avail.setdefault("first_downstream_byte", "not_emitted")
        if rec.get("upstream_connect_ms") is None:
            avail.setdefault("upstream_connect", "not_emitted")
        if rec.get("baseline_snapshot") is None:
            avail.setdefault("baseline_at_event", "not_recorded")

        req_hdr_b = rec.get("req_headers_bytes")
        req_body_b = rec.get("req_body_bytes")
        resp_hdr_b = rec.get("resp_headers_bytes")
        resp_body_b = rec.get("resp_body_bytes")

        doc: dict[str, Any] = {
            "event_id": rec["event_id"],
            "time": ms_to_iso_utc(int(rec["timestamp_ms"])),
            "timestamp_ms": int(rec["timestamp_ms"]),
            "actor_id": rec["actor_id"],
            "service": rec["service"],
            "tenant": rec["tenant"] or None,
            "client_ref": rec["client_ref"],
            "method": rec["method"],
            "route_template": rec["route_template"],
            "status_code": int(rec["status_code"]),
            "resp_bytes": int(rec["resp_bytes"]),
            "alert_id": rec["alert_id"],
            "schema_version": "trace.request.v1",
            "snapshot_id": snapshot_id,
            "source": {
                "adapter": rec.get("adapter") or "collector_http",
                "source_id": rec.get("source_id") or "default",
                "mapping_version": rec.get("mapping_version") or "v1",
                "time_basis": rec.get("time_basis") or "request_start",
                "observed_at": ms_to_iso_utc(rec.get("observed_at_ms")),
            },
            "transport": {
                "protocol": rec.get("protocol"),
                "tls_version": rec.get("tls_version"),
                "network_ref": rec.get("network_ref"),
                "client_basis": rec.get("client_basis"),
                "trust": _trust_label(rec.get("ip_trust_basis")),
                "response_flags": rec.get("response_flags"),
                "retry_count": rec.get("retry_count"),
            },
            "request": {
                "header_bytes": req_hdr_b,
                "body_bytes": req_body_b,
                "total_bytes": int(rec["req_bytes"]),
            },
            "response": {
                "header_bytes": resp_hdr_b,
                "body_bytes": resp_body_b,
                "total_bytes": int(rec["resp_bytes"]),
                "bytes_basis": rec.get("bytes_basis") or "unknown",
                "origin_status": rec.get("origin_status"),
            },
            "timing_ms": {
                "total": rec.get("duration_ms"),
                "first_downstream_byte": rec.get("first_downstream_byte_ms"),
                "upstream_connect": rec.get("upstream_connect_ms"),
            },
            "detection": {
                "association": "cited_alert" if rec.get("alert_id") else "no_linked_alert",
                "baseline_at_event": rec.get("baseline_snapshot"),
            },
            "identity": {
                "principal_id": rec.get("principal_id"),
                "credential_id": rec.get("credential_id"),
                "active_tenant": rec["tenant"] or None,
                "resource_owner_tenant": rec.get("resource_owner_tenant") or None,
                "source_id": rec.get("identity_source_id"),
                "source_kind": rec.get("identity_source_kind"),
                "decision": rec.get("identity_decision"),
            },
            "availability": avail,
            "limits": list(DEFAULT_REQUEST_LIMITS),
            "field_sources": self._build_field_sources(rec),
        }

        if include_context:
            siblings = self.archive.query_records(
                service=rec["service"],
                tenant=rec["tenant"] or None,
                strict_tenant=True,
                allowed_tenants=principal.allowed_tenants if principal else None,
                actor_id=rec["actor_id"],
                from_ms=max(0, int(rec["timestamp_ms"]) - 86_400_000),
                until_ms=int(rec["timestamp_ms"]) + 86_400_000,
                as_of_ms=as_of_ms,
            )
            prev_ev = None
            next_ev = None
            for idx, s in enumerate(siblings):
                if s["event_id"] == rec["event_id"]:
                    if idx > 0:
                        prev_ev = self._format_trace_item(siblings[idx - 1])
                    if idx + 1 < len(siblings):
                        next_ev = self._format_trace_item(siblings[idx + 1])
                    break
            linked_alerts: list[dict[str, Any]] = []
            for al in self.emitter.query_events(service=rec["service"], actor_id=rec["actor_id"], limit=50):
                al_tenant = str(al.signals.get("tenant_org_hash") or "").strip()
                if al_tenant != (rec["tenant"] or ""):
                    continue
                if al.alert_id == rec.get("alert_id") or al.signals.get("cited_event_id") == rec["event_id"]:
                    linked_alerts.append(
                        {
                            "alert_id": al.alert_id,
                            "severity": al.severity,
                            "time": ms_to_iso_utc(al.timestamp_ms),
                            "categories": list(al.categories),
                        }
                    )
            baseline_snap = rec.get("baseline_snapshot")
            doc["context"] = {
                "previous_event": prev_ev,
                "next_event": next_ev,
                "linked_alerts": linked_alerts,
                "baseline_at_event": baseline_snap,
                "baseline_note": None if baseline_snap is not None else "Baseline unavailable at event time",
            }
        return doc

    def get_request(
        self,
        principal: QueryPrincipal,
        event_id: str,
        *,
        snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        self.archive.flush(timeout_s=0.5)
        snap = self.resolve_snapshot(snapshot_id, principal, allow_create=True)
        found = self.archive.get_by_event_ids([event_id], as_of_ms=snap.as_of_ms)
        rec = found.get(event_id)
        if rec is None or not principal.can_access_tenant(rec.get("tenant") or None):
            # Identical generic error for missing vs unauthorized (zero existence oracle!)
            raise UnavailableError("unavailable")
        if snap.allowed_tenants is not None and (rec.get("tenant") or "") not in snap.allowed_tenants:
            raise UnavailableError("unavailable")
        return self._format_full_request(
            rec,
            snapshot_id=snap.snapshot_id,
            include_context=True,
            principal=principal,
            as_of_ms=snap.as_of_ms,
        )

    def get_requests_batch(
        self,
        principal: QueryPrincipal,
        event_ids: list[str],
        *,
        snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        self.archive.flush(timeout_s=0.5)
        if not isinstance(event_ids, list):
            raise TraceValidationError("event_ids must be a list of strings.")
        if len(event_ids) > MAX_BATCH_EVENT_IDS:
            raise TraceValidationError(
                f"Batch request exceeds hard cap of {MAX_BATCH_EVENT_IDS} event_ids."
            )
        snap = self.resolve_snapshot(snapshot_id, principal, allow_create=True)
        clean_ids = [str(eid).strip() for eid in event_ids if str(eid).strip()]
        found = self.archive.get_by_event_ids(clean_ids, as_of_ms=snap.as_of_ms)

        items: list[dict[str, Any]] = []
        unavailable_ids: list[str] = []
        for eid in clean_ids:
            rec = found.get(eid)
            allowed = (
                rec is not None
                and principal.can_access_tenant(rec.get("tenant") or None)
                and (
                    snap.allowed_tenants is None
                    or (rec.get("tenant") or "") in snap.allowed_tenants
                )
            )
            if not allowed or rec is None:
                unavailable_ids.append(eid)
                continue
            items.append(
                self._format_full_request(
                    rec,
                    snapshot_id=snap.snapshot_id,
                    include_context=False,
                    principal=principal,
                    as_of_ms=snap.as_of_ms,
                )
            )

        return {
            "snapshot_id": snap.snapshot_id,
            "items": items,
            "unavailable_ids": unavailable_ids,
        }

    # ------------------------------------------------------------------
    # 4) Coverage & Captured Fields (`GET /v1/coverage/sources` + `oddleaf_get_coverage`)
    # ------------------------------------------------------------------
    def _format_source_coverage(self, sid: str, src: dict[str, Any], arch_stats: dict[str, Any]) -> dict[str, Any]:
        fields_stats: dict[str, dict[str, Any]] = src.get("fields") or {}
        total_events = int(src.get("total_events") or 0)
        captured_fields: list[dict[str, Any]] = []
        for fkey, label, guidance in TRACKED_SOURCE_FIELDS:
            fst = fields_stats.get(fkey) or {}
            avail_c = int(fst.get("available") or 0)
            tot_c = int(fst.get("total") or total_events)
            excl_c = int(fst.get("excluded") or 0)
            fail_c = int(fst.get("parse_failed") or 0)
            pct = round((avail_c / tot_c) * 100.0, 1) if tot_c > 0 else 0.0
            captured_fields.append(
                {
                    "field": fkey,
                    "label": label,
                    "available_count": avail_c,
                    "total_count": tot_c,
                    "availability_pct": pct,
                    "last_valid_value": fst.get("last_valid_value"),
                    "excluded_count": excl_c,
                    "parse_failure_count": fail_c,
                    "guidance": None if pct >= 99.0 else guidance,
                }
            )
        # Always expose explicit privacy exclusions in captured_fields
        for ex_field, ex_label in (
            ("request_body", "Request body"),
            ("response_body", "Response body"),
            ("credentials", "Credentials & auth tokens"),
        ):
            captured_fields.append(
                {
                    "field": ex_field,
                    "label": ex_label,
                    "available_count": 0,
                    "total_count": total_events,
                    "availability_pct": 0.0,
                    "last_valid_value": None,
                    "excluded_count": total_events,
                    "parse_failure_count": 0,
                    "guidance": "Excluded by Oddleaf privacy boundary (never persisted).",
                }
            )

        src_gaps = [
            {
                "from": ms_to_iso_utc(int(g["from_ms"])),
                "until": ms_to_iso_utc(int(g["until_ms"])),
                "reason": str(g.get("reason") or "collector_offline"),
                "source_id": str(g.get("source_id") or sid),
                "service": str(g.get("service") or "*"),
            }
            for g in (arch_stats.get("coverage_gaps") or [])
            if str(g.get("source_id") or "") in (sid, "archive", "*")
        ]
        return {
            "source_id": sid,
            "adapter": src.get("adapter") or "collector_http",
            "mapping_version": src.get("mapping_version") or "v1",
            "services": list(src.get("services") or []),
            "total_events": total_events,
            "storage_mode": arch_stats["storage_mode"],
            "available_from": ms_to_iso_utc(arch_stats["oldest_searchable_ts_ms"]),
            "available_until": ms_to_iso_utc(arch_stats["newest_searchable_ts_ms"]),
            "disk_bytes": arch_stats["disk_bytes"],
            "max_bytes": arch_stats["max_bytes"],
            "retention_days": arch_stats["retention_days"],
            "queue_dropped": arch_stats["queue_dropped"],
            "write_errors": arch_stats["write_errors"],
            "last_ingest_at": ms_to_iso_utc(int(src["last_ingest_ms"])) if src.get("last_ingest_ms") else None,
            "gaps": src_gaps,
            "captured_fields": captured_fields,
        }

    def get_coverage_sources(
        self,
        principal: QueryPrincipal,
        *,
        source_id: str | None = None,
    ) -> dict[str, Any]:
        del principal  # Coverage metadata contains zero tenant-specific secrets or rows
        self.archive.flush(timeout_s=0.5)
        arch_stats = self.archive.stats()
        sources_map: dict[str, dict[str, Any]] = arch_stats.get("sources") or {}

        if source_id is not None:
            src = sources_map.get(source_id)
            if src is None:
                raise UnavailableError(f"Source '{source_id}' not found.")
            return self._format_source_coverage(source_id, src, arch_stats)

        items = [
            self._format_source_coverage(sid, src, arch_stats)
            for sid, src in sorted(sources_map.items())
        ]
        all_gaps = [
            {
                "from": ms_to_iso_utc(int(g["from_ms"])),
                "until": ms_to_iso_utc(int(g["until_ms"])),
                "reason": str(g.get("reason") or "collector_offline"),
                "source_id": str(g.get("source_id") or "default"),
                "service": str(g.get("service") or "*"),
            }
            for g in (arch_stats.get("coverage_gaps") or [])
        ]
        return {
            "storage_mode": arch_stats["storage_mode"],
            "available_from": ms_to_iso_utc(arch_stats["oldest_searchable_ts_ms"]),
            "available_until": ms_to_iso_utc(arch_stats["newest_searchable_ts_ms"]),
            "disk_bytes": arch_stats["disk_bytes"],
            "max_bytes": arch_stats["max_bytes"],
            "retention_days": arch_stats["retention_days"],
            "queue_dropped": arch_stats["queue_dropped"],
            "write_errors": arch_stats["write_errors"],
            "queue_depth": arch_stats["queue_depth"],
            "bytes_per_record_est": arch_stats["bytes_per_record_est"],
            "gaps": all_gaps,
            "sources": items,
            "count": len(items),
        }
