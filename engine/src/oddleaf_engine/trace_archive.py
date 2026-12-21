"""Bounded Daily SQLite Trace Archive with Strict Privacy Allowlist Projection (Oddleaf).

Features:
- Three explicit storage modes via `ODDLEAF_TRACE_MODE`:
  - `recent_only`: in-memory ring buffer only (zero archive disk writes)
  - `local_archive` (default): separate SQLite WAL file per UTC day (`trace-YYYY-MM-DD.db`) + `manifest.json`
  - `external_readonly`: read-only access to pre-existing daily SQLite files (`mode=ro`)
- Non-blocking bounded writer queue (`maxsize=4096`) drained by a background thread so
  `POST /v1/ingest` NEVER waits on disk I/O and live alerting survives disk exhaustion/errors.
- Strict positive-allowlist projection: NEVER persists raw IPs, full User-Agents, raw query strings,
  request/response bodies, or credentials. Derives opaque `cli:<8hex>` and coarse `net:<4hex>` via HMAC.
- Archive-only backfill import (`import_records`) with `dry_run` and `(source_id, source_coord)`
  deduplication that NEVER triggers alerts, baseline updates, feedback, webhooks, or SSE.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import queue
import secrets
import sqlite3
import tempfile
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from oddleaf_engine.identity_trust import ResolvedIdentityDecision
from oddleaf_engine.schemas import TelemetryEvent

logger = logging.getLogger("oddleaf_engine.trace_archive")

TraceMode = Literal["recent_only", "local_archive", "external_readonly"]

ALLOWED_AVAILABILITY_CODES = frozenset(
    {
        "available",
        "not_emitted",
        "excluded",
        "not_recorded",
        "parse_failed",
        "untrusted",
        "not_applicable",
    }
)

TRACKED_SOURCE_FIELDS: tuple[tuple[str, str, str], ...] = (
    (
        "duration_ms",
        "Total duration",
        "Total request duration is missing in this source. Enable duration emission in the proxy log format.",
    ),
    (
        "first_downstream_byte_ms",
        "First downstream byte",
        "Time to first downstream byte is absent. Enable downstream TX byte timing to render timing breakdowns.",
    ),
    (
        "upstream_connect_ms",
        "Upstream connect",
        "Upstream connect timing is absent in this log format. Enable upstream timing fields to isolate backend delay.",
    ),
    (
        "origin_status",
        "Origin status",
        "Origin status is absent in this log format. Enable the structured origin field to compare proxy and upstream outcomes.",
    ),
    (
        "resp_headers_bytes",
        "Response header bytes",
        "Response header byte count is not separated. Emit header and body bytes separately to clarify byte basis.",
    ),
    (
        "resp_body_bytes",
        "Response body bytes",
        "Response body byte count is absent. Emit body bytes explicitly to separate payload size from headers.",
    ),
    (
        "req_headers_bytes",
        "Request header bytes",
        "Request header byte count is not emitted by this proxy format.",
    ),
    (
        "req_body_bytes",
        "Request body bytes",
        "Request body byte count is not emitted by this proxy format.",
    ),
    (
        "protocol",
        "HTTP protocol",
        "HTTP protocol version is not emitted. Include protocol in proxy logs to distinguish HTTP/1.1, HTTP/2, and HTTP/3.",
    ),
    (
        "tls_version",
        "TLS version",
        "TLS version is absent (plaintext traffic or proxy omitted TLS metadata).",
    ),
    (
        "client_ref",
        "Client signature",
        "Client signature could not be derived because header and TLS fingerprints were absent.",
    ),
    (
        "tenant",
        "Tenant scope",
        "Verified tenant identifier is absent on these requests. Configure a verified IdentitySource with active tenant mapping to enable tenant-scoped traces.",
    ),
    (
        "baseline_at_event",
        "Baseline at event time",
        "Route baseline was not yet mature when these requests were recorded.",
    ),
)

_DAILY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS trace_events (
    event_id TEXT PRIMARY KEY,
    timestamp_ms INTEGER NOT NULL,
    observed_at_ms INTEGER,
    tenant TEXT NOT NULL DEFAULT '',
    service TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    client_ref TEXT,
    network_ref TEXT,
    client_basis TEXT,
    method TEXT NOT NULL,
    route_template TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    origin_status INTEGER,
    resp_bytes INTEGER NOT NULL DEFAULT 0,
    req_bytes INTEGER NOT NULL DEFAULT 0,
    req_headers_bytes INTEGER,
    req_body_bytes INTEGER,
    resp_headers_bytes INTEGER,
    resp_body_bytes INTEGER,
    bytes_basis TEXT,
    duration_ms REAL,
    first_downstream_byte_ms REAL,
    upstream_connect_ms REAL,
    protocol TEXT,
    tls_version TEXT,
    response_flags TEXT,
    retry_count INTEGER,
    adapter TEXT,
    source_id TEXT NOT NULL DEFAULT '',
    mapping_version TEXT,
    time_basis TEXT,
    ip_trust_basis TEXT,
    alert_id TEXT,
    baseline_snapshot_json TEXT,
    availability_json TEXT NOT NULL DEFAULT '{}',
    source_coord TEXT,
    principal_id TEXT,
    credential_id TEXT,
    resource_owner_tenant TEXT NOT NULL DEFAULT '',
    identity_source_id TEXT,
    identity_source_kind TEXT,
    identity_decision_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_trace_scope
    ON trace_events (tenant, service, actor_id, timestamp_ms, event_id);
CREATE INDEX IF NOT EXISTS idx_trace_client
    ON trace_events (tenant, service, client_ref, timestamp_ms);
CREATE UNIQUE INDEX IF NOT EXISTS idx_trace_dedup
    ON trace_events (source_id, source_coord)
    WHERE source_coord IS NOT NULL AND source_coord != '';
"""


def _utc_day_str(ts_ms: int) -> str:
    return datetime.fromtimestamp(max(0, ts_ms) / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")


def _coarse_subnet(raw_ip: str | None) -> str:
    s = (raw_ip or "").strip()
    if not s:
        return ""
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if isinstance(addr, ipaddress.IPv4Address):
            return str(ipaddress.ip_network(f"{addr}/24", strict=False))
        return str(ipaddress.ip_network(f"{addr}/48", strict=False))
    except ValueError:
        return ""


def _sanitize_route_template(route: str) -> str:
    """Ensure no raw query string or control characters can enter the trace archive."""
    clean = (route or "/").split("?", 1)[0].split("#", 1)[0].strip()
    clean = "".join(ch for ch in clean if 32 <= ord(ch) < 127)
    return (clean or "/")[:256]


def _sanitize_short_token(val: str | None, *, max_len: int = 128) -> str | None:
    if val is None:
        return None
    clean = "".join(ch for ch in str(val).strip() if 32 <= ord(ch) < 127)
    if not clean:
        return None
    return clean[:max_len]


def _derive_client_ref(
    hmac_key: bytes, header_fp: str, tls_fp: str, header_basis: str | None
) -> tuple[str | None, str | None]:
    h = (header_fp or "").strip()
    t = (tls_fp or "").strip()
    if not h and not t:
        return None, None
    msg = f"v1|{h}|{t}".encode("utf-8")
    digest = hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()[:8]
    if h and t:
        basis = f"{header_basis or 'header_name_set'}_and_tls"
    elif h:
        basis = header_basis or "header_name_set"
    else:
        basis = "tls_only"
    return f"cli:{digest}", basis


def _derive_network_ref(hmac_key: bytes, peer_ip: str | None, client_ip: str | None) -> str | None:
    subnet = _coarse_subnet(peer_ip) or _coarse_subnet(client_ip)
    if not subnet:
        return None
    digest = hmac.new(hmac_key, f"v1|{subnet}".encode("utf-8"), hashlib.sha256).hexdigest()[:4]
    return f"net:{digest}"


def _resolve_duration_ms(ev: TelemetryEvent, raw_avail: dict[str, str]) -> float | None:
    """NEVER coerce a missing timer to 0.0!"""
    if ev.duration_ms is not None:
        return round(float(ev.duration_ms), 3)
    if raw_avail.get("duration_ms") in (
        "not_emitted",
        "excluded",
        "not_recorded",
        "parse_failed",
        "not_applicable",
    ):
        return None
    # Legacy collectors without explicit duration_ms still send positive latency_ms
    if ev.latency_ms and float(ev.latency_ms) > 0.0:
        return round(float(ev.latency_ms), 3)
    return None


def project_telemetry_event(
    ev: TelemetryEvent,
    *,
    hmac_key: bytes,
    alert_id: str | None = None,
    baseline_snapshot: dict[str, Any] | None = None,
    verified_tenant: str | None = None,
    identity_decision: ResolvedIdentityDecision | None = None,
) -> dict[str, Any]:
    """Positive-allowlist projection from TelemetryEvent -> privacy-safe trace archive record.

    NEVER retains raw IP, peer_ip, user_agent, raw header/TLS strings, query strings, bodies,
    or credentials. NEVER falls back to raw unsigned `ev.jwt_org_hash` for trace tenant!
    """
    client_ref, client_basis = _derive_client_ref(
        hmac_key, ev.header_fingerprint, ev.tls_fingerprint, ev.header_fingerprint_basis
    )
    network_ref = _derive_network_ref(hmac_key, ev.peer_ip, ev.client_ip)

    raw_avail: dict[str, str] = {}
    for k, v in (ev.field_availability or {}).items():
        ks = _sanitize_short_token(k, max_len=64)
        vs = _sanitize_short_token(v, max_len=32)
        if ks and vs in ALLOWED_AVAILABILITY_CODES:
            raw_avail[ks] = vs

    duration_ms = _resolve_duration_ms(ev, raw_avail)
    first_byte_ms = (
        round(float(ev.first_downstream_byte_ms), 3)
        if ev.first_downstream_byte_ms is not None
        else None
    )
    upstream_conn_ms = (
        round(float(ev.upstream_connect_ms), 3) if ev.upstream_connect_ms is not None else None
    )

    availability: dict[str, str] = dict(raw_avail)
    if duration_ms is None:
        availability.setdefault("duration_ms", "not_emitted")
    if first_byte_ms is None:
        availability.setdefault("first_downstream_byte", "not_emitted")
    if upstream_conn_ms is None:
        availability.setdefault("upstream_connect", "not_emitted")
    if ev.origin_status is None:
        availability.setdefault("origin_status", "not_emitted")
    if baseline_snapshot is None:
        availability.setdefault("baseline_at_event", "not_recorded")
    if client_ref is None:
        availability.setdefault("client_ref", "not_emitted")
    if ev.ip_trust_basis == "untrusted_forwarded_ignored":
        availability["forwarded_ip"] = "untrusted"

    # Unconditional privacy exclusions
    availability["request_body"] = "excluded"
    availability["response_body"] = "excluded"
    availability["credentials"] = "excluded"

    # STRICTLY verified tenant ONLY — NEVER fall back to raw unsigned `ev.jwt_org_hash`!
    effective_verified_tenant = verified_tenant
    if (
        effective_verified_tenant is None
        and identity_decision is not None
        and identity_decision.collector_authenticated
        and identity_decision.tenant_status == "present"
        and not identity_decision.has_tenant_conflict
        and not identity_decision.is_source_disabled
    ):
        effective_verified_tenant = identity_decision.active_tenant

    tenant_val = _sanitize_short_token(effective_verified_tenant, max_len=128)
    if tenant_val is None and ev.jwt_org_hash:
        availability["tenant"] = "untrusted"

    res_owner_tenant = None
    principal_id = None
    credential_id = None
    id_source_id = None
    id_source_kind = None
    id_decision_snap = None
    if identity_decision is not None:
        id_decision_snap = identity_decision.to_snapshot_dict()
        principal_id = _sanitize_short_token(identity_decision.principal_id, max_len=128)
        credential_id = _sanitize_short_token(identity_decision.credential_id, max_len=128)
        id_source_id = _sanitize_short_token(identity_decision.source_id, max_len=96)
        id_source_kind = _sanitize_short_token(identity_decision.source_kind, max_len=48)
        if (
            identity_decision.collector_authenticated
            and identity_decision.tenant_status == "present"
            and not identity_decision.has_tenant_conflict
            and not identity_decision.is_source_disabled
        ):
            res_owner_tenant = _sanitize_short_token(identity_decision.resource_owner_tenant, max_len=128)

    bytes_basis = _sanitize_short_token(ev.bytes_basis, max_len=32)
    if not bytes_basis:
        if ev.resp_headers_bytes is not None and ev.resp_body_bytes is not None:
            bytes_basis = "headers_and_body"
        elif ev.resp_body_bytes is not None:
            bytes_basis = "body_only"
        else:
            bytes_basis = "unknown"

    adapter = _sanitize_short_token(ev.adapter, max_len=48) or "collector_http"
    source_id = _sanitize_short_token(ev.source_id, max_len=96) or f"{adapter}:{ev.service}"
    mapping_version = _sanitize_short_token(ev.mapping_version, max_len=32) or "v1"
    time_basis = _sanitize_short_token(ev.time_basis, max_len=32) or "request_start"
    ip_trust_basis = _sanitize_short_token(ev.ip_trust_basis, max_len=48) or "socket_peer"

    return {
        "event_id": _sanitize_short_token(ev.event_id, max_len=128) or f"ev_{uuid.uuid4().hex[:12]}",
        "timestamp_ms": int(ev.timestamp_ms),
        "observed_at_ms": int(ev.observed_at_ms) if ev.observed_at_ms is not None else int(time.time() * 1000),
        "tenant": tenant_val or "",
        "service": _sanitize_short_token(ev.service, max_len=128) or "unknown",
        "actor_id": _sanitize_short_token(ev.actor_id, max_len=256) or "anonymous",
        "actor_type": str(ev.actor_type),
        "client_ref": client_ref,
        "network_ref": network_ref,
        "client_basis": client_basis,
        "method": str(ev.method).upper()[:16],
        "route_template": _sanitize_route_template(ev.route_template),
        "status_code": int(ev.status_code),
        "origin_status": int(ev.origin_status) if ev.origin_status is not None else None,
        "resp_bytes": int(ev.resp_bytes),
        "req_bytes": int(ev.req_bytes),
        "req_headers_bytes": int(ev.req_headers_bytes) if ev.req_headers_bytes is not None else None,
        "req_body_bytes": int(ev.req_body_bytes) if ev.req_body_bytes is not None else None,
        "resp_headers_bytes": int(ev.resp_headers_bytes) if ev.resp_headers_bytes is not None else None,
        "resp_body_bytes": int(ev.resp_body_bytes) if ev.resp_body_bytes is not None else None,
        "bytes_basis": bytes_basis,
        "duration_ms": duration_ms,
        "first_downstream_byte_ms": first_byte_ms,
        "upstream_connect_ms": upstream_conn_ms,
        "protocol": _sanitize_short_token(ev.protocol, max_len=24),
        "tls_version": _sanitize_short_token(ev.tls_version, max_len=24),
        "response_flags": _sanitize_short_token(ev.response_flags, max_len=64),
        "retry_count": int(ev.retry_count) if ev.retry_count is not None else None,
        "adapter": adapter,
        "source_id": source_id,
        "mapping_version": mapping_version,
        "time_basis": time_basis,
        "ip_trust_basis": ip_trust_basis,
        "alert_id": _sanitize_short_token(alert_id, max_len=128),
        "baseline_snapshot": baseline_snapshot,
        "availability": availability,
        "source_coord": _sanitize_short_token(ev.source_coord, max_len=192),
        "principal_id": principal_id,
        "credential_id": credential_id,
        "resource_owner_tenant": res_owner_tenant or "",
        "identity_source_id": id_source_id,
        "identity_source_kind": id_source_kind,
        "identity_decision": id_decision_snap,
    }


def _resolve_default_trace_dir(db_path: str | None = None) -> Path:
    env_dir = os.environ.get("ODDLEAF_TRACE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    if db_path and db_path != ":memory:":
        return Path(db_path).parent / "trace_archive"
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return Path(tempfile.mkdtemp(prefix="oddleaf_trace_test_"))
    return Path.home() / ".local" / "share" / "oddleaf" / "trace_archive"


def _resolve_default_mode() -> TraceMode:
    raw = os.environ.get("ODDLEAF_TRACE_MODE", "local_archive").strip().lower()
    if raw in ("recent_only", "local_archive", "external_readonly"):
        return raw  # type: ignore[return-value]
    return "local_archive"


class TraceArchive:
    """Bounded, non-blocking daily SQLite trace archive + in-memory recent fallback."""

    def __init__(
        self,
        *,
        archive_dir: str | Path | None = None,
        mode: TraceMode | None = None,
        max_bytes: int | None = None,
        retention_days: int | None = None,
        queue_maxsize: int = 4096,
        hmac_secret: str | None = None,
        db_path_hint: str | None = None,
    ) -> None:
        self.mode: TraceMode = mode or _resolve_default_mode()
        self.archive_dir: Path = (
            Path(archive_dir) if archive_dir is not None else _resolve_default_trace_dir(db_path_hint)
        )
        self.max_bytes: int = (
            max_bytes
            if max_bytes is not None
            else int(os.environ.get("ODDLEAF_TRACE_MAX_BYTES", str(512 * 1024 * 1024)))
        )
        self.retention_days: int = (
            retention_days
            if retention_days is not None
            else int(os.environ.get("ODDLEAF_TRACE_RETENTION_DAYS", "30"))
        )
        secret_str = (
            hmac_secret
            or os.environ.get("ODDLEAF_TRACE_HMAC_KEY", "").strip()
            or secrets.token_hex(32)
        )
        self.hmac_key: bytes = secret_str.encode("utf-8")

        self._lock = threading.RLock()
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=max(1, queue_maxsize))
        self._stop_event = threading.Event()
        self._writer_thread: threading.Thread | None = None
        self._recent: deque[dict[str, Any]] = deque(maxlen=4096)
        self._recent_by_id: dict[str, dict[str, Any]] = {}

        self.queue_dropped: int = 0
        self.write_errors: int = 0
        self.records_written: int = 0
        self._write_disabled_error: str | None = None

        self._manifest_path: Path = self.archive_dir / "manifest.json"
        self._days: set[str] = set()
        self._coverage_gaps: list[dict[str, Any]] = []
        self._sources: dict[str, dict[str, Any]] = {}

        self._init_storage()

    def _init_storage(self) -> None:
        if self.mode == "local_archive":
            try:
                self.archive_dir.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                self.write_errors += 1
                self._write_disabled_error = str(exc)
                logger.warning("TraceArchive directory creation failed (%s); continuing in-memory.", exc)
        if self.mode in ("local_archive", "external_readonly") and self.archive_dir.is_dir():
            self._load_manifest_and_scan_days()

    def _load_manifest_and_scan_days(self) -> None:
        with self._lock:
            for p in sorted(self.archive_dir.glob("trace-*.db")):
                stem = p.stem
                if len(stem) == len("trace-YYYY-MM-DD"):
                    self._days.add(stem[len("trace-") :])
            if self._manifest_path.is_file():
                try:
                    data = json.loads(self._manifest_path.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        for d in data.get("days") or []:
                            if (self.archive_dir / f"trace-{d}.db").is_file():
                                self._days.add(str(d))
                        gaps = data.get("coverage_gaps")
                        if isinstance(gaps, list):
                            self._coverage_gaps = [g for g in gaps if isinstance(g, dict)]
                        srcs = data.get("sources")
                        if isinstance(srcs, dict):
                            self._sources = {str(k): dict(v) for k, v in srcs.items() if isinstance(v, dict)}
                except Exception as exc:
                    logger.warning("Failed to load trace manifest: %s", exc)

    def _save_manifest_locked(self) -> None:
        if self.mode != "local_archive":
            return
        payload = {
            "schema_version": "trace.manifest.v1",
            "updated_at_ms": int(time.time() * 1000),
            "days": sorted(self._days),
            "coverage_gaps": self._coverage_gaps[-500:],
            "sources": self._sources,
        }
        try:
            self.archive_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.archive_dir / f"manifest.{uuid.uuid4().hex[:8]}.tmp"
            tmp.write_text(json.dumps(payload, sort_keys=True, separators=(",", ":")), encoding="utf-8")
            tmp.replace(self._manifest_path)
        except OSError as exc:
            self.write_errors += 1
            logger.warning("Failed to persist trace manifest: %s", exc)

    def start(self) -> None:
        if self.mode != "local_archive":
            return
        with self._lock:
            if self._writer_thread is not None and self._writer_thread.is_alive():
                return
            self._stop_event.clear()
            self._writer_thread = threading.Thread(
                target=self._writer_loop,
                name="oddleaf-trace-archive-writer",
                daemon=True,
            )
            self._writer_thread.start()

    def close(self) -> None:
        self.flush(timeout_s=2.0)
        self._stop_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        t = self._writer_thread
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
        with self._lock:
            self._save_manifest_locked()

    def reset(self) -> None:
        self.flush(timeout_s=1.0)
        with self._lock:
            self._recent.clear()
            self._recent_by_id.clear()
            self._coverage_gaps.clear()
            self._sources.clear()
            self.queue_dropped = 0
            self.write_errors = 0
            self.records_written = 0
            if self.mode == "local_archive" and self.archive_dir.is_dir():
                for day in list(self._days):
                    self._remove_day_files(day)
                self._days.clear()
                self._save_manifest_locked()

    def _remove_day_files(self, day_str: str) -> None:
        base = self.archive_dir / f"trace-{day_str}.db"
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{base}{suffix}")
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass

    def _update_source_stats_locked(self, rec: dict[str, Any]) -> None:
        sid = str(rec.get("source_id") or "default")
        src = self._sources.get(sid)
        if src is None:
            src = {
                "source_id": sid,
                "adapter": rec.get("adapter") or "collector_http",
                "mapping_version": rec.get("mapping_version") or "v1",
                "services": [],
                "total_events": 0,
                "last_ingest_ms": 0,
                "fields": {},
            }
            self._sources[sid] = src

        src["adapter"] = rec.get("adapter") or src["adapter"]
        src["mapping_version"] = rec.get("mapping_version") or src["mapping_version"]
        svc = str(rec.get("service") or "")
        if svc and svc not in src["services"]:
            src["services"].append(svc)
        src["total_events"] = int(src.get("total_events", 0)) + 1
        src["last_ingest_ms"] = max(
            int(src.get("last_ingest_ms", 0)),
            int(rec.get("observed_at_ms") or rec.get("timestamp_ms") or 0),
        )

        avail_map: dict[str, str] = rec.get("availability") or {}
        fields_stats: dict[str, dict[str, Any]] = src.setdefault("fields", {})

        field_values: dict[str, Any] = {
            "duration_ms": rec.get("duration_ms"),
            "first_downstream_byte_ms": rec.get("first_downstream_byte_ms"),
            "upstream_connect_ms": rec.get("upstream_connect_ms"),
            "origin_status": rec.get("origin_status"),
            "resp_headers_bytes": rec.get("resp_headers_bytes"),
            "resp_body_bytes": rec.get("resp_body_bytes"),
            "req_headers_bytes": rec.get("req_headers_bytes"),
            "req_body_bytes": rec.get("req_body_bytes"),
            "protocol": rec.get("protocol"),
            "tls_version": rec.get("tls_version"),
            "client_ref": rec.get("client_ref"),
            "tenant": rec.get("tenant") or None,
            "baseline_at_event": rec.get("baseline_snapshot"),
        }
        avail_alias = {
            "first_downstream_byte_ms": "first_downstream_byte",
            "upstream_connect_ms": "upstream_connect",
        }
        for fname, val in field_values.items():
            st = fields_stats.setdefault(
                fname,
                {
                    "available": 0,
                    "total": 0,
                    "excluded": 0,
                    "parse_failed": 0,
                    "last_valid_value": None,
                },
            )
            st["total"] += 1
            a_code = avail_map.get(fname) or avail_map.get(avail_alias.get(fname, ""))
            if val is not None:
                st["available"] += 1
                if isinstance(val, dict):
                    st["last_valid_value"] = f"{val.get('samples', 0)} samples"
                else:
                    st["last_valid_value"] = val
            elif a_code == "excluded":
                st["excluded"] += 1
            elif a_code == "parse_failed":
                st["parse_failed"] += 1

    def enqueue_event(
        self,
        ev: TelemetryEvent,
        *,
        alert_id: str | None = None,
        baseline_snapshot: dict[str, Any] | None = None,
        verified_tenant: str | None = None,
        identity_decision: ResolvedIdentityDecision | None = None,
    ) -> dict[str, Any]:
        """Project and enqueue one telemetry event non-blockingly for archival."""
        rec = project_telemetry_event(
            ev,
            hmac_key=self.hmac_key,
            alert_id=alert_id,
            baseline_snapshot=baseline_snapshot,
            verified_tenant=verified_tenant,
            identity_decision=identity_decision,
        )
        with self._lock:
            if len(self._recent) == self._recent.maxlen:
                evicted = self._recent[0]
                self._recent_by_id.pop(evicted["event_id"], None)
            self._recent.append(rec)
            self._recent_by_id[rec["event_id"]] = rec
            self._update_source_stats_locked(rec)

        if self.mode == "local_archive":
            # Ensure writer thread is running even if app lifespan wasn't entered (e.g. ASGITransport)
            if self._writer_thread is None or not self._writer_thread.is_alive():
                self.start()
            try:
                self._queue.put_nowait(rec)
            except queue.Full:
                self.queue_dropped += 1
        return rec

    def flush(self, timeout_s: float = 2.0) -> None:
        if self.mode != "local_archive":
            return
        deadline = time.monotonic() + timeout_s
        while not self._queue.empty() and time.monotonic() < deadline:
            if self._writer_thread is None or not self._writer_thread.is_alive():
                # Drain synchronously if thread isn't running
                batch: list[dict[str, Any]] = []
                while True:
                    try:
                        item = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    if item is not None:
                        batch.append(item)
                if batch:
                    self._write_batch(batch)
                break
            time.sleep(0.01)

    def _writer_loop(self) -> None:
        while not self._stop_event.is_set() or not self._queue.empty():
            try:
                first = self._queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if first is None:
                continue
            batch = [first]
            while len(batch) < 64:
                try:
                    nxt = self._queue.get_nowait()
                except queue.Empty:
                    break
                if nxt is None:
                    break
                batch.append(nxt)
            self._write_batch(batch)

    def _open_day_conn(self, day_str: str, *, readonly: bool = False) -> sqlite3.Connection:
        db_file = self.archive_dir / f"trace-{day_str}.db"
        if readonly:
            conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            return conn
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_file), check_same_thread=False, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.executescript(_DAILY_SCHEMA_SQL)
        # Forward-compatible additive migration for pre-existing daily trace SQLite files
        existing_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(trace_events)").fetchall()}
        for col_name, col_ddl in (
            ("principal_id", "TEXT"),
            ("credential_id", "TEXT"),
            ("resource_owner_tenant", "TEXT NOT NULL DEFAULT ''"),
            ("identity_source_id", "TEXT"),
            ("identity_source_kind", "TEXT"),
            ("identity_decision_json", "TEXT"),
        ):
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE trace_events ADD COLUMN {col_name} {col_ddl};")
        return conn

    def _insert_records_into_day(
        self, day_str: str, records: list[dict[str, Any]]
    ) -> tuple[int, int]:
        """Insert records into one UTC day DB; returns (inserted, duplicates_skipped)."""
        conn = self._open_day_conn(day_str, readonly=False)
        inserted = 0
        skipped = 0
        try:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                for rec in records:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO trace_events (
                            event_id, timestamp_ms, observed_at_ms, tenant, service, actor_id,
                            actor_type, client_ref, network_ref, client_basis, method,
                            route_template, status_code, origin_status, resp_bytes, req_bytes,
                            req_headers_bytes, req_body_bytes, resp_headers_bytes, resp_body_bytes,
                            bytes_basis, duration_ms, first_downstream_byte_ms, upstream_connect_ms,
                            protocol, tls_version, response_flags, retry_count, adapter, source_id,
                            mapping_version, time_basis, ip_trust_basis, alert_id,
                            baseline_snapshot_json, availability_json, source_coord,
                            principal_id, credential_id, resource_owner_tenant,
                            identity_source_id, identity_source_kind, identity_decision_json
                        ) VALUES (
                            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                        )
                        """,
                        (
                            rec["event_id"],
                            rec["timestamp_ms"],
                            rec["observed_at_ms"],
                            rec["tenant"],
                            rec["service"],
                            rec["actor_id"],
                            rec["actor_type"],
                            rec["client_ref"],
                            rec["network_ref"],
                            rec["client_basis"],
                            rec["method"],
                            rec["route_template"],
                            rec["status_code"],
                            rec["origin_status"],
                            rec["resp_bytes"],
                            rec["req_bytes"],
                            rec["req_headers_bytes"],
                            rec["req_body_bytes"],
                            rec["resp_headers_bytes"],
                            rec["resp_body_bytes"],
                            rec["bytes_basis"],
                            rec["duration_ms"],
                            rec["first_downstream_byte_ms"],
                            rec["upstream_connect_ms"],
                            rec["protocol"],
                            rec["tls_version"],
                            rec["response_flags"],
                            rec["retry_count"],
                            rec["adapter"],
                            rec["source_id"],
                            rec["mapping_version"],
                            rec["time_basis"],
                            rec["ip_trust_basis"],
                            rec["alert_id"],
                            json.dumps(rec["baseline_snapshot"], separators=(",", ":"))
                            if rec.get("baseline_snapshot") is not None
                            else None,
                            json.dumps(rec.get("availability") or {}, sort_keys=True, separators=(",", ":")),
                            rec["source_coord"],
                            rec.get("principal_id"),
                            rec.get("credential_id"),
                            rec.get("resource_owner_tenant") or "",
                            rec.get("identity_source_id"),
                            rec.get("identity_source_kind"),
                            json.dumps(rec["identity_decision"], sort_keys=True, separators=(",", ":"))
                            if rec.get("identity_decision") is not None
                            else None,
                        ),
                    )
                    if cur.rowcount > 0:
                        inserted += 1
                    else:
                        skipped += 1
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
        finally:
            conn.close()
        return inserted, skipped

    def _write_batch(self, records: list[dict[str, Any]]) -> None:
        if self.mode != "local_archive":
            return
        by_day: dict[str, list[dict[str, Any]]] = {}
        for rec in records:
            by_day.setdefault(_utc_day_str(int(rec["timestamp_ms"])), []).append(rec)
        try:
            with self._lock:
                for day_str, day_recs in by_day.items():
                    ins, _ = self._insert_records_into_day(day_str, day_recs)
                    self._days.add(day_str)
                    self.records_written += ins
                self._enforce_retention_and_disk_cap_locked()
                self._save_manifest_locked()
        except Exception as exc:
            self.write_errors += 1
            logger.warning("TraceArchive write batch failed (live alerting unaffected): %s", exc)

    def _enforce_retention_and_disk_cap_locked(self) -> None:
        if self.mode != "local_archive" or not self._days:
            return
        # 1) Retention window by UTC day
        if self.retention_days > 0:
            cutoff_ms = int(time.time() * 1000) - self.retention_days * 86_400_000
            cutoff_day = _utc_day_str(cutoff_ms)
            for day in sorted(self._days):
                if day < cutoff_day and len(self._days) > 1:
                    self._remove_day_files(day)
                    self._days.discard(day)
                    day_start_ms = int(
                        datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp() * 1000
                    )
                    self._record_gap_locked(
                        from_ms=day_start_ms,
                        until_ms=day_start_ms + 86_400_000,
                        source_id="archive",
                        service="*",
                        reason="retention_expired",
                    )

        # 2) Disk byte cap pruning (oldest day first, preserving newest day unless max_bytes==0)
        if self.max_bytes > 0:
            while len(self._days) > 1 and self.disk_bytes() > self.max_bytes:
                oldest = sorted(self._days)[0]
                self._remove_day_files(oldest)
                self._days.discard(oldest)
                day_start_ms = int(
                    datetime.strptime(oldest, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp() * 1000
                )
                self._record_gap_locked(
                    from_ms=day_start_ms,
                    until_ms=day_start_ms + 86_400_000,
                    source_id="archive",
                    service="*",
                    reason="retention_expired",
                )

    def _record_gap_locked(
        self,
        *,
        from_ms: int,
        until_ms: int,
        source_id: str,
        service: str,
        reason: str,
    ) -> dict[str, Any]:
        for existing in self._coverage_gaps:
            if (
                existing.get("from_ms") == from_ms
                and existing.get("until_ms") == until_ms
                and existing.get("source_id") == source_id
                and existing.get("reason") == reason
            ):
                return existing
        gap = {
            "id": f"gap_{uuid.uuid4().hex[:8]}",
            "from_ms": int(from_ms),
            "until_ms": int(until_ms),
            "source_id": _sanitize_short_token(source_id, max_len=96) or "default",
            "service": _sanitize_short_token(service, max_len=128) or "*",
            "reason": _sanitize_short_token(reason, max_len=64) or "collector_offline",
        }
        self._coverage_gaps.append(gap)
        return gap

    def add_coverage_gap(
        self,
        *,
        from_ms: int,
        until_ms: int,
        source_id: str = "default",
        service: str = "*",
        reason: str = "collector_offline",
    ) -> dict[str, Any]:
        with self._lock:
            gap = self._record_gap_locked(
                from_ms=from_ms,
                until_ms=until_ms,
                source_id=source_id,
                service=service,
                reason=reason,
            )
            self._save_manifest_locked()
            return gap

    def import_records(
        self,
        events: list[TelemetryEvent],
        *,
        coverage_gaps: list[dict[str, Any]] | None = None,
        dry_run: bool = False,
        source_id_override: str | None = None,
        identity_decisions_by_event: dict[str, ResolvedIdentityDecision] | None = None,
    ) -> dict[str, Any]:
        """Archive-only backfill import. NEVER emits alerts, updates baselines, or triggers hooks.

        Historical/archive-only imports NEVER promote raw unsigned `jwt_org_hash` to tenant
        and NEVER grant present-day policy or delivery eligibility!
        """
        if self.mode == "external_readonly" and not dry_run:
            raise PermissionError("TraceArchive is configured in external_readonly mode.")

        decisions_map = identity_decisions_by_event or {}
        projected: list[dict[str, Any]] = []
        for ev in events:
            rec = project_telemetry_event(
                ev,
                hmac_key=self.hmac_key,
                alert_id=None,
                baseline_snapshot=None,
                verified_tenant=None,
                identity_decision=decisions_map.get(ev.event_id),
            )
            if source_id_override:
                rec["source_id"] = _sanitize_short_token(source_id_override, max_len=96) or rec["source_id"]
            projected.append(rec)

        by_day: dict[str, list[dict[str, Any]]] = {}
        for rec in projected:
            by_day.setdefault(_utc_day_str(int(rec["timestamp_ms"])), []).append(rec)

        detected_source_id = source_id_override or (
            projected[0]["source_id"] if projected else "backfill"
        )

        if dry_run:
            would_insert = 0
            duplicates = 0
            seen_coords: set[tuple[str, str]] = set()
            seen_ids: set[str] = set()
            with self._lock:
                for day_str, day_recs in by_day.items():
                    existing_ids: set[str] = set()
                    existing_coords: set[tuple[str, str]] = set()
                    db_file = self.archive_dir / f"trace-{day_str}.db"
                    if self.mode == "local_archive" and db_file.is_file():
                        conn = self._open_day_conn(day_str, readonly=True)
                        try:
                            for r in conn.execute("SELECT event_id, source_id, source_coord FROM trace_events"):
                                existing_ids.add(str(r["event_id"]))
                                if r["source_coord"]:
                                    existing_coords.add((str(r["source_id"]), str(r["source_coord"])))
                        finally:
                            conn.close()
                    for rec in day_recs:
                        eid = rec["event_id"]
                        coord_key = (
                            (rec["source_id"], rec["source_coord"])
                            if rec.get("source_coord")
                            else None
                        )
                        is_dup = (
                            eid in existing_ids
                            or eid in seen_ids
                            or (coord_key is not None and (coord_key in existing_coords or coord_key in seen_coords))
                        )
                        if is_dup:
                            duplicates += 1
                        else:
                            would_insert += 1
                            seen_ids.add(eid)
                            if coord_key is not None:
                                seen_coords.add(coord_key)
            return {
                "dry_run": True,
                "events_scanned": len(projected),
                "would_insert": would_insert,
                "inserted": 0,
                "duplicates_skipped": duplicates,
                "gaps_recorded": 0,
                "source_id": detected_source_id,
            }

        inserted_total = 0
        duplicates_total = 0
        gaps_recorded = 0
        with self._lock:
            if self.mode == "local_archive":
                for day_str, day_recs in by_day.items():
                    ins, dup = self._insert_records_into_day(day_str, day_recs)
                    inserted_total += ins
                    duplicates_total += dup
                    if ins > 0:
                        self._days.add(day_str)
                        self.records_written += ins
            else:
                # recent_only mode: dedup into in-memory ring
                for rec in projected:
                    if rec["event_id"] in self._recent_by_id:
                        duplicates_total += 1
                    else:
                        self._recent.append(rec)
                        self._recent_by_id[rec["event_id"]] = rec
                        inserted_total += 1

            for rec in projected:
                self._update_source_stats_locked(rec)

            for g in coverage_gaps or []:
                if not isinstance(g, dict):
                    continue
                f_ms = int(g.get("from_ms") or 0)
                u_ms = int(g.get("until_ms") or 0)
                if f_ms > 0 and u_ms > f_ms:
                    self._record_gap_locked(
                        from_ms=f_ms,
                        until_ms=u_ms,
                        source_id=str(g.get("source_id") or detected_source_id),
                        service=str(g.get("service") or "*"),
                        reason=str(g.get("reason") or "incomplete_import"),
                    )
                    gaps_recorded += 1

            self._enforce_retention_and_disk_cap_locked()
            self._save_manifest_locked()

        return {
            "dry_run": False,
            "events_scanned": len(projected),
            "would_insert": inserted_total,
            "inserted": inserted_total,
            "duplicates_skipped": duplicates_total,
            "gaps_recorded": gaps_recorded,
            "source_id": detected_source_id,
        }

    def _row_to_record(self, row: sqlite3.Row) -> dict[str, Any]:
        bs_raw = row["baseline_snapshot_json"]
        avail_raw = row["availability_json"]
        row_keys = set(row.keys())
        id_dec_raw = row["identity_decision_json"] if "identity_decision_json" in row_keys else None
        return {
            "event_id": row["event_id"],
            "timestamp_ms": int(row["timestamp_ms"]),
            "observed_at_ms": int(row["observed_at_ms"]) if row["observed_at_ms"] is not None else None,
            "tenant": row["tenant"] or "",
            "service": row["service"],
            "actor_id": row["actor_id"],
            "actor_type": row["actor_type"],
            "client_ref": row["client_ref"],
            "network_ref": row["network_ref"],
            "client_basis": row["client_basis"],
            "method": row["method"],
            "route_template": row["route_template"],
            "status_code": int(row["status_code"]),
            "origin_status": int(row["origin_status"]) if row["origin_status"] is not None else None,
            "resp_bytes": int(row["resp_bytes"]),
            "req_bytes": int(row["req_bytes"]),
            "req_headers_bytes": int(row["req_headers_bytes"]) if row["req_headers_bytes"] is not None else None,
            "req_body_bytes": int(row["req_body_bytes"]) if row["req_body_bytes"] is not None else None,
            "resp_headers_bytes": int(row["resp_headers_bytes"]) if row["resp_headers_bytes"] is not None else None,
            "resp_body_bytes": int(row["resp_body_bytes"]) if row["resp_body_bytes"] is not None else None,
            "bytes_basis": row["bytes_basis"],
            "duration_ms": float(row["duration_ms"]) if row["duration_ms"] is not None else None,
            "first_downstream_byte_ms": (
                float(row["first_downstream_byte_ms"])
                if row["first_downstream_byte_ms"] is not None
                else None
            ),
            "upstream_connect_ms": (
                float(row["upstream_connect_ms"])
                if row["upstream_connect_ms"] is not None
                else None
            ),
            "protocol": row["protocol"],
            "tls_version": row["tls_version"],
            "response_flags": row["response_flags"],
            "retry_count": int(row["retry_count"]) if row["retry_count"] is not None else None,
            "adapter": row["adapter"],
            "source_id": row["source_id"],
            "mapping_version": row["mapping_version"],
            "time_basis": row["time_basis"],
            "ip_trust_basis": row["ip_trust_basis"],
            "alert_id": row["alert_id"],
            "baseline_snapshot": json.loads(bs_raw) if bs_raw else None,
            "availability": json.loads(avail_raw) if avail_raw else {},
            "source_coord": row["source_coord"],
            "principal_id": row["principal_id"] if "principal_id" in row_keys else None,
            "credential_id": row["credential_id"] if "credential_id" in row_keys else None,
            "resource_owner_tenant": (
                (row["resource_owner_tenant"] or "") if "resource_owner_tenant" in row_keys else ""
            ),
            "identity_source_id": row["identity_source_id"] if "identity_source_id" in row_keys else None,
            "identity_source_kind": row["identity_source_kind"] if "identity_source_kind" in row_keys else None,
            "identity_decision": json.loads(id_dec_raw) if id_dec_raw else None,
        }

    def query_records(
        self,
        *,
        service: str | None = None,
        tenant: str | None = None,
        strict_tenant: bool = False,
        allowed_tenants: frozenset[str] | None = None,
        actor_id: str | None = None,
        client_ref: str | None = None,
        from_ms: int | None = None,
        until_ms: int | None = None,
        as_of_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Query projected trace records across daily SQLite DBs + in-memory recent buffer."""
        results_by_id: dict[str, dict[str, Any]] = {}

        eff_until_ms = until_ms
        if as_of_ms is not None:
            # `until_ms` is exclusive, `as_of_ms` is inclusive
            cap_exclusive = as_of_ms + 1
            eff_until_ms = min(eff_until_ms, cap_exclusive) if eff_until_ms is not None else cap_exclusive

        if self.mode in ("local_archive", "external_readonly") and self.archive_dir.is_dir():
            with self._lock:
                cand_days = sorted(self._days)
            if from_ms is not None:
                from_day = _utc_day_str(from_ms)
                cand_days = [d for d in cand_days if d >= from_day]
            if eff_until_ms is not None:
                until_day = _utc_day_str(max(0, eff_until_ms - 1))
                cand_days = [d for d in cand_days if d <= until_day]

            clauses: list[str] = []
            params: list[Any] = []
            if service:
                clauses.append("service = ?")
                params.append(service)
            if strict_tenant:
                clauses.append("tenant = ?")
                params.append(tenant or "")
            elif tenant:
                clauses.append("tenant = ?")
                params.append(tenant)
            if allowed_tenants is not None:
                if not allowed_tenants:
                    return []
                ph = ",".join("?" for _ in allowed_tenants)
                clauses.append(f"tenant IN ({ph})")
                params.extend(sorted(allowed_tenants))
            if actor_id:
                clauses.append("actor_id = ?")
                params.append(actor_id)
            if client_ref:
                clauses.append("client_ref = ?")
                params.append(client_ref)
            if from_ms is not None:
                clauses.append("timestamp_ms >= ?")
                params.append(int(from_ms))
            if eff_until_ms is not None:
                clauses.append("timestamp_ms < ?")
                params.append(int(eff_until_ms))
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

            for day_str in cand_days:
                db_file = self.archive_dir / f"trace-{day_str}.db"
                if not db_file.is_file():
                    continue
                try:
                    conn = self._open_day_conn(day_str, readonly=True)
                    try:
                        rows = conn.execute(
                            f"SELECT * FROM trace_events {where_sql} ORDER BY timestamp_ms ASC, event_id ASC",
                            tuple(params),
                        ).fetchall()
                        for r in rows:
                            rec = self._row_to_record(r)
                            results_by_id[rec["event_id"]] = rec
                    finally:
                        conn.close()
                except Exception as exc:
                    logger.warning("Failed to read day trace DB %s: %s", day_str, exc)

        # Merge recent in-memory buffer (handles recent_only mode & unflushed writes)
        with self._lock:
            recent_copy = list(self._recent)
        for rec in recent_copy:
            eid = rec["event_id"]
            if eid in results_by_id:
                continue
            if service and rec["service"] != service:
                continue
            if strict_tenant and (rec["tenant"] or "") != (tenant or ""):
                continue
            if not strict_tenant and tenant and (rec["tenant"] or "") != tenant:
                continue
            if allowed_tenants is not None and (rec["tenant"] or "") not in allowed_tenants:
                continue
            if actor_id and rec["actor_id"] != actor_id:
                continue
            if client_ref and rec["client_ref"] != client_ref:
                continue
            ts = int(rec["timestamp_ms"])
            if from_ms is not None and ts < from_ms:
                continue
            if eff_until_ms is not None and ts >= eff_until_ms:
                continue
            results_by_id[eid] = rec

        out = list(results_by_id.values())
        out.sort(key=lambda r: (int(r["timestamp_ms"]), str(r["event_id"])))
        return out

    def get_by_event_ids(
        self,
        event_ids: list[str],
        *,
        as_of_ms: int | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Fetch projected records by exact event_id across recent buffer + daily SQLite DBs."""
        wanted = [eid for eid in dict.fromkeys(event_ids) if eid]
        if not wanted:
            return {}
        found: dict[str, dict[str, Any]] = {}
        with self._lock:
            for eid in wanted:
                rec = self._recent_by_id.get(eid)
                if rec is not None and (as_of_ms is None or int(rec["timestamp_ms"]) <= as_of_ms):
                    found[eid] = rec
            cand_days = sorted(self._days, reverse=True)

        remaining = [eid for eid in wanted if eid not in found]
        if remaining and self.mode in ("local_archive", "external_readonly") and self.archive_dir.is_dir():
            for day_str in cand_days:
                if not remaining:
                    break
                db_file = self.archive_dir / f"trace-{day_str}.db"
                if not db_file.is_file():
                    continue
                try:
                    conn = self._open_day_conn(day_str, readonly=True)
                    try:
                        ph = ",".join("?" for _ in remaining)
                        rows = conn.execute(
                            f"SELECT * FROM trace_events WHERE event_id IN ({ph})",
                            tuple(remaining),
                        ).fetchall()
                        for r in rows:
                            rec = self._row_to_record(r)
                            if as_of_ms is None or int(rec["timestamp_ms"]) <= as_of_ms:
                                found[rec["event_id"]] = rec
                    finally:
                        conn.close()
                except Exception as exc:
                    logger.warning("Failed lookup in trace DB %s: %s", day_str, exc)
                remaining = [eid for eid in remaining if eid not in found]
        return found

    def disk_bytes(self) -> int:
        if self.mode == "recent_only" or not self.archive_dir.is_dir():
            return 0
        total = 0
        try:
            for p in self.archive_dir.iterdir():
                if p.is_file():
                    total += p.stat().st_size
        except OSError:
            pass
        return total

    def time_bounds(self) -> tuple[int | None, int | None]:
        """Return (oldest_searchable_ts_ms, newest_searchable_ts_ms)."""
        min_ts: int | None = None
        max_ts: int | None = None
        with self._lock:
            if self._recent:
                r_times = [int(r["timestamp_ms"]) for r in self._recent]
                min_ts = min(r_times)
                max_ts = max(r_times)
            days = sorted(self._days)
        if self.mode in ("local_archive", "external_readonly") and days and self.archive_dir.is_dir():
            for day_str in (days[0], days[-1]):
                db_file = self.archive_dir / f"trace-{day_str}.db"
                if not db_file.is_file():
                    continue
                try:
                    conn = self._open_day_conn(day_str, readonly=True)
                    try:
                        row = conn.execute(
                            "SELECT MIN(timestamp_ms), MAX(timestamp_ms) FROM trace_events"
                        ).fetchone()
                        if row is not None and row[0] is not None:
                            d_min, d_max = int(row[0]), int(row[1])
                            min_ts = d_min if min_ts is None else min(min_ts, d_min)
                            max_ts = d_max if max_ts is None else max(max_ts, d_max)
                    finally:
                        conn.close()
                except Exception:
                    pass
        return min_ts, max_ts

    def stats(self) -> dict[str, Any]:
        disk_b = self.disk_bytes()
        oldest_ms, newest_ms = self.time_bounds()
        total_written = max(self.records_written, len(self._recent))
        bytes_per_rec = round(disk_b / max(1, total_written), 1) if disk_b > 0 else 0.0
        with self._lock:
            days_count = len(self._days)
            gaps = list(self._coverage_gaps)
            sources = {k: dict(v) for k, v in self._sources.items()}
        return {
            "storage_mode": self.mode,
            "queue_dropped": self.queue_dropped,
            "write_errors": self.write_errors,
            "queue_depth": self._queue.qsize(),
            "disk_bytes": disk_b,
            "max_bytes": self.max_bytes,
            "retention_days": self.retention_days,
            "bytes_per_record_est": bytes_per_rec,
            "days_stored": days_count,
            "oldest_searchable_ts_ms": oldest_ms,
            "newest_searchable_ts_ms": newest_ms,
            "coverage_gaps": gaps,
            "sources": sources,
        }
