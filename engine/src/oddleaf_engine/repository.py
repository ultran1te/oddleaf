"""Zero-Ops Embedded SQLite WAL State Repository for Oddleaf v0.7.0.

Persists control-plane DX state with Python stdlib `sqlite3` (zero external DB container):
- `triggers`: Declarative event-based `WHEN -> THEN` triggers
- `connectors`: Signed outbound webhook/Slack/PagerDuty/NDJSON connectors (write-only secrets!)
- `policy_overrides`: Behavioral ABAC rules, CIDRs, staff roles, and console RBAC matrix
- `feedback_records`: Alert triage feedback with Undo support
- `audit_log`: Append-only tamper-evident SHA-256 hash chain (`verify_chain()`)

Uses WAL mode (`synchronous=NORMAL`, `busy_timeout=5000`, `BEGIN IMMEDIATE` writes).
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from oddleaf_engine.identity_trust import hash_collector_token, verify_collector_token
from oddleaf_engine.schemas import SHARED_REASON_CODES

GENESIS_HASH: str = "0" * 64

# Bounded cardinality status set for durable `identity_coverage_buckets` (ZERO PII!)
ALLOWED_COVERAGE_BUCKET_STATUSES: frozenset[str] = frozenset(
    {
        "authenticated",
        "token_valid_unconfirmed",
        "unverified",
        "traffic_only",
        "disabled",
        "expired",
        "conflict",
        "denied",
        "public_route",
        "role_present",
        "role_missing",
        "role_empty",
        "tenant_ready",
        "tenant_held_back",
    }
)


class RevisionConflictError(ValueError):
    """Raised when optimistic concurrency `if_revision` does not match current source revision."""

    def __init__(self, message: str, *, current_revision: int, current_config: dict[str, Any]) -> None:
        super().__init__(message)
        self.current_revision = current_revision
        self.current_config = current_config


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_audit_hash(
    *,
    seq: int,
    ts_ms: int,
    operator: str,
    operator_role: str,
    action: str,
    resource: str,
    diff_json: str,
    prev_hash: str,
) -> str:
    payload = _canonical_json(
        {
            "seq": seq,
            "ts_ms": ts_ms,
            "operator": operator,
            "operator_role": operator_role,
            "action": action,
            "resource": resource,
            "diff_json": diff_json,
            "prev_hash": prev_hash,
        }
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _secret_hint(secret: str | None) -> str:
    if not secret:
        return ""
    if len(secret) <= 6:
        return "••••"
    return f"{secret[:3]}••••{secret[-2:]}"


def resolve_default_db_path() -> str:
    """Resolve SQLite path from env (`ODDLEAF_DB_PATH`) or safe default."""
    for env_key in ("ODDLEAF_DB_PATH", "ODDLEAF_STATE_DB"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    # Avoid leaking local files during pytest runs unless explicitly configured
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return ":memory:"
    data_dir = os.environ.get("ODDLEAF_DATA_DIR", "").strip()
    if data_dir:
        return str(Path(data_dir) / "oddleaf.db")
    return str(Path.home() / ".local" / "share" / "oddleaf" / "state.db")


class StateRepository:
    """Thread-safe embedded SQLite WAL repository for Oddleaf v0.7.0 DX state."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path: str = str(db_path) if db_path is not None else resolve_default_db_path()
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            isolation_level=None,  # Explicit BEGIN IMMEDIATE transactions
        )
        self._conn.row_factory = sqlite3.Row
        self._configure_pragmas()
        self._init_schema()

    def _configure_pragmas(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            if self.db_path != ":memory:":
                cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS triggers (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    when_json TEXT NOT NULL,
                    connector_ids_json TEXT NOT NULL,
                    action_hint TEXT NOT NULL DEFAULT 'notify',
                    description TEXT NOT NULL DEFAULT '',
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS connectors (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    url TEXT NOT NULL,
                    hmac_secret TEXT NOT NULL DEFAULT '',
                    headers_json TEXT NOT NULL DEFAULT '{}',
                    authorized_tenants_json TEXT NOT NULL DEFAULT '[]',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    timeout_ms INTEGER NOT NULL DEFAULT 2500,
                    delivery_ok INTEGER NOT NULL DEFAULT 0,
                    delivery_err INTEGER NOT NULL DEFAULT 0,
                    last_status_code INTEGER,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_overrides (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS feedback_records (
                    id TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL DEFAULT '',
                    service TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    actor_user TEXT NOT NULL DEFAULT 'local-admin',
                    previous_state_json TEXT NOT NULL DEFAULT '{}',
                    undone INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    operator TEXT NOT NULL,
                    operator_role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    diff_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS delivery_history (
                    id TEXT PRIMARY KEY,
                    ts_ms INTEGER NOT NULL,
                    trigger_id TEXT NOT NULL DEFAULT '',
                    trigger_name TEXT NOT NULL DEFAULT '',
                    connector_id TEXT NOT NULL DEFAULT '',
                    connector_name TEXT NOT NULL DEFAULT '',
                    alert_id TEXT NOT NULL DEFAULT '',
                    tenant_org_hash TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    http_status INTEGER,
                    latency_ms REAL NOT NULL DEFAULT 0.0,
                    delivery_id TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_delivery_history_ts
                    ON delivery_history (ts_ms DESC);

                CREATE TABLE IF NOT EXISTS identity_sources (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    services_json TEXT NOT NULL DEFAULT '[]',
                    trust_domain TEXT NOT NULL DEFAULT 'default',
                    mode TEXT NOT NULL DEFAULT 'observe',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    managed_by TEXT NOT NULL DEFAULT 'console',
                    active_revision INTEGER NOT NULL DEFAULT 1,
                    config_json TEXT NOT NULL DEFAULT '{}',
                    last_test_json TEXT,
                    disabled_at_ms INTEGER,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS identity_source_revisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL DEFAULT '',
                    mode TEXT NOT NULL DEFAULT 'observe',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    config_json TEXT NOT NULL DEFAULT '{}',
                    diff_json TEXT NOT NULL DEFAULT '{}',
                    created_at_ms INTEGER NOT NULL,
                    UNIQUE (source_id, revision)
                );
                CREATE INDEX IF NOT EXISTS idx_id_src_rev_source
                    ON identity_source_revisions (source_id, revision DESC);

                CREATE TABLE IF NOT EXISTS identity_collectors (
                    collector_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    token_hint TEXT NOT NULL DEFAULT '',
                    peer_identity TEXT NOT NULL DEFAULT '',
                    allowed_source_ids_json TEXT NOT NULL DEFAULT '[]',
                    allowed_services_json TEXT NOT NULL DEFAULT '[]',
                    allowed_trust_domains_json TEXT NOT NULL DEFAULT '["default"]',
                    reported_revisions_json TEXT NOT NULL DEFAULT '{}',
                    last_seen_ms INTEGER,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS identity_coverage_buckets (
                    bucket_ts_ms INTEGER NOT NULL,
                    service TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (bucket_ts_ms, service, source_id, status, reason_code)
                );
                CREATE INDEX IF NOT EXISTS idx_id_cov_bucket_ts
                    ON identity_coverage_buckets (bucket_ts_ms DESC, service, source_id);

                CREATE TABLE IF NOT EXISTS identity_service_buckets (
                    bucket_ts_ms INTEGER NOT NULL,
                    service TEXT NOT NULL,
                    total_events INTEGER NOT NULL DEFAULT 0,
                    eligible_auth_events INTEGER NOT NULL DEFAULT 0,
                    public_events INTEGER NOT NULL DEFAULT 0,
                    denied_events INTEGER NOT NULL DEFAULT 0,
                    auth_confirmed_events INTEGER NOT NULL DEFAULT 0,
                    token_presented_events INTEGER NOT NULL DEFAULT 0,
                    token_valid_events INTEGER NOT NULL DEFAULT 0,
                    token_expired_events INTEGER NOT NULL DEFAULT 0,
                    token_wrong_audience_events INTEGER NOT NULL DEFAULT 0,
                    token_unsupported_events INTEGER NOT NULL DEFAULT 0,
                    token_unavailable_events INTEGER NOT NULL DEFAULT 0,
                    role_present_events INTEGER NOT NULL DEFAULT 0,
                    support_role_events INTEGER NOT NULL DEFAULT 0,
                    expected_support_denominator INTEGER NOT NULL DEFAULT 0,
                    tenant_routing_required INTEGER NOT NULL DEFAULT 0,
                    tenant_routing_ready INTEGER NOT NULL DEFAULT 0,
                    tenant_routing_held_back INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (bucket_ts_ms, service)
                );
                CREATE INDEX IF NOT EXISTS idx_id_svc_bucket_ts
                    ON identity_service_buckets (bucket_ts_ms DESC, service);
                """
            )
            # Additive forward-compatible migration for pre-existing connectors tables
            conn_cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(connectors)").fetchall()
            }
            if "authorized_tenants_json" not in conn_cols:
                self._conn.execute(
                    "ALTER TABLE connectors ADD COLUMN authorized_tenants_json TEXT NOT NULL DEFAULT '[]';"
                )

    def health_check(self) -> bool:
        try:
            with self._lock:
                row = self._conn.execute("SELECT 1").fetchone()
                return row is not None and int(row[0]) == 1
        except Exception:
            return False

    def close(self) -> None:
        with self._lock:
            try:
                if self.db_path != ":memory:":
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except Exception:
                pass
            self._conn.close()

    def reset_runtime_data(self, *, clear_config: bool = False) -> None:
        """Clear runtime feedback records (and optionally all config tables)."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute("DELETE FROM feedback_records;")
                self._conn.execute("DELETE FROM delivery_history;")
                self._conn.execute("DELETE FROM identity_coverage_buckets;")
                self._conn.execute("DELETE FROM identity_service_buckets;")
                if clear_config:
                    self._conn.execute("DELETE FROM triggers;")
                    self._conn.execute("DELETE FROM connectors;")
                    self._conn.execute("DELETE FROM policy_overrides;")
                    self._conn.execute("DELETE FROM identity_sources;")
                    self._conn.execute("DELETE FROM identity_source_revisions;")
                    self._conn.execute("DELETE FROM identity_collectors;")
                    self._conn.execute("DELETE FROM audit_log;")
                    self._conn.execute("DELETE FROM sqlite_sequence WHERE name='audit_log';")
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    # ------------------------------------------------------------------
    # Triggers CRUD
    # ------------------------------------------------------------------
    def _row_to_trigger(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "enabled": bool(row["enabled"]),
            "when": json.loads(row["when_json"]),
            "connector_ids": json.loads(row["connector_ids_json"]),
            "action_hint": row["action_hint"],
            "description": row["description"],
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }

    def list_triggers(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM triggers ORDER BY created_at_ms DESC, id ASC"
            ).fetchall()
            return [self._row_to_trigger(r) for r in rows]

    def get_trigger(self, trigger_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM triggers WHERE id = ?", (trigger_id,)
            ).fetchone()
            return self._row_to_trigger(row) if row is not None else None

    def upsert_trigger(self, data: dict[str, Any], trigger_id: str | None = None) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        tid = trigger_id or str(data.get("id") or f"trg_{uuid.uuid4().hex[:10]}")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = self._conn.execute(
                    "SELECT created_at_ms FROM triggers WHERE id = ?", (tid,)
                ).fetchone()
                created_ms = int(existing["created_at_ms"]) if existing is not None else now_ms
                self._conn.execute(
                    """
                    INSERT INTO triggers (
                        id, name, enabled, when_json, connector_ids_json,
                        action_hint, description, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,
                        enabled=excluded.enabled,
                        when_json=excluded.when_json,
                        connector_ids_json=excluded.connector_ids_json,
                        action_hint=excluded.action_hint,
                        description=excluded.description,
                        updated_at_ms=excluded.updated_at_ms
                    """,
                    (
                        tid,
                        str(data.get("name") or tid),
                        1 if data.get("enabled", True) else 0,
                        _canonical_json(data.get("when") or {}),
                        _canonical_json(list(data.get("connector_ids") or [])),
                        str(data.get("action_hint") or "notify"),
                        str(data.get("description") or ""),
                        created_ms,
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        res = self.get_trigger(tid)
        assert res is not None
        return res

    def delete_trigger(self, trigger_id: str) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = self._conn.execute("DELETE FROM triggers WHERE id = ?", (trigger_id,))
                deleted = cur.rowcount > 0
                self._conn.execute("COMMIT;")
                return deleted
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    # ------------------------------------------------------------------
    # Connectors CRUD (write-only HMAC secret!)
    # ------------------------------------------------------------------
    def _row_to_connector(self, row: sqlite3.Row, *, include_secret: bool = False) -> dict[str, Any]:
        raw_secret = str(row["hmac_secret"] or "")
        raw_auth_tenants = (
            row["authorized_tenants_json"] if "authorized_tenants_json" in row.keys() else "[]"
        )
        out: dict[str, Any] = {
            "id": row["id"],
            "name": row["name"],
            "kind": row["kind"],
            "url": row["url"],
            "has_secret": bool(raw_secret),
            "secret_hint": _secret_hint(raw_secret),
            "headers": json.loads(row["headers_json"]),
            "authorized_tenants": json.loads(raw_auth_tenants or "[]"),
            "enabled": bool(row["enabled"]),
            "timeout_ms": int(row["timeout_ms"]),
            "delivery_ok": int(row["delivery_ok"]),
            "delivery_err": int(row["delivery_err"]),
            "last_status_code": row["last_status_code"],
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }
        if include_secret:
            out["hmac_secret"] = raw_secret
        return out

    def list_connectors(self, *, include_secret: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM connectors ORDER BY created_at_ms DESC, id ASC"
            ).fetchall()
            return [self._row_to_connector(r, include_secret=include_secret) for r in rows]

    def get_connector(
        self, connector_id: str, *, include_secret: bool = False
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM connectors WHERE id = ?", (connector_id,)
            ).fetchone()
            return self._row_to_connector(row, include_secret=include_secret) if row is not None else None

    def upsert_connector(
        self, data: dict[str, Any], connector_id: str | None = None
    ) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        cid = connector_id or str(data.get("id") or f"con_{uuid.uuid4().hex[:10]}")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = self._conn.execute(
                    "SELECT created_at_ms, hmac_secret, authorized_tenants_json FROM connectors WHERE id = ?",
                    (cid,),
                ).fetchone()
                created_ms = int(existing["created_at_ms"]) if existing is not None else now_ms
                # Preserve existing secret on PUT when caller omits hmac_secret
                if "hmac_secret" in data and data["hmac_secret"] is not None:
                    secret = str(data["hmac_secret"])
                elif existing is not None:
                    secret = str(existing["hmac_secret"] or "")
                else:
                    secret = ""
                if "authorized_tenants" in data and data["authorized_tenants"] is not None:
                    auth_tenants = [
                        str(t).strip()
                        for t in (data["authorized_tenants"] or [])
                        if str(t).strip()
                    ]
                elif existing is not None and existing["authorized_tenants_json"]:
                    auth_tenants = json.loads(existing["authorized_tenants_json"])
                else:
                    auth_tenants = []
                self._conn.execute(
                    """
                    INSERT INTO connectors (
                        id, name, kind, url, hmac_secret, headers_json, authorized_tenants_json,
                        enabled, timeout_ms, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,
                        kind=excluded.kind,
                        url=excluded.url,
                        hmac_secret=excluded.hmac_secret,
                        headers_json=excluded.headers_json,
                        authorized_tenants_json=excluded.authorized_tenants_json,
                        enabled=excluded.enabled,
                        timeout_ms=excluded.timeout_ms,
                        updated_at_ms=excluded.updated_at_ms
                    """,
                    (
                        cid,
                        str(data.get("name") or cid),
                        str(data.get("kind") or "webhook"),
                        str(data.get("url") or ""),
                        secret,
                        _canonical_json(dict(data.get("headers") or {})),
                        _canonical_json(sorted(set(auth_tenants))),
                        1 if data.get("enabled", True) else 0,
                        int(data.get("timeout_ms") or 2500),
                        created_ms,
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        res = self.get_connector(cid, include_secret=False)
        assert res is not None
        return res

    def delete_connector(self, connector_id: str) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = self._conn.execute("DELETE FROM connectors WHERE id = ?", (connector_id,))
                deleted = cur.rowcount > 0
                self._conn.execute("COMMIT;")
                return deleted
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def record_connector_delivery(
        self, connector_id: str, *, ok: bool, status_code: int | None
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                col = "delivery_ok" if ok else "delivery_err"
                self._conn.execute(
                    f"UPDATE connectors SET {col} = {col} + 1, last_status_code = ? WHERE id = ?",
                    (status_code, connector_id),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    # ------------------------------------------------------------------
    # Policy & RBAC/ABAC Overrides
    # ------------------------------------------------------------------
    def get_policy_overrides(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value_json FROM policy_overrides").fetchall()
            return {str(r["key"]): json.loads(r["value_json"]) for r in rows}

    def set_policy_overrides(self, updates: dict[str, Any]) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                for k, v in updates.items():
                    self._conn.execute(
                        """
                        INSERT INTO policy_overrides (key, value_json, updated_at_ms)
                        VALUES (?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value_json=excluded.value_json,
                            updated_at_ms=excluded.updated_at_ms
                        """,
                        (str(k), _canonical_json(v), now_ms),
                    )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        return self.get_policy_overrides()

    # ------------------------------------------------------------------
    # Feedback Records (with Undo)
    # ------------------------------------------------------------------
    def _row_to_feedback(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "alert_id": row["alert_id"],
            "service": row["service"],
            "actor_id": row["actor_id"],
            "verdict": row["verdict"],
            "note": row["note"],
            "actor_user": row["actor_user"],
            "previous_state": json.loads(row["previous_state_json"]),
            "undone": bool(row["undone"]),
            "created_at_ms": int(row["created_at_ms"]),
        }

    def create_feedback(
        self,
        *,
        alert_id: str,
        service: str,
        actor_id: str,
        verdict: str,
        note: str,
        actor_user: str,
        previous_state: dict[str, Any],
    ) -> dict[str, Any]:
        fid = f"fb_{uuid.uuid4().hex[:12]}"
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO feedback_records (
                        id, alert_id, service, actor_id, verdict, note,
                        actor_user, previous_state_json, undone, created_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        fid,
                        alert_id,
                        service,
                        actor_id,
                        verdict,
                        note,
                        actor_user,
                        _canonical_json(previous_state),
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        rec = self.get_feedback(fid)
        assert rec is not None
        return rec

    def get_feedback(self, feedback_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM feedback_records WHERE id = ?", (feedback_id,)
            ).fetchone()
            return self._row_to_feedback(row) if row is not None else None

    def mark_feedback_undone(self, feedback_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = self._conn.execute(
                    "UPDATE feedback_records SET undone = 1 WHERE id = ? AND undone = 0",
                    (feedback_id,),
                )
                changed = cur.rowcount > 0
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        return self.get_feedback(feedback_id) if changed else None

    def reviewed_alert_ids(self) -> set[str]:
        """Return set of alert_ids that have at least one active (non-undone) feedback verdict."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT alert_id FROM feedback_records WHERE undone = 0 AND alert_id != ''"
            ).fetchall()
            return {str(r["alert_id"]) for r in rows}

    def latest_verdicts_by_alert(self, alert_ids: list[str] | None = None) -> dict[str, dict[str, Any]]:
        """Return latest active (non-undone) feedback verdict info keyed by alert_id."""
        with self._lock:
            if alert_ids is not None:
                ids = [aid for aid in alert_ids if aid]
                if not ids:
                    return {}
                placeholders = ",".join("?" for _ in ids)
                rows = self._conn.execute(
                    f"SELECT * FROM feedback_records WHERE undone = 0 AND alert_id IN ({placeholders}) "
                    "ORDER BY created_at_ms DESC, id DESC",
                    tuple(ids),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM feedback_records WHERE undone = 0 AND alert_id != '' "
                    "ORDER BY created_at_ms DESC, id DESC"
                ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            aid = str(r["alert_id"])
            if aid not in out:
                out[aid] = {
                    "feedback_id": r["id"],
                    "verdict": r["verdict"],
                    "note": r["note"],
                    "actor_user": r["actor_user"],
                    "created_at_ms": int(r["created_at_ms"]),
                }
        return out

    # ------------------------------------------------------------------
    # Outbound Delivery History
    # ------------------------------------------------------------------
    def _row_to_delivery(self, row: sqlite3.Row) -> dict[str, Any]:
        status = str(row["status"])
        trigger_id = str(row["trigger_id"])
        return {
            "id": row["id"],
            "ts_ms": int(row["ts_ms"]),
            "trigger_id": trigger_id,
            "trigger_name": row["trigger_name"],
            "connector_id": row["connector_id"],
            "connector_name": row["connector_name"],
            "alert_id": row["alert_id"],
            "tenant_org_hash": row["tenant_org_hash"],
            "status": status,
            "is_test": bool(trigger_id == "test_ping" or status.startswith("test_")),
            "http_status": row["http_status"],
            "latency_ms": float(row["latency_ms"]),
            "delivery_id": row["delivery_id"],
            "error": row["error"],
        }

    def record_delivery(
        self,
        *,
        trigger_id: str = "",
        trigger_name: str = "",
        connector_id: str = "",
        connector_name: str = "",
        alert_id: str = "",
        tenant_org_hash: str = "",
        status: str = "accepted",
        http_status: int | None = None,
        latency_ms: float = 0.0,
        delivery_id: str = "",
        error: str | None = None,
    ) -> dict[str, Any]:
        rec_id = f"dlr_{uuid.uuid4().hex[:12]}"
        ts_ms = int(time.time() * 1000)
        err_str = str(error or "")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO delivery_history (
                        id, ts_ms, trigger_id, trigger_name, connector_id, connector_name,
                        alert_id, tenant_org_hash, status, http_status, latency_ms,
                        delivery_id, error
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec_id,
                        ts_ms,
                        trigger_id,
                        trigger_name,
                        connector_id,
                        connector_name,
                        alert_id,
                        tenant_org_hash,
                        status,
                        http_status,
                        round(float(latency_ms), 2),
                        delivery_id,
                        err_str,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        return {
            "id": rec_id,
            "ts_ms": ts_ms,
            "trigger_id": trigger_id,
            "trigger_name": trigger_name,
            "connector_id": connector_id,
            "connector_name": connector_name,
            "alert_id": alert_id,
            "tenant_org_hash": tenant_org_hash,
            "status": status,
            "is_test": bool(trigger_id == "test_ping" or status.startswith("test_")),
            "http_status": http_status,
            "latency_ms": round(float(latency_ms), 2),
            "delivery_id": delivery_id,
            "error": err_str,
        }

    def list_deliveries_for_alert(self, alert_id: str) -> list[dict[str, Any]]:
        if not alert_id:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM delivery_history WHERE alert_id = ? ORDER BY ts_ms DESC, id DESC",
                (alert_id,),
            ).fetchall()
            return [self._row_to_delivery(r) for r in rows]

    def delivery_summaries_by_alert(self, alert_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Return compact delivery receipt summary keyed by alert_id."""
        ids = [aid for aid in alert_ids if aid]
        if not ids:
            return {}
        placeholders = ",".join("?" for _ in ids)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM delivery_history WHERE alert_id IN ({placeholders}) "
                "ORDER BY ts_ms DESC, id DESC",
                tuple(ids),
            ).fetchall()
        grouped: dict[str, list[sqlite3.Row]] = {}
        for r in rows:
            grouped.setdefault(str(r["alert_id"]), []).append(r)

        out: dict[str, dict[str, Any]] = {}
        for aid in ids:
            items = grouped.get(aid) or []
            if not items:
                out[aid] = {
                    "status": "unmatched",
                    "http_status": None,
                    "connector_name": None,
                    "ts_ms": None,
                    "count": 0,
                }
                continue
            # Prefer accepted receipt if any succeeded, else latest failed
            accepted = next(
                (r for r in items if str(r["status"]) in ("accepted", "test_accepted")), None
            )
            chosen = accepted or items[0]
            norm_status = (
                "accepted"
                if str(chosen["status"]) in ("accepted", "test_accepted")
                else "failed"
            )
            out[aid] = {
                "status": norm_status,
                "http_status": chosen["http_status"],
                "connector_name": chosen["connector_name"] or None,
                "ts_ms": int(chosen["ts_ms"]),
                "count": len(items),
            }
        return out

    def list_deliveries(
        self,
        *,
        limit: int = 100,
        connector_id: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if connector_id:
            clauses.append("connector_id = ?")
            params.append(connector_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM delivery_history {where_sql} ORDER BY ts_ms DESC, id DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
            acc_row = self._conn.execute(
                f"SELECT COUNT(*) FROM delivery_history {where_sql}"
                + (" AND " if clauses else " WHERE ")
                + "status IN ('accepted', 'test_accepted')",
                tuple(params),
            ).fetchone()
            fail_row = self._conn.execute(
                f"SELECT COUNT(*) FROM delivery_history {where_sql}"
                + (" AND " if clauses else " WHERE ")
                + "status IN ('failed', 'test_failed')",
                tuple(params),
            ).fetchone()
            items = [self._row_to_delivery(r) for r in rows]
            return {
                "deliveries": items,
                "count": len(items),
                "accepted_count": int(acc_row[0]) if acc_row else 0,
                "failed_count": int(fail_row[0]) if fail_row else 0,
            }

    def delivery_summary(self) -> dict[str, Any]:
        """Return latest accepted timestamp and latest status per connector_id."""
        with self._lock:
            last_acc_row = self._conn.execute(
                "SELECT MAX(ts_ms) FROM delivery_history WHERE status IN ('accepted', 'test_accepted')"
            ).fetchone()
            last_accepted_ms = (
                int(last_acc_row[0])
                if last_acc_row is not None and last_acc_row[0] is not None
                else None
            )
            latest_rows = self._conn.execute(
                """
                SELECT d.connector_id, d.status, d.ts_ms
                FROM delivery_history d
                INNER JOIN (
                    SELECT connector_id, MAX(ts_ms) AS max_ts
                    FROM delivery_history
                    WHERE connector_id != ''
                    GROUP BY connector_id
                ) m ON d.connector_id = m.connector_id AND d.ts_ms = m.max_ts
                """
            ).fetchall()
            latest_by_connector = {str(r["connector_id"]): str(r["status"]) for r in latest_rows}
            return {
                "last_accepted_ms": last_accepted_ms,
                "latest_by_connector": latest_by_connector,
            }

    # ------------------------------------------------------------------
    # Tamper-Evident SHA-256 Chained Audit Ledger
    # ------------------------------------------------------------------
    def append_audit(
        self,
        *,
        operator: str,
        operator_role: str,
        action: str,
        resource: str,
        diff: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts_ms = int(time.time() * 1000)
        diff_json = _canonical_json(diff or {})
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                prev_row = self._conn.execute(
                    "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(prev_row["entry_hash"]) if prev_row is not None else GENESIS_HASH
                next_seq = (int(prev_row["seq"]) + 1) if prev_row is not None else 1
                entry_hash = _compute_audit_hash(
                    seq=next_seq,
                    ts_ms=ts_ms,
                    operator=operator,
                    operator_role=operator_role,
                    action=action,
                    resource=resource,
                    diff_json=diff_json,
                    prev_hash=prev_hash,
                )
                self._conn.execute(
                    """
                    INSERT INTO audit_log (
                        seq, ts_ms, operator, operator_role, action,
                        resource, diff_json, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_seq,
                        ts_ms,
                        operator,
                        operator_role,
                        action,
                        resource,
                        diff_json,
                        prev_hash,
                        entry_hash,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        return {
            "seq": next_seq,
            "ts_ms": ts_ms,
            "operator": operator,
            "operator_role": operator_role,
            "action": action,
            "resource": resource,
            "diff": diff or {},
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def list_audit(self, *, limit: int = 200, action: str | None = None) -> tuple[list[dict[str, Any]], str]:
        with self._lock:
            head_row = self._conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            head_hash = str(head_row["entry_hash"]) if head_row is not None else GENESIS_HASH
            if action:
                rows = self._conn.execute(
                    "SELECT * FROM audit_log WHERE action = ? ORDER BY seq DESC LIMIT ?",
                    (action, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            entries = [
                {
                    "seq": int(r["seq"]),
                    "ts_ms": int(r["ts_ms"]),
                    "operator": r["operator"],
                    "operator_role": r["operator_role"],
                    "action": r["action"],
                    "resource": r["resource"],
                    "diff": json.loads(r["diff_json"]),
                    "prev_hash": r["prev_hash"],
                    "entry_hash": r["entry_hash"],
                }
                for r in rows
            ]
            return entries, head_hash

    def verify_chain(self) -> dict[str, Any]:
        """Replay the entire audit ledger from seq=1 and verify SHA-256 hash-chain integrity."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY seq ASC"
            ).fetchall()
        expected_prev = GENESIS_HASH
        expected_seq = 1
        head_hash = GENESIS_HASH
        for r in rows:
            seq = int(r["seq"])
            if seq != expected_seq or str(r["prev_hash"]) != expected_prev:
                return {
                    "valid": False,
                    "count": len(rows),
                    "broken_seq": seq,
                    "head_hash": head_hash,
                }
            recomputed = _compute_audit_hash(
                seq=seq,
                ts_ms=int(r["ts_ms"]),
                operator=str(r["operator"]),
                operator_role=str(r["operator_role"]),
                action=str(r["action"]),
                resource=str(r["resource"]),
                diff_json=str(r["diff_json"]),
                prev_hash=expected_prev,
            )
            if recomputed != str(r["entry_hash"]):
                return {
                    "valid": False,
                    "count": len(rows),
                    "broken_seq": seq,
                    "head_hash": head_hash,
                }
            expected_prev = recomputed
            head_hash = recomputed
            expected_seq += 1
        return {
            "valid": True,
            "count": len(rows),
            "broken_seq": None,
            "head_hash": head_hash,
        }

    # ------------------------------------------------------------------
    # Identity Sources & Monotonic Revisions (Oddleaf Identity v1)
    # ------------------------------------------------------------------
    def _row_to_identity_source(self, row: sqlite3.Row) -> dict[str, Any]:
        cfg = json.loads(row["config_json"] or "{}")
        last_test = json.loads(row["last_test_json"]) if row["last_test_json"] else None
        return {
            "id": row["id"],
            "name": row["name"],
            "source_kind": row["source_kind"],
            "services": json.loads(row["services_json"] or "[]"),
            "trust_domain": row["trust_domain"],
            "mode": row["mode"],
            "enabled": bool(row["enabled"]),
            "managed_by": row["managed_by"],
            "active_revision": int(row["active_revision"]),
            "config": cfg,
            "last_test": last_test,
            "disabled_at_ms": int(row["disabled_at_ms"]) if row["disabled_at_ms"] is not None else None,
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }

    def list_identity_sources(self, *, service: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM identity_sources ORDER BY created_at_ms DESC, id ASC"
            ).fetchall()
            items = [self._row_to_identity_source(r) for r in rows]
        if service:
            items = [
                it
                for it in items
                if service in it["services"] or "*" in it["services"]
            ]
        return items

    def get_identity_source(self, source_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM identity_sources WHERE id = ?", (source_id,)
            ).fetchone()
            return self._row_to_identity_source(row) if row is not None else None

    def is_identity_source_disabled(self, source_id: str) -> bool:
        if not source_id:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT enabled, mode, disabled_at_ms FROM identity_sources WHERE id = ?",
                (source_id,),
            ).fetchone()
            if row is None:
                return False
            return (
                not bool(row["enabled"])
                or str(row["mode"]) == "disabled"
                or row["disabled_at_ms"] is not None
            )

    def create_or_update_identity_source(
        self,
        data: dict[str, Any],
        *,
        source_id: str | None = None,
        actor: str = "local-admin",
        if_revision: int | None = None,
        idempotency_key: str | None = None,
        action: str = "upsert",
    ) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        sid = (source_id or str(data.get("id") or data.get("name") or "")).strip() or f"src_{uuid.uuid4().hex[:8]}"
        idem = (idempotency_key or "").strip()

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                if idem:
                    prev_idem = self._conn.execute(
                        "SELECT revision FROM identity_source_revisions WHERE source_id = ? AND idempotency_key = ?",
                        (sid, idem),
                    ).fetchone()
                    if prev_idem is not None:
                        self._conn.execute("COMMIT;")
                        existing_src = self.get_identity_source(sid)
                        assert existing_src is not None
                        return {**existing_src, "idempotent_replay": True}

                existing = self._conn.execute(
                    "SELECT * FROM identity_sources WHERE id = ?", (sid,)
                ).fetchone()

                if existing is not None:
                    cur_rev = int(existing["active_revision"])
                    cur_cfg = json.loads(existing["config_json"] or "{}")
                    if if_revision is not None and int(if_revision) != cur_rev:
                        self._conn.execute("ROLLBACK;")
                        raise RevisionConflictError(
                            f"Revision conflict for source '{sid}': expected {if_revision}, current is {cur_rev}.",
                            current_revision=cur_rev,
                            current_config=cur_cfg,
                        )
                    new_rev = cur_rev + 1
                    created_ms = int(existing["created_at_ms"])
                    name = str(data.get("name") or existing["name"])
                    source_kind = str(data.get("source_kind") or existing["source_kind"])
                    services = (
                        [str(s).strip() for s in data["services"] if str(s).strip()]
                        if "services" in data and data["services"] is not None
                        else json.loads(existing["services_json"] or "[]")
                    )
                    trust_domain = str(data.get("trust_domain") or existing["trust_domain"] or "default")
                    mode = str(data.get("mode") or existing["mode"] or "observe")
                    enabled = bool(data["enabled"]) if "enabled" in data and data["enabled"] is not None else bool(existing["enabled"])
                    managed_by = str(data.get("managed_by") or existing["managed_by"] or "console")
                    cfg = dict(data["config"]) if isinstance(data.get("config"), dict) else cur_cfg
                    disabled_at_ms = None if (enabled and mode != "disabled") else (existing["disabled_at_ms"] or now_ms)
                    diff_obj = {"before_revision": cur_rev, "before": cur_cfg, "after": cfg, "mode": mode, "enabled": enabled}
                    rev_action = action if action != "upsert" else "apply"
                else:
                    if if_revision is not None and int(if_revision) != 0:
                        self._conn.execute("ROLLBACK;")
                        raise RevisionConflictError(
                            f"Source '{sid}' does not exist (expected revision {if_revision}).",
                            current_revision=0,
                            current_config={},
                        )
                    new_rev = 1
                    created_ms = now_ms
                    name = str(data.get("name") or sid)
                    source_kind = str(data.get("source_kind") or "oidc_jwt")
                    services = [str(s).strip() for s in (data.get("services") or []) if str(s).strip()]
                    trust_domain = str(data.get("trust_domain") or "default").strip() or "default"
                    mode = str(data.get("mode") or "observe").strip().lower()
                    if mode not in ("observe", "active", "disabled"):
                        mode = "observe"
                    enabled = bool(data.get("enabled", True)) and mode != "disabled"
                    managed_by = str(data.get("managed_by") or "console")
                    cfg = dict(data.get("config") or {})
                    disabled_at_ms = None if enabled else now_ms
                    diff_obj = {"before_revision": 0, "after": cfg, "mode": mode, "enabled": enabled}
                    rev_action = "create"

                self._conn.execute(
                    """
                    INSERT INTO identity_sources (
                        id, name, source_kind, services_json, trust_domain, mode, enabled,
                        managed_by, active_revision, config_json, disabled_at_ms, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,
                        source_kind=excluded.source_kind,
                        services_json=excluded.services_json,
                        trust_domain=excluded.trust_domain,
                        mode=excluded.mode,
                        enabled=excluded.enabled,
                        managed_by=excluded.managed_by,
                        active_revision=excluded.active_revision,
                        config_json=excluded.config_json,
                        disabled_at_ms=excluded.disabled_at_ms,
                        updated_at_ms=excluded.updated_at_ms
                    """,
                    (
                        sid,
                        name,
                        source_kind,
                        _canonical_json(services),
                        trust_domain,
                        mode,
                        1 if enabled else 0,
                        managed_by,
                        new_rev,
                        _canonical_json(cfg),
                        disabled_at_ms,
                        created_ms,
                        now_ms,
                    ),
                )
                self._conn.execute(
                    """
                    INSERT INTO identity_source_revisions (
                        source_id, revision, action, actor, idempotency_key,
                        mode, enabled, config_json, diff_json, created_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sid,
                        new_rev,
                        rev_action,
                        actor,
                        idem,
                        mode,
                        1 if enabled else 0,
                        _canonical_json(cfg),
                        _canonical_json(diff_obj),
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                try:
                    self._conn.execute("ROLLBACK;")
                except Exception:
                    pass
                raise
        res = self.get_identity_source(sid)
        assert res is not None
        return res

    def disable_identity_source(
        self,
        source_id: str,
        *,
        actor: str = "local-admin",
        reason: str = "",
    ) -> dict[str, Any] | None:
        existing = self.get_identity_source(source_id)
        if existing is None:
            return None
        return self.create_or_update_identity_source(
            {
                "mode": "disabled",
                "enabled": False,
                "config": {**existing["config"], "disable_reason": reason} if reason else existing["config"],
            },
            source_id=source_id,
            actor=actor,
            action="disable",
        )

    def rollback_identity_source(
        self,
        source_id: str,
        *,
        target_revision: int,
        if_revision: int,
        actor: str = "local-admin",
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            target_row = self._conn.execute(
                "SELECT * FROM identity_source_revisions WHERE source_id = ? AND revision = ?",
                (source_id, int(target_revision)),
            ).fetchone()
        if target_row is None:
            raise KeyError(f"Revision {target_revision} not found for source '{source_id}'.")
        target_cfg = json.loads(target_row["config_json"] or "{}")
        return self.create_or_update_identity_source(
            {
                "mode": str(target_row["mode"]),
                "enabled": bool(target_row["enabled"]),
                "config": target_cfg,
            },
            source_id=source_id,
            actor=actor,
            if_revision=if_revision,
            idempotency_key=idempotency_key,
            action=f"rollback_to_{int(target_revision)}",
        )

    def delete_identity_source(self, source_id: str) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = self._conn.execute("DELETE FROM identity_sources WHERE id = ?", (source_id,))
                deleted = cur.rowcount > 0
                self._conn.execute("COMMIT;")
                return deleted
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def record_identity_source_test(self, source_id: str, test_result: dict[str, Any]) -> None:
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    "UPDATE identity_sources SET last_test_json = ?, updated_at_ms = ? WHERE id = ?",
                    (_canonical_json(test_result), now_ms, source_id),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def list_identity_source_revisions(self, source_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM identity_source_revisions WHERE source_id = ? ORDER BY revision DESC LIMIT ?",
                (source_id, limit),
            ).fetchall()
        return [
            {
                "source_id": r["source_id"],
                "revision": int(r["revision"]),
                "action": r["action"],
                "actor": r["actor"],
                "mode": r["mode"],
                "enabled": bool(r["enabled"]),
                "config": json.loads(r["config_json"] or "{}"),
                "diff": json.loads(r["diff_json"] or "{}"),
                "created_at_ms": int(r["created_at_ms"]),
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Authenticated Identity Collectors
    # ------------------------------------------------------------------
    def _row_to_collector(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "collector_id": row["collector_id"],
            "name": row["name"],
            "token_hint": row["token_hint"],
            "peer_identity": row["peer_identity"],
            "allowed_source_ids": json.loads(row["allowed_source_ids_json"] or "[]"),
            "allowed_services": json.loads(row["allowed_services_json"] or "[]"),
            "allowed_trust_domains": json.loads(row["allowed_trust_domains_json"] or '["default"]'),
            "reported_revisions": json.loads(row["reported_revisions_json"] or "{}"),
            "last_seen_ms": int(row["last_seen_ms"]) if row["last_seen_ms"] is not None else None,
            "enabled": bool(row["enabled"]),
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }

    def list_identity_collectors(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM identity_collectors ORDER BY created_at_ms DESC, collector_id ASC"
            ).fetchall()
            return [self._row_to_collector(r) for r in rows]

    def get_identity_collector(self, collector_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM identity_collectors WHERE collector_id = ?", (collector_id,)
            ).fetchone()
            return self._row_to_collector(row) if row is not None else None

    def has_collector_credential(self, token: str) -> bool:
        """Check for configured credential reuse without authenticating or updating last_seen."""
        with self._lock:
            return self._conn.execute(
                "SELECT 1 FROM identity_collectors WHERE token_hash = ? LIMIT 1",
                (hash_collector_token(token),),
            ).fetchone() is not None

    def upsert_identity_collector(
        self,
        *,
        collector_id: str,
        name: str = "",
        token: str | None = None,
        peer_identity: str = "",
        allowed_source_ids: list[str] | None = None,
        allowed_services: list[str] | None = None,
        allowed_trust_domains: list[str] | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        now_ms = int(time.time() * 1000)
        cid = collector_id.strip()
        if not cid:
            raise ValueError("collector_id is required.")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = self._conn.execute(
                    "SELECT * FROM identity_collectors WHERE collector_id = ?", (cid,)
                ).fetchone()
                created_ms = int(existing["created_at_ms"]) if existing is not None else now_ms
                if token:
                    t_hash = hash_collector_token(token)
                    t_hint = _secret_hint(token)
                elif existing is not None:
                    t_hash = str(existing["token_hash"])
                    t_hint = str(existing["token_hint"])
                else:
                    raise ValueError("token is required when registering a new collector.")

                srcs = (
                    [str(s).strip() for s in allowed_source_ids if str(s).strip()]
                    if allowed_source_ids is not None
                    else (json.loads(existing["allowed_source_ids_json"]) if existing else [])
                )
                svcs = (
                    [str(s).strip() for s in allowed_services if str(s).strip()]
                    if allowed_services is not None
                    else (json.loads(existing["allowed_services_json"]) if existing else [])
                )
                tds = (
                    [str(s).strip() for s in allowed_trust_domains if str(s).strip()]
                    if allowed_trust_domains is not None
                    else (json.loads(existing["allowed_trust_domains_json"]) if existing else ["default"])
                )
                self._conn.execute(
                    """
                    INSERT INTO identity_collectors (
                        collector_id, name, token_hash, token_hint, peer_identity,
                        allowed_source_ids_json, allowed_services_json, allowed_trust_domains_json,
                        enabled, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(collector_id) DO UPDATE SET
                        name=excluded.name,
                        token_hash=excluded.token_hash,
                        token_hint=excluded.token_hint,
                        peer_identity=excluded.peer_identity,
                        allowed_source_ids_json=excluded.allowed_source_ids_json,
                        allowed_services_json=excluded.allowed_services_json,
                        allowed_trust_domains_json=excluded.allowed_trust_domains_json,
                        enabled=excluded.enabled,
                        updated_at_ms=excluded.updated_at_ms
                    """,
                    (
                        cid,
                        name or cid,
                        t_hash,
                        t_hint,
                        peer_identity,
                        _canonical_json(sorted(set(srcs))),
                        _canonical_json(sorted(set(svcs))),
                        _canonical_json(sorted(set(tds)) or ["default"]),
                        1 if enabled else 0,
                        created_ms,
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        out = self.get_identity_collector(cid)
        assert out is not None
        return out

    def authenticate_identity_collector(
        self,
        collector_id: str,
        token: str,
        *,
        reported_source_id: str | None = None,
        reported_revision: int | None = None,
    ) -> dict[str, Any] | None:
        """Verify collector_id + bearer token in constant time and update last_seen/revision."""
        cid = (collector_id or "").strip()
        tok = (token or "").strip()
        if not cid or not tok:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM identity_collectors WHERE collector_id = ?", (cid,)
            ).fetchone()
            if row is None or not bool(row["enabled"]):
                return None
            if not verify_collector_token(tok, str(row["token_hash"])):
                return None
            now_ms = int(time.time() * 1000)
            rep_revs = json.loads(row["reported_revisions_json"] or "{}")
            if reported_source_id and reported_revision is not None:
                rep_revs[str(reported_source_id)] = int(reported_revision)
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    "UPDATE identity_collectors SET last_seen_ms = ?, reported_revisions_json = ? WHERE collector_id = ?",
                    (now_ms, _canonical_json(rep_revs), cid),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
            rec = self._row_to_collector(row)
            rec["last_seen_ms"] = now_ms
            rec["reported_revisions"] = rep_revs
            return rec

    # ------------------------------------------------------------------
    # Durable Bounded-Cardinality Identity Coverage Buckets (ZERO PII!)
    # ------------------------------------------------------------------
    def record_identity_coverage_event(
        self,
        *,
        timestamp_ms: int,
        service: str,
        source_id: str,
        status: str,
        reason_code: str,
        is_public: bool = False,
        is_denied: bool = False,
        auth_confirmed: bool = False,
        token_presented: bool = False,
        token_valid: bool = False,
        token_expired: bool = False,
        token_wrong_audience: bool = False,
        token_unsupported: bool = False,
        token_unavailable: bool = False,
        role_present: bool = False,
        has_support_role: bool = False,
        in_support_cohort: bool = False,
        tenant_routing_required: bool = False,
        tenant_routing_ready: bool = False,
        tenant_routing_held_back: bool = False,
        bucket_ms: int = 60_000,
    ) -> None:
        """Persist one event's identity coverage into durable bounded-cardinality SQLite buckets."""
        b_ts = (max(0, int(timestamp_ms)) // bucket_ms) * bucket_ms
        svc = (service or "unknown").strip()[:128]
        sid = (source_id or "").strip()[:96]
        st = status if status in ALLOWED_COVERAGE_BUCKET_STATUSES else "unverified"
        rc = reason_code if reason_code in SHARED_REASON_CODES else "none"
        eligible_auth = 0 if is_public else 1

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    """
                    INSERT INTO identity_coverage_buckets (
                        bucket_ts_ms, service, source_id, status, reason_code, event_count
                    ) VALUES (?, ?, ?, ?, ?, 1)
                    ON CONFLICT(bucket_ts_ms, service, source_id, status, reason_code)
                    DO UPDATE SET event_count = event_count + 1
                    """,
                    (b_ts, svc, sid, st, rc),
                )
                self._conn.execute(
                    """
                    INSERT INTO identity_service_buckets (
                        bucket_ts_ms, service, total_events, eligible_auth_events, public_events,
                        denied_events, auth_confirmed_events, token_presented_events,
                        token_valid_events, token_expired_events, token_wrong_audience_events,
                        token_unsupported_events, token_unavailable_events, role_present_events,
                        support_role_events, expected_support_denominator,
                        tenant_routing_required, tenant_routing_ready, tenant_routing_held_back
                    ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(bucket_ts_ms, service) DO UPDATE SET
                        total_events = total_events + 1,
                        eligible_auth_events = eligible_auth_events + excluded.eligible_auth_events,
                        public_events = public_events + excluded.public_events,
                        denied_events = denied_events + excluded.denied_events,
                        auth_confirmed_events = auth_confirmed_events + excluded.auth_confirmed_events,
                        token_presented_events = token_presented_events + excluded.token_presented_events,
                        token_valid_events = token_valid_events + excluded.token_valid_events,
                        token_expired_events = token_expired_events + excluded.token_expired_events,
                        token_wrong_audience_events = token_wrong_audience_events + excluded.token_wrong_audience_events,
                        token_unsupported_events = token_unsupported_events + excluded.token_unsupported_events,
                        token_unavailable_events = token_unavailable_events + excluded.token_unavailable_events,
                        role_present_events = role_present_events + excluded.role_present_events,
                        support_role_events = support_role_events + excluded.support_role_events,
                        expected_support_denominator = expected_support_denominator + excluded.expected_support_denominator,
                        tenant_routing_required = tenant_routing_required + excluded.tenant_routing_required,
                        tenant_routing_ready = tenant_routing_ready + excluded.tenant_routing_ready,
                        tenant_routing_held_back = tenant_routing_held_back + excluded.tenant_routing_held_back
                    """,
                    (
                        b_ts,
                        svc,
                        eligible_auth,
                        1 if is_public else 0,
                        1 if is_denied else 0,
                        1 if auth_confirmed else 0,
                        1 if token_presented else 0,
                        1 if token_valid else 0,
                        1 if token_expired else 0,
                        1 if token_wrong_audience else 0,
                        1 if token_unsupported else 0,
                        1 if token_unavailable else 0,
                        1 if role_present else 0,
                        1 if has_support_role else 0,
                        1 if in_support_cohort else 0,
                        1 if tenant_routing_required else 0,
                        1 if tenant_routing_ready else 0,
                        1 if tenant_routing_held_back else 0,
                    ),
                )
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def query_identity_coverage(
        self,
        *,
        service: str | None = None,
        source_id: str | None = None,
        from_ms: int | None = None,
        until_ms: int | None = None,
    ) -> dict[str, Any]:
        """Aggregate durable deduplicated identity coverage metrics across time buckets."""
        svc_clauses: list[str] = []
        svc_params: list[Any] = []
        if service:
            svc_clauses.append("service = ?")
            svc_params.append(service)
        if from_ms is not None:
            svc_clauses.append("bucket_ts_ms >= ?")
            svc_params.append(int(from_ms))
        if until_ms is not None:
            svc_clauses.append("bucket_ts_ms <= ?")
            svc_params.append(int(until_ms))
        svc_where = f"WHERE {' AND '.join(svc_clauses)}" if svc_clauses else ""

        cov_clauses = list(svc_clauses)
        cov_params = list(svc_params)
        if source_id is not None:
            cov_clauses.append("source_id = ?")
            cov_params.append(source_id)
        cov_where = f"WHERE {' AND '.join(cov_clauses)}" if cov_clauses else ""

        with self._lock:
            svc_rows = self._conn.execute(
                f"SELECT * FROM identity_service_buckets {svc_where} ORDER BY bucket_ts_ms ASC",
                tuple(svc_params),
            ).fetchall()
            cov_rows = self._conn.execute(
                f"SELECT * FROM identity_coverage_buckets {cov_where} ORDER BY bucket_ts_ms ASC",
                tuple(cov_params),
            ).fetchall()

        totals = {
            "total_events": 0,
            "eligible_auth_events": 0,
            "public_events": 0,
            "denied_events": 0,
            "auth_confirmed_events": 0,
            "token_presented_events": 0,
            "token_valid_events": 0,
            "token_expired_events": 0,
            "token_wrong_audience_events": 0,
            "token_unsupported_events": 0,
            "token_unavailable_events": 0,
            "role_present_events": 0,
            "support_role_events": 0,
            "expected_support_denominator": 0,
            "tenant_routing_required": 0,
            "tenant_routing_ready": 0,
            "tenant_routing_held_back": 0,
        }
        last_bucket_ts: int | None = None
        first_bucket_ts: int | None = None
        for r in svc_rows:
            ts = int(r["bucket_ts_ms"])
            first_bucket_ts = ts if first_bucket_ts is None else min(first_bucket_ts, ts)
            last_bucket_ts = ts if last_bucket_ts is None else max(last_bucket_ts, ts)
            for k in totals:
                totals[k] += int(r[k] or 0)

        by_source: dict[str, dict[str, Any]] = {}
        reason_counts: dict[str, int] = {}
        time_buckets: list[dict[str, Any]] = []
        for r in cov_rows:
            sid = str(r["source_id"])
            st = str(r["status"])
            rc = str(r["reason_code"])
            cnt = int(r["event_count"])
            b_ts = int(r["bucket_ts_ms"])
            if rc and rc != "none":
                reason_counts[rc] = reason_counts.get(rc, 0) + cnt
            s_entry = by_source.setdefault(
                sid or "_unattributed",
                {
                    "source_id": sid or None,
                    "events": 0,
                    "statuses": {},
                    "reason_codes": {},
                    "last_seen_bucket_ms": b_ts,
                },
            )
            s_entry["events"] += cnt
            s_entry["statuses"][st] = s_entry["statuses"].get(st, 0) + cnt
            if rc and rc != "none":
                s_entry["reason_codes"][rc] = s_entry["reason_codes"].get(rc, 0) + cnt
            s_entry["last_seen_bucket_ms"] = max(s_entry["last_seen_bucket_ms"], b_ts)
            time_buckets.append(
                {
                    "bucket_ts_ms": b_ts,
                    "service": str(r["service"]),
                    "source_id": sid or None,
                    "status": st,
                    "reason_code": rc,
                    "event_count": cnt,
                }
            )

        elig_den = totals["eligible_auth_events"]
        tok_den = totals["token_presented_events"]
        sup_den = totals["expected_support_denominator"]
        ten_den = totals["tenant_routing_required"]

        return {
            "service_filter": service,
            "source_id_filter": source_id,
            "deduplicated_by_event": True,
            "interval": {
                "from_ms": from_ms if from_ms is not None else first_bucket_ts,
                "until_ms": until_ms if until_ms is not None else last_bucket_ts,
                "last_update_ms": last_bucket_ts,
            },
            "authentication_evidence": {
                "numerator": totals["auth_confirmed_events"],
                "denominator": elig_den,
                "pct": round((totals["auth_confirmed_events"] / elig_den) * 100.0, 2) if elig_den > 0 else None,
                "public_traffic_events": totals["public_events"],
                "denied_attempts": totals["denied_events"],
                "total_events": totals["total_events"],
            },
            "valid_access_tokens": {
                "numerator": totals["token_valid_events"],
                "denominator": tok_den,
                "pct": round((totals["token_valid_events"] / tok_den) * 100.0, 2) if tok_den > 0 else None,
                "expired": totals["token_expired_events"],
                "wrong_audience": totals["token_wrong_audience_events"],
                "unsupported_profile": totals["token_unsupported_events"],
                "unavailable_verification": totals["token_unavailable_events"],
            },
            "support_role_coverage": {
                "status": "Unknown" if sup_den == 0 else "measured",
                "display": "Unknown" if sup_den == 0 else f"{round((totals['support_role_events'] / sup_den) * 100.0, 1)}%",
                "numerator": totals["support_role_events"],
                "denominator": sup_den if sup_den > 0 else None,
                "pct": round((totals["support_role_events"] / sup_den) * 100.0, 2) if sup_den > 0 else None,
                "overall_role_presence": {
                    "numerator": totals["role_present_events"],
                    "denominator": totals["total_events"],
                    "pct": round((totals["role_present_events"] / totals["total_events"]) * 100.0, 2)
                    if totals["total_events"] > 0
                    else None,
                },
            },
            "tenant_routing_readiness": {
                "numerator": totals["tenant_routing_ready"],
                "denominator": ten_den,
                "pct": round((totals["tenant_routing_ready"] / ten_den) * 100.0, 2) if ten_den > 0 else None,
                "held_back_count": totals["tenant_routing_held_back"],
                "held_back_reasons": {
                    k: v
                    for k, v in reason_counts.items()
                    if k in ("tenant_conflict", "resource_owner_missing", "role_source_disabled")
                },
            },
            "reason_counts": dict(sorted(reason_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "by_source": list(by_source.values()),
            "buckets": time_buckets[-500:],
        }
