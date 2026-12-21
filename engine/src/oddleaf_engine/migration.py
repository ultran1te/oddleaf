"""Oddleaf Identity v1 Migration & Quarantine Dry-Run Helper (`python -m oddleaf_engine.migration`).

Inspects existing Oddleaf SQLite state DBs, priors snapshots (`oddleaf-priors-v1`/`v2`), and
optional `oddleaf.yaml` policy files before cutover to verified `oddleaf.identity.v1` evidence:
- Inventories legacy profiles carrying unsigned `verified_sub_hash`, `verified_role`, or
  `tenant_org_hash` aliases,
- Inventories legacy unscoped `staff_roles` / `abac_rules` that previously matched raw `jwt_role`,
- Inventories tenant-scoped triggers, connectors lacking `authorized_tenants`, and historical/pending
  outbound sends referencing tenant org hashes,
- Supports quarantining unverified legacy aliases in priors snapshots WITHOUT ever silently
  upgrading them to verified principals or staff grants,
- Emits explicit backup and rollback instructions.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from oddleaf_engine.policy import load_policy
from oddleaf_engine.schemas import IDENTITY_SCHEMA_VERSION


def inspect_priors_snapshot(priors_path: Path) -> dict[str, Any]:
    """Inspect a priors JSON snapshot for unverified legacy identity fields."""
    if not priors_path.is_file():
        return {
            "path": str(priors_path),
            "exists": False,
            "schema_version": None,
            "total_actors": 0,
            "legacy_profiles_to_quarantine": [],
            "verified_v1_profiles": 0,
        }

    raw = json.loads(priors_path.read_text(encoding="utf-8"))
    schema_version = str(raw.get("schema_version") or "unknown")
    legacy_profiles: list[dict[str, Any]] = []
    verified_v1_count = 0
    total_actors = 0

    for svc_name, svc_data in (raw.get("services") or {}).items():
        if not isinstance(svc_data, dict):
            continue
        actors_raw = svc_data.get("actors")
        actor_entries: list[tuple[str, dict[str, Any]]] = []
        if isinstance(actors_raw, dict):
            actor_entries = [
                (str(aid), adata) for aid, adata in actors_raw.items() if isinstance(adata, dict)
            ]
        elif isinstance(actors_raw, list):
            actor_entries = [
                (str(adata.get("actor_id") or f"idx:{idx}"), adata)
                for idx, adata in enumerate(actors_raw)
                if isinstance(adata, dict)
            ]
        for actor_id, actor_data in actor_entries:
            total_actors += 1
            if (
                actor_data.get("identity_schema_version") == IDENTITY_SCHEMA_VERSION
                and actor_data.get("verified_principal_id")
            ):
                verified_v1_count += 1
            legacy_fields: dict[str, Any] = {}
            for fld in ("verified_sub_hash", "verified_role", "tenant_org_hash", "verified_org_hash"):
                val = actor_data.get(fld)
                if val is not None and str(val).strip() != "":
                    legacy_fields[fld] = str(val)
            if legacy_fields:
                legacy_profiles.append(
                    {
                        "service": svc_name,
                        "actor_id": actor_id,
                        "legacy_fields": legacy_fields,
                        "action": "quarantine_unverified_legacy_alias",
                        "auto_upgraded": False,
                    }
                )

    return {
        "path": str(priors_path),
        "exists": True,
        "schema_version": schema_version,
        "total_actors": total_actors,
        "verified_v1_profiles": verified_v1_count,
        "legacy_profiles_count": len(legacy_profiles),
        "legacy_profiles_to_quarantine": legacy_profiles,
    }


def quarantine_legacy_priors(
    priors_path: Path,
    *,
    output_path: Path | None = None,
    create_backup: bool = True,
) -> dict[str, Any]:
    """Strip unsigned legacy identity fields into `quarantined_legacy_aliases` without upgrading them."""
    if not priors_path.is_file():
        raise FileNotFoundError(f"Priors file not found: {priors_path}")

    raw = json.loads(priors_path.read_text(encoding="utf-8"))
    quarantined_count = 0
    backup_path: Path | None = None

    if create_backup:
        backup_path = priors_path.with_suffix(priors_path.suffix + f".pre_identity_v1_{int(time.time())}.bak")
        shutil.copy2(priors_path, backup_path)

    for svc_data in (raw.get("services") or {}).values():
        if not isinstance(svc_data, dict):
            continue
        actors_raw = svc_data.get("actors")
        actor_objs = (
            list(actors_raw.values())
            if isinstance(actors_raw, dict)
            else (actors_raw if isinstance(actors_raw, list) else [])
        )
        for actor_data in actor_objs:
            if not isinstance(actor_data, dict):
                continue
            q_bucket: dict[str, Any] = dict(actor_data.get("quarantined_legacy_aliases") or {})
            changed = False
            for fld in ("verified_sub_hash", "verified_role", "tenant_org_hash", "verified_org_hash"):
                val = actor_data.get(fld)
                if val is not None and str(val).strip() != "":
                    q_bucket[f"legacy_{fld}"] = str(val)
                    actor_data[fld] = None
                    changed = True
            if changed:
                actor_data["quarantined_legacy_aliases"] = q_bucket
                quarantined_count += 1

    raw["schema_version"] = "oddleaf-priors-v3"
    raw["identity_migration_quarantined_at_ms"] = int(time.time() * 1000)
    raw["identity_migration_auto_upgraded"] = False

    dest = output_path or priors_path.with_suffix(".quarantined.json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_text(json.dumps(raw, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(dest)

    return {
        "source_path": str(priors_path),
        "backup_path": str(backup_path) if backup_path else None,
        "output_path": str(dest),
        "actors_quarantined": quarantined_count,
        "auto_upgraded": False,
    }


def inspect_state_db(db_path: Path) -> dict[str, Any]:
    """Inspect SQLite state DB for legacy policy overrides, tenant triggers, connectors, and sends."""
    if not db_path.is_file():
        return {
            "path": str(db_path),
            "exists": False,
            "legacy_policy_overrides": {},
            "triggers_requiring_review": [],
            "connectors_missing_authorized_tenants": [],
            "pending_or_legacy_tenant_deliveries": [],
            "identity_sources_configured": 0,
            "identity_collectors_configured": 0,
        }

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            str(r["name"])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }

        legacy_policy: dict[str, Any] = {
            "legacy_unscoped_staff_roles": [],
            "legacy_jwt_abac_rules": [],
            "scoped_identity_staff_rules": 0,
        }
        if "policy_overrides" in tables:
            for row in conn.execute("SELECT key, value_json FROM policy_overrides").fetchall():
                key = str(row["key"])
                val = json.loads(row["value_json"] or "null")
                if key == "staff_roles" and isinstance(val, list) and val:
                    legacy_policy["legacy_unscoped_staff_roles"] = [str(x) for x in val]
                elif key == "abac_rules" and isinstance(val, list):
                    for r in val:
                        if isinstance(r, dict) and (r.get("match") or {}).get("jwt_role_in"):
                            legacy_policy["legacy_jwt_abac_rules"].append(
                                {
                                    "id": r.get("id"),
                                    "name": r.get("name"),
                                    "jwt_role_in": (r.get("match") or {}).get("jwt_role_in"),
                                    "note": "Will NOT grant staff exemptions from unsigned jwt_role; configure scoped identity_staff_rules.",
                                }
                            )
                elif key == "identity_staff_rules" and isinstance(val, list):
                    legacy_policy["scoped_identity_staff_rules"] = len(val)

        connectors_by_id: dict[str, dict[str, Any]] = {}
        connectors_missing_auth: list[dict[str, Any]] = []
        if "connectors" in tables:
            cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(connectors)").fetchall()
            }
            for row in conn.execute("SELECT * FROM connectors").fetchall():
                cid = str(row["id"])
                auth_tenants = (
                    json.loads(row["authorized_tenants_json"] or "[]")
                    if "authorized_tenants_json" in cols
                    else []
                )
                connectors_by_id[cid] = {
                    "id": cid,
                    "name": str(row["name"]),
                    "enabled": bool(row["enabled"]),
                    "authorized_tenants": auth_tenants,
                }

        triggers_review: list[dict[str, Any]] = []
        referenced_tenant_connectors: set[str] = set()
        if "triggers" in tables:
            for row in conn.execute("SELECT * FROM triggers").fetchall():
                when_obj = json.loads(row["when_json"] or "{}")
                cids = json.loads(row["connector_ids_json"] or "[]")
                tenant_filter = str(when_obj.get("tenant_org_hash") or "").strip()
                target_mode = str(when_obj.get("target_mode") or "internal_review").strip().lower()
                if tenant_filter or target_mode == "resource_owner":
                    missing_auth = [
                        cid
                        for cid in cids
                        if cid in connectors_by_id and not connectors_by_id[cid]["authorized_tenants"]
                    ]
                    referenced_tenant_connectors.update(missing_auth)
                    triggers_review.append(
                        {
                            "trigger_id": str(row["id"]),
                            "name": str(row["name"]),
                            "enabled": bool(row["enabled"]),
                            "tenant_org_hash": tenant_filter or None,
                            "target_mode": target_mode,
                            "connector_ids": cids,
                            "connectors_missing_authorized_tenants": missing_auth,
                            "action": "Requires verified oddleaf.identity.v1 tenant_evidence and explicit connector authorized_tenants.",
                        }
                    )

        for cid in sorted(referenced_tenant_connectors):
            connectors_missing_auth.append(connectors_by_id[cid])

        pending_or_legacy_deliveries: list[dict[str, Any]] = []
        if "delivery_history" in tables:
            rows = conn.execute(
                """
                SELECT id, ts_ms, trigger_id, connector_id, alert_id, tenant_org_hash, status
                FROM delivery_history
                WHERE tenant_org_hash != ''
                ORDER BY ts_ms DESC
                LIMIT 100
                """
            ).fetchall()
            for r in rows:
                pending_or_legacy_deliveries.append(
                    {
                        "id": str(r["id"]),
                        "ts_ms": int(r["ts_ms"]),
                        "trigger_id": str(r["trigger_id"]),
                        "connector_id": str(r["connector_id"]),
                        "alert_id": str(r["alert_id"]),
                        "tenant_org_hash": str(r["tenant_org_hash"]),
                        "status": str(r["status"]),
                    }
                )

        id_sources_count = (
            int(conn.execute("SELECT COUNT(*) FROM identity_sources").fetchone()[0])
            if "identity_sources" in tables
            else 0
        )
        id_collectors_count = (
            int(conn.execute("SELECT COUNT(*) FROM identity_collectors").fetchone()[0])
            if "identity_collectors" in tables
            else 0
        )
    finally:
        conn.close()

    return {
        "path": str(db_path),
        "exists": True,
        "legacy_policy_overrides": legacy_policy,
        "triggers_requiring_review": triggers_review,
        "connectors_missing_authorized_tenants": connectors_missing_auth,
        "pending_or_legacy_tenant_deliveries_count": len(pending_or_legacy_deliveries),
        "pending_or_legacy_tenant_deliveries_sample": pending_or_legacy_deliveries[:10],
        "identity_sources_configured": id_sources_count,
        "identity_collectors_configured": id_collectors_count,
    }


def inspect_policy_file(policy_path: Path | None) -> dict[str, Any]:
    """Inspect a `oddleaf.yaml` policy file for unscoped legacy `staff_roles`."""
    if policy_path is None or not policy_path.is_file():
        return {
            "path": str(policy_path) if policy_path else None,
            "exists": False,
            "legacy_staff_roles": [],
            "scoped_identity_staff_rules": 0,
            "mode": "observe",
        }
    pol = load_policy(policy_path)
    return {
        "path": str(policy_path),
        "exists": True,
        "mode": pol.mode,
        "legacy_staff_roles": sorted(pol.staff_roles),
        "scoped_identity_staff_rules": len(pol.identity_staff_rules),
        "note": (
            "Unscoped staff_roles will NOT trust unsigned jwt_role after migration; "
            "add explicit scoped identity_staff_rules bound to (source_id, service, namespace, role)."
            if pol.staff_roles
            else "No legacy unscoped staff_roles configured."
        ),
    }


def run_migration_report(
    *,
    db_path: Path | None = None,
    priors_path: Path | None = None,
    policy_path: Path | None = None,
    dry_run: bool = True,
    quarantine_out: Path | None = None,
) -> dict[str, Any]:
    """Run full Oddleaf Identity v1 migration dry-run inspection (or quarantine write)."""
    resolved_db = db_path or Path(
        os.environ.get("ODDLEAF_STATE_DB")
        or os.environ.get("ODDLEAF_DB_PATH")
        or (Path.home() / ".local" / "share" / "oddleaf" / "state.db")
    )
    resolved_priors = priors_path or (
        Path(os.environ["ODDLEAF_PRIORS_CHECKPOINT_PATH"])
        if os.environ.get("ODDLEAF_PRIORS_CHECKPOINT_PATH", "").strip()
        else None
    )

    db_report = inspect_state_db(resolved_db)
    priors_report = (
        inspect_priors_snapshot(resolved_priors)
        if resolved_priors is not None
        else {
            "path": None,
            "exists": False,
            "schema_version": None,
            "total_actors": 0,
            "verified_v1_profiles": 0,
            "legacy_profiles_count": 0,
            "legacy_profiles_to_quarantine": [],
        }
    )
    policy_report = inspect_policy_file(policy_path)

    quarantine_result: dict[str, Any] | None = None
    if not dry_run and resolved_priors is not None and resolved_priors.is_file():
        quarantine_result = quarantine_legacy_priors(
            resolved_priors,
            output_path=quarantine_out,
            create_backup=True,
        )

    backup_steps = [
        f"1. Stop engine writes or snapshot SQLite DB safely: cp '{resolved_db}' '{resolved_db}.pre_identity_v1.bak'",
        (
            f"2. Backup priors checkpoint before cutover: cp '{resolved_priors}' '{resolved_priors}.pre_identity_v1.bak'"
            if resolved_priors is not None
            else "2. Configure ODDLEAF_PRIORS_CHECKPOINT_PATH if you want automatic restart checkpointing."
        ),
        "3. Register authenticated collectors via POST /v1/identity/collectors and sources in mode='observe' first.",
        "4. Verify GET /v1/identity/coverage and GET /v1/identity/events/{event_id}/explain before enabling scoped identity_staff_rules or resource_owner delivery.",
    ]
    rollback_steps = [
        "1. Immediate kill-switch for any misconfigured source: POST /v1/identity/sources/{id}/disable (takes effect at engine immediately even if collector is disconnected).",
        "2. Revert source configuration cleanly: POST /v1/identity/sources/{id}/rollback with {\"to_revision\": <N>, \"if_revision\": <current>}.",
        f"3. Full state rollback (if needed): stop engine, restore '{resolved_db}.pre_identity_v1.bak'"
        + (f" and '{resolved_priors}.pre_identity_v1.bak'" if resolved_priors is not None else "")
        + ", and restart.",
    ]

    return {
        "schema_version": "oddleaf.identity.migration.v1",
        "target_identity_contract": IDENTITY_SCHEMA_VERSION,
        "dry_run": dry_run,
        "auto_upgrade_legacy_aliases": False,
        "state_db": db_report,
        "priors_snapshot": priors_report,
        "policy_file": policy_report,
        "quarantine_applied": quarantine_result,
        "backup_instructions": backup_steps,
        "rollback_instructions": rollback_steps,
    }


def _format_human_report(report: dict[str, Any]) -> str:
    lines = [
        "=== Oddleaf Identity v1 Migration Report ===",
        f"Mode: {'DRY-RUN (no files modified)' if report['dry_run'] else 'QUARANTINE APPLIED'}",
        f"Target Contract: {report['target_identity_contract']}",
        "Silent legacy alias auto-upgrade: DISABLED (legacy unsigned claims are quarantined, never upgraded)",
        "",
        "[1] Priors Snapshot:",
        f"  Path: {report['priors_snapshot'].get('path') or '(none specified)'}",
        f"  Exists: {report['priors_snapshot'].get('exists')}",
        f"  Schema: {report['priors_snapshot'].get('schema_version')}",
        f"  Total actors: {report['priors_snapshot'].get('total_actors', 0)}",
        f"  Verified v1 profiles: {report['priors_snapshot'].get('verified_v1_profiles', 0)}",
        f"  Legacy profiles to quarantine: {report['priors_snapshot'].get('legacy_profiles_count', 0)}",
        "",
        "[2] SQLite State DB:",
        f"  Path: {report['state_db'].get('path')}",
        f"  Exists: {report['state_db'].get('exists')}",
        f"  Identity sources configured: {report['state_db'].get('identity_sources_configured', 0)}",
        f"  Authenticated collectors configured: {report['state_db'].get('identity_collectors_configured', 0)}",
        f"  Legacy unscoped staff_roles: {report['state_db'].get('legacy_policy_overrides', {}).get('legacy_unscoped_staff_roles', [])}",
        f"  Legacy JWT ABAC rules: {len(report['state_db'].get('legacy_policy_overrides', {}).get('legacy_jwt_abac_rules', []))}",
        f"  Tenant-scoped triggers requiring review: {len(report['state_db'].get('triggers_requiring_review', []))}",
        f"  Connectors missing authorized_tenants: {len(report['state_db'].get('connectors_missing_authorized_tenants', []))}",
        f"  Historical/pending tenant deliveries: {report['state_db'].get('pending_or_legacy_tenant_deliveries_count', 0)}",
        "",
        "[3] Backup Instructions:",
        *[f"  {s}" for s in report["backup_instructions"]],
        "",
        "[4] Rollback Instructions:",
        *[f"  {s}" for s in report["rollback_instructions"]],
    ]
    if report.get("quarantine_applied"):
        qa = report["quarantine_applied"]
        lines.extend(
            [
                "",
                "[5] Quarantine Output:",
                f"  Backup created: {qa.get('backup_path')}",
                f"  Quarantined priors written: {qa.get('output_path')}",
                f"  Actors quarantined: {qa.get('actors_quarantined')}",
            ]
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m oddleaf_engine.migration",
        description="Inspect and quarantine legacy unverified identity state for Oddleaf Identity v1.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Inspect DB, priors, and policy without modifying files (default).",
    )
    parser.add_argument(
        "--apply-quarantine",
        action="store_true",
        default=False,
        help="Write a quarantined priors snapshot with legacy unsigned aliases stripped (creates backup).",
    )
    parser.add_argument("--db", type=Path, default=None, help="Path to Oddleaf SQLite state DB.")
    parser.add_argument("--priors", type=Path, default=None, help="Path to oddleaf-priors JSON snapshot.")
    parser.add_argument("--policy", type=Path, default=None, help="Path to oddleaf.yaml policy file.")
    parser.add_argument(
        "--quarantine-out",
        type=Path,
        default=None,
        help="Output path for quarantined priors JSON (used with --apply-quarantine).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")

    args = parser.parse_args(argv)
    is_dry_run = not bool(args.apply_quarantine)
    report = run_migration_report(
        db_path=args.db,
        priors_path=args.priors,
        policy_path=args.policy,
        dry_run=is_dry_run,
        quarantine_out=args.quarantine_out,
    )
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(_format_human_report(report) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
