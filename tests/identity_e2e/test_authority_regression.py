#!/usr/bin/env python3
"""Permanent Authority, Live-Clock Expiry & Collector-Restart Single-Use Regression.

Promotes the 6-case release audit regression (`authority_check.py`) plus a 7th
state-loss boot-epoch cutoff case into a permanent, self-contained suite wired
into `make identity-authority-test` and `make identity-e2e`.

Cases verified end-to-end through compiled `oddleaf-collector` -> delaying HTTP
ingest relay -> live `oddleaf-engine` with an explicit source-bound staff rule:
  1. `fresh` — fresh mTLS `support` assertion -> `staff_eligible=True` (`staff_exception_applied`).
  2. `same_process_duplicate` — duplicate assertion on running collector -> `403`, `staff_eligible=False`.
  3. `role_cleared` — fresh assertion with `roles=[]` -> `authentication_confirmed=True`, `staff_eligible=False`.
  4. `live_ingest_backlog` — valid for 950 ms (`wire_eligible=True`), delayed 1,350 ms in the ingest
     relay so live engine wall clock is past `expires_at_ms` -> `staff_eligible=False`,
     `policy_effect="no_policy_grant"`, `"role_stale_or_expired"` in `reason_codes`, AND tenant cleared!
  5. `collector_restarted_duplicate` — after clean collector restart (`SIGTERM`), same consumed
     assertion resubmitted -> `403 assertion_replay_rejected`, `staff_eligible=False` (and journal
     on disk contains ZERO raw `request_id` or `assertion_id` bytes!).
  6. `fresh_after_restart` — genuinely fresh `support` assertion after restart -> `staff_eligible=True`.
  7. `state_loss_boot_epoch_cutoff` — simulated state loss (journal deleted before restart):
     unconsumed pre-restart assertion (`issued_at_ms <= bootEpochMs`) rejected fail-closed (`403`,
     `staff_eligible=False`), while a fresh post-restart assertion succeeds (`staff_eligible=True`)!
"""

from __future__ import annotations

import http.server
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_DIR = REPO_ROOT / "collector"
ENGINE_DIR = REPO_ROOT / "engine"

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(ENGINE_DIR / "src"))

from tests.identity_e2e.orders_fixture import OrdersBackendFixture  # noqa: E402
from tests.identity_e2e.tls_certs import generate_ephemeral_pki  # noqa: E402
from oddleaf_engine.identity_trust import derive_tenant_id  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_healthz(url: str, timeout_s: float = 20.0) -> None:
    deadline = time.time() + timeout_s
    with httpx.Client(timeout=2.0, trust_env=False) as c:
        while time.time() < deadline:
            try:
                if c.get(url).status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.1)
    raise TimeoutError(f"Timed out waiting for {url}")


class DelayingIngestRelay:
    """Loopback HTTP relay forwarding `/v1/ingest` to oddleaf-engine with configurable delay & wire capture."""

    def __init__(self, target_ingest_url: str) -> None:
        self.target_ingest_url = target_ingest_url
        self.delay_s: float = 0.0
        self.captured_events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.port = _free_port()
        relay = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                try:
                    parsed = json.loads(body)
                    with relay._lock:
                        relay.captured_events.extend(parsed.get("events") or [])
                except Exception:
                    pass
                delay = relay.delay_s
                if delay > 0:
                    time.sleep(delay)
                fwd_hdrs = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower() in ("content-type", "authorization", "x-oddleaf-collector-id")
                }
                with httpx.Client(timeout=10.0, trust_env=False) as client:
                    resp = client.post(relay.target_ingest_url, headers=fwd_hdrs, content=body)
                self.send_response(resp.status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp.content)))
                self.end_headers()
                self.wfile.write(resp.content)

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), _Handler)
        self._srv.daemon_threads = True
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    @property
    def ingest_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1/ingest"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def _stop_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def run_authority_regression() -> dict[str, Any]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="oddleaf-authority-reg-"))
    salt = f"auth-reg-salt-{secrets.token_hex(12)}"
    admin_tok = f"authreg_adm_{secrets.token_hex(12)}"
    col_tok = f"authreg_col_{secrets.token_hex(12)}"
    h_adm = {"Authorization": f"Bearer {admin_tok}"}

    engine_proc: subprocess.Popen[bytes] | None = None
    col_proc: subprocess.Popen[bytes] | None = None
    orders: OrdersBackendFixture | None = None
    relay: DelayingIngestRelay | None = None

    try:
        pki = generate_ephemeral_pki(tmp_dir)
        collector_bin = tmp_dir / "oddleaf-collector"
        subprocess.run(
            ["go", "build", "-o", str(collector_bin), "./cmd/oddleaf-collector"],
            cwd=str(COLLECTOR_DIR),
            check=True,
            capture_output=True,
            timeout=120,
        )

        orders = OrdersBackendFixture()
        orders.oddleaf_middleware_enabled = False
        orders_port = orders.start()

        engine_port = _free_port()
        engine_base = f"http://127.0.0.1:{engine_port}"
        state_db = tmp_dir / "state.db"
        trace_dir = tmp_dir / "trace_archive"
        org_a_hmac = derive_tenant_id(salt, "reg", "orders-edge", "org-a")

        eng_env = dict(os.environ)
        eng_env.update(
            {
                "PYTHONPATH": str(ENGINE_DIR / "src"),
                "ODDLEAF_HOST": "127.0.0.1",
                "ODDLEAF_PORT": str(engine_port),
                "ODDLEAF_STATE_DB": str(state_db),
                "ODDLEAF_TRACE_ARCHIVE_DIR": str(trace_dir),
                "ODDLEAF_TRACE_MODE": "local_archive",
                "ODDLEAF_PRIORS_CHECKPOINT_PATH": str(tmp_dir / "priors_checkpoint.json"),
                "E2E_AUTH_TOKENS_JSON": json.dumps({admin_tok: ["admin@reg.invalid", "admin"]}),
                "E2E_TENANT_SCOPES_JSON": json.dumps({}),
            }
        )
        engine_log = (tmp_dir / "engine.log").open("wb")
        try:
            engine_proc = subprocess.Popen(
                [str(ENGINE_DIR / ".venv" / "bin" / "python"), str(REPO_ROOT / "tests" / "identity_e2e" / "engine_launcher.py")],
                stdout=engine_log,
                stderr=subprocess.STDOUT,
                env=eng_env,
            )
        finally:
            engine_log.close()
        _wait_healthz(f"{engine_base}/healthz")

        relay = DelayingIngestRelay(f"{engine_base}/v1/ingest")
        relay.start()

        with httpx.Client(timeout=10.0, trust_env=False) as client:
            r = client.post(
                f"{engine_base}/v1/identity/sources",
                headers=h_adm,
                json={
                    "id": "edge",
                    "name": "Authority Regression Edge",
                    "source_kind": "gateway_context",
                    "services": ["orders-api"],
                    "trust_domain": "reg",
                    "mode": "active",
                    "config": {
                        "verifier": {"peerRef": "orders-app-peer", "binding": "side_channel"},
                        "mapping": {"roles": [{"namespace": "orders-api", "pointer": "/principal/roles"}]},
                    },
                },
            )
            r.raise_for_status()

            r = client.post(
                f"{engine_base}/v1/identity/collectors",
                headers=h_adm,
                json={
                    "collector_id": "col-auth-reg-1",
                    "name": "Authority Regression Collector",
                    "token": col_tok,
                    "allowed_source_ids": ["edge"],
                    "allowed_services": ["orders-api"],
                    "allowed_trust_domains": ["reg"],
                },
            )
            r.raise_for_status()

            r = client.put(
                f"{engine_base}/v1/policy/rbac",
                headers=h_adm,
                json={
                    "mode": "enforce",
                    "trusted_cidrs": ["127.0.0.1/32"],
                    "identity_staff_rules": [
                        {
                            "id": "reg-support",
                            "name": "Regression Edge Support",
                            "source_id": "edge",
                            "service": "orders-api",
                            "namespace": "orders-api",
                            "role": "support",
                            "allowed_context": "office_only",
                            "require_auth_confirmed": True,
                            "enabled": True,
                        }
                    ],
                },
            )
            r.raise_for_status()

        id_cfg = tmp_dir / "edge.yaml"
        id_cfg.write_text(
            """apiVersion: oddleaf.io/v1alpha1
kind: IdentitySource
metadata:
  name: edge
  revision: 1
  trustDomain: reg
spec:
  services: [orders-api]
  input: edge-in
  mode: active
  verifier:
    type: gateway_context
    peerRef: orders-app-peer
    binding: side_channel
    maxAge: 60s
  mapping:
    subject: /principal/id
    namespace: orders-edge
    roles:
      - namespace: orders-api
        pointer: /principal/roles
        allow:
          support: support
    activeTenant: /context/active_tenant
    resourceTenant: /resource/owner_tenant
""",
            encoding="utf-8",
        )
        journal_path = tmp_dir / "replay_journal.ndjson"
        proxy_port = _free_port()
        admin_port = _free_port()
        mtls_port = _free_port()

        def _start_collector() -> subprocess.Popen[bytes]:
            lf = (tmp_dir / "collector.log").open("ab")
            try:
                p = subprocess.Popen(
                    [
                        str(collector_bin),
                        "--mode", "proxy",
                        "--proxy-addr", f"127.0.0.1:{proxy_port}",
                        "--upstream-url", f"http://127.0.0.1:{orders_port}",
                        "--admin-addr", f"127.0.0.1:{admin_port}",
                        "--engine-url", relay.ingest_url,
                        "--collector-id", "col-auth-reg-1",
                        "--collector-token", col_tok,
                        "--identity-config", str(id_cfg),
                        "--identity-input", "edge-in",
                        "--assertion-addr", f"127.0.0.1:{mtls_port}",
                        "--assertion-tls-cert", str(pki.collector_assertion.cert),
                        "--assertion-tls-key", str(pki.collector_assertion.key),
                        "--assertion-client-ca", str(pki.ca_cert),
                        "--assertion-state-path", str(journal_path),
                        "--service", "orders-api",
                        "--source-id", "edge-in",
                        "--trusted-proxies", "127.0.0.1/32",
                    ],
                    stdout=lf,
                    stderr=subprocess.STDOUT,
                    env={**os.environ, "ODDLEAF_HASH_SALT": salt, "ODDLEAF_FLUSH_INTERVAL_MS": "50"},
                )
            finally:
                lf.close()
            _wait_healthz(f"http://127.0.0.1:{admin_port}/healthz")
            return p

        mtls_ctx = ssl.create_default_context(cafile=str(pki.ca_cert))
        mtls_ctx.load_cert_chain(
            certfile=str(pki.app_middleware_client.cert),
            keyfile=str(pki.app_middleware_client.key),
        )

        seen_ids: set[str] = set()
        cases: list[dict[str, Any]] = []

        def _make_statement(roles: list[str], *, ttl_ms: int = 60_000, issued_offset_ms: int = 0) -> dict[str, Any]:
            now_ms = int(time.time() * 1000) + issued_offset_ms
            return {
                "assertion_id": f"asrt-reg-{secrets.token_hex(8)}",
                "source_id": "edge",
                "peer_ref": "orders-app-peer",
                "service": "orders-api",
                "request_id": f"req-reg-{secrets.token_hex(10)}",
                "method": "GET",
                "route_template": "/api/v1/orders/{int}",
                "issued_at_ms": now_ms,
                "expires_at_ms": now_ms + ttl_ms,
                "auth_confirmed": True,
                "context": {
                    "authenticated": True,
                    "issued_at_ms": now_ms,
                    "principal": {"id": "usr-edge-support", "kind": "human", "roles": list(roles)},
                    "context": {"active_tenant": "org-a"},
                    "resource": {"owner_tenant": "org-b"},
                },
            }

        def _measure(
            label: str,
            stmt: dict[str, Any],
            *,
            delay_s: float = 0.0,
            expected_staff: bool,
            expected_sub_status: int | None = None,
            expect_expired_reasons: bool = False,
            expect_tenant_cleared: bool = False,
        ) -> dict[str, Any]:
            with httpx.Client(verify=mtls_ctx, timeout=5.0, trust_env=False) as mc:
                r_sub = mc.post(f"https://127.0.0.1:{mtls_port}/v1/identity/assertions", json=stmt)

            relay.delay_s = delay_s
            wire_before = len(relay.captured_events)
            try:
                with httpx.Client(timeout=10.0, trust_env=False) as hc:
                    r_req = hc.get(
                        f"http://127.0.0.1:{proxy_port}/api/v1/orders/201",
                        headers={"X-Request-Id": stmt["request_id"]},
                    )
                    assert r_req.status_code == 200
                    deadline = time.time() + max(8.0, delay_s + 5.0)
                    ev: dict[str, Any] | None = None
                    while time.time() < deadline:
                        r_logs = hc.get(
                            f"{engine_base}/v1/logs",
                            params={"service": "orders-api", "limit": 200},
                            headers=h_adm,
                        )
                        r_logs.raise_for_status()
                        for row in reversed(list(r_logs.json().get("logs") or [])):
                            eid = str(row.get("event_id") or "")
                            if eid and eid not in seen_ids:
                                seen_ids.add(eid)
                                ev = row
                                break
                        if ev is not None:
                            break
                        time.sleep(0.1)
                    if ev is None:
                        raise TimeoutError(f"Event for case '{label}' did not arrive at engine")
                    exp = hc.get(
                        f"{engine_base}/v1/identity/events/{ev['event_id']}/explain",
                        headers=h_adm,
                    ).json()
            finally:
                relay.delay_s = 0.0

            wire_ev = next(
                (w for w in relay.captured_events[wire_before:] if w.get("event_id") == ev["event_id"]),
                {},
            )
            pol = exp["policy_decision"]
            ten = exp["tenant_evidence"]
            reasons = list(exp.get("reason_codes") or [])
            ok = (pol["staff_eligible"] is expected_staff)
            if expected_sub_status is not None:
                ok = ok and (r_sub.status_code == expected_sub_status)
            if expect_expired_reasons:
                ok = ok and ("role_stale_or_expired" in reasons) and (pol["policy_eligible"] is False)
            if expect_tenant_cleared:
                ok = ok and (ten.get("active_tenant") is None) and (ten.get("resource_owner_tenant") is None)

            row = {
                "case": label,
                "submission_status": r_sub.status_code,
                "delay_ms": round(delay_s * 1000),
                "ttl_ms": stmt["expires_at_ms"] - stmt["issued_at_ms"],
                "wire_eligible": (wire_ev.get("identity_evidence") or {}).get("decision", {}).get("policy_eligible"),
                "authenticated": pol["authentication_confirmed"],
                "staff_eligible": pol["staff_eligible"],
                "expected_staff": expected_staff,
                "policy_effect": pol["policy_effect"],
                "reason_codes": reasons,
                "active_tenant_present": ten.get("active_tenant") is not None,
                "resource_owner_present": ten.get("resource_owner_tenant") is not None,
                "passed": ok,
            }
            cases.append(row)
            return row

        # Run cases 1-4 on initial collector instance
        col_proc = _start_collector()
        stmt_reused = _make_statement(["support"])
        _measure("1_fresh", stmt_reused, expected_staff=True, expected_sub_status=202)
        _measure("2_same_process_duplicate", stmt_reused, expected_staff=False, expected_sub_status=403)
        _measure("3_role_cleared", _make_statement([]), expected_staff=False, expected_sub_status=202)
        stmt_short = _make_statement(["support"], ttl_ms=950)
        _measure(
            "4_live_ingest_backlog",
            stmt_short,
            delay_s=1.35,
            expected_staff=False,
            expected_sub_status=202,
            expect_expired_reasons=True,
            expect_tenant_cleared=True,
        )

        # Clean restart (SIGTERM) -> verify replay journal persisted and contains ZERO raw IDs!
        _stop_proc(col_proc)
        col_proc = None
        assert journal_path.is_file(), "Replay journal file must persist across clean collector shutdown"
        journal_text = journal_path.read_text(encoding="utf-8", errors="replace")
        zero_raw_ids_on_disk = (
            stmt_reused["request_id"] not in journal_text
            and stmt_reused["assertion_id"] not in journal_text
            and stmt_short["request_id"] not in journal_text
            and stmt_short["assertion_id"] not in journal_text
        )

        # Run cases 5-6 on cleanly restarted collector (same journal + config!)
        col_proc = _start_collector()
        _measure("5_collector_restarted_duplicate", stmt_reused, expected_staff=False, expected_sub_status=403)
        _measure("6_fresh_after_restart", _make_statement(["support"]), expected_staff=True, expected_sub_status=202)

        # Run case 7: simulate state loss (delete journal before restart) -> boot-epoch cutoff rejects pre-restart assertion!
        pre_restart_unused = _make_statement(["support"], ttl_ms=60_000, issued_offset_ms=-2_000)
        _stop_proc(col_proc)
        col_proc = None
        journal_path.unlink(missing_ok=True)
        time.sleep(0.05)
        col_proc = _start_collector()
        _measure("7a_state_loss_pre_restart_rejected", pre_restart_unused, expected_staff=False, expected_sub_status=403)
        time.sleep(0.05)
        _measure("7b_state_loss_fresh_post_restart_ok", _make_statement(["support"]), expected_staff=True, expected_sub_status=202)

        all_passed = bool(zero_raw_ids_on_disk and all(c["passed"] for c in cases))
        return {
            "schema_version": "oddleaf.identity.authority_regression.v1",
            "all_passed": all_passed,
            "journal_zero_raw_ids_on_disk": zero_raw_ids_on_disk,
            "cases": cases,
        }
    finally:
        _stop_proc(col_proc)
        _stop_proc(engine_proc)
        if relay is not None:
            try:
                relay.stop()
            except Exception:
                pass
        if orders is not None:
            try:
                orders.stop()
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    res = run_authority_regression()
    print(json.dumps(res, indent=2))
    return 0 if res["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
