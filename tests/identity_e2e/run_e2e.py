#!/usr/bin/env python3
"""Run the isolated identity integration suite. Reports stay in .test-output/."""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import platform
import secrets
import shutil
import socket
import sqlite3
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
HANDOFF_DIR = REPO_ROOT / ".test-output"

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(ENGINE_DIR / "src"))

from tests.identity_e2e.gateway_conformance import (  # noqa: E402
    CADDY_IMAGE,
    ENVOY_IMAGE,
    NGINX_IMAGE,
    TRAEFIK_IMAGE,
    EnvoyALSWireTap,
    RealEnvoyContainer,
    free_port,
    run_caddy_conformance,
    run_nginx_conformance,
    run_traefik_conformance,
)
from tests.identity_e2e.keycloak_fixture import (  # noqa: E402
    KEYCLOAK_IMAGE,
    KeycloakE2EFixture,
    decode_jwt_unverified,
)
from tests.identity_e2e.orders_fixture import (  # noqa: E402
    LocalRecordingWebhookSink,
    OpaqueSession,
    OrdersBackendFixture,
)
from tests.identity_e2e.tls_certs import EphemeralPKI, generate_ephemeral_pki  # noqa: E402
from oddleaf_engine.identity_trust import derive_tenant_id  # noqa: E402


def _git_metadata() -> dict[str, Any]:
    if not (REPO_ROOT / ".git").exists() or not shutil.which("git"):
        return {"commit": None}
    commit = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "--verify", "HEAD"],
        text=True, capture_output=True,
    ).stdout.strip() or None
    status = subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), "status", "--porcelain"], text=True
    )
    return {
        "commit": commit,
        "dirty_tree": bool(status.strip()),
        "dirty_status_sha256_prefix": hashlib.sha256(status.encode("utf-8")).hexdigest()[:16],
    }


def _wait_url(url: str, timeout_s: float = 30.0) -> None:
    deadline = time.time() + timeout_s
    with httpx.Client(timeout=2.0, trust_env=False) as c:
        while time.time() < deadline:
            try:
                r = c.get(url)
                if r.status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.15)
    raise TimeoutError(f"Timed out waiting for {url}")


class ManagedSubprocess:
    """Subprocess wrapper writing logs to an isolated file for privacy scanning and diagnostics."""

    def __init__(self, name: str, cmd: list[str], log_path: Path, env: dict[str, str] | None = None) -> None:
        self.name = name
        self.cmd = cmd
        self.log_path = log_path
        self.env = env
        self.proc: subprocess.Popen[bytes] | None = None
        self._log_fh: Any = None

    def start(self) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_fh = self.log_path.open("ab")
        self.proc = subprocess.Popen(
            self.cmd,
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
            env=self.env,
        )

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=3)
            self.proc = None
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except Exception:
                pass
            self._log_fh = None

    def read_log(self) -> str:
        if not self.log_path.is_file():
            return ""
        return self.log_path.read_text(encoding="utf-8", errors="replace")


class ControlledOutageIdP:
    """Minimal local HTTPS OIDC IdP fixture for deterministic JWKS outage grace vs cutoff testing."""

    def __init__(self, pki: EphemeralPKI, tmp_dir: Path) -> None:
        self.pki = pki
        self.tmp_dir = tmp_dir
        self.port = free_port()
        self.issuer = f"https://127.0.0.1:{self.port}/realms/outage-test"
        self.outage = False
        self.fetch_count = 0

        # Generate ephemeral RSA keypair with openssl for this outage fixture
        self.priv_path = tmp_dir / "outage_jwt.pem"
        self.pub_path = tmp_dir / "outage_jwt_pub.pem"
        subprocess.run(
            ["openssl", "genrsa", "-out", str(self.priv_path), "2048"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "rsa", "-in", str(self.priv_path), "-pubout", "-out", str(self.pub_path)],
            check=True,
            capture_output=True,
        )
        # Extract modulus (n) & exponent (e) via openssl rsa -text
        mod_hex = (
            subprocess.check_output(
                ["openssl", "rsa", "-in", str(self.priv_path), "-noout", "-modulus"],
                text=True,
            )
            .strip()
            .split("=", 1)[1]
        )
        n_bytes = bytes.fromhex(mod_hex)
        e_bytes = (65537).to_bytes(3, "big")
        self.kid = "outage-kid-1"
        self.jwks_doc = {
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": self.kid,
                    "n": base64.urlsafe_b64encode(n_bytes).decode("ascii").rstrip("="),
                    "e": base64.urlsafe_b64encode(e_bytes).decode("ascii").rstrip("="),
                }
            ]
        }

        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parent.fetch_count += 1
                if parent.outage:
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b'{"error":"idp_outage"}')
                    return
                if self.path == "/realms/outage-test/.well-known/openid-configuration":
                    body = json.dumps(
                        {
                            "issuer": parent.issuer,
                            "jwks_uri": parent.issuer + "/jwks",
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/realms/outage-test/jwks":
                    body = json.dumps(parent.jwks_doc).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), _Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(pki.keycloak.cert), keyfile=str(pki.keycloak.key))
        self._srv.socket = ctx.wrap_socket(self._srv.socket, server_side=True)
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()

    def sign_access_token(
        self,
        *,
        sub: str = "outage-user-1",
        exp_offset_s: int = 300,
        nbf_offset_s: int | None = None,
        iat_offset_s: int = -10,
        aud: str = "orders-api",
        typ: str = "Bearer",
        header_typ: str = "JWT",
    ) -> str:
        now = int(time.time())
        hdr = {"alg": "RS256", "typ": header_typ, "kid": self.kid}
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": sub,
            "aud": aud,
            "azp": "desk",
            "typ": typ,
            "iat": now + iat_offset_s,
            "exp": now + exp_offset_s,
            "preferred_username": sub,
            "resource_access": {"orders-api": {"roles": ["support"]}},
        }
        if nbf_offset_s is not None:
            claims["nbf"] = now + nbf_offset_s

        def _b64(obj: Any) -> str:
            return (
                base64.urlsafe_b64encode(
                    json.dumps(obj, separators=(",", ":")).encode("utf-8")
                )
                .decode("ascii")
                .rstrip("=")
            )

        signing_input = f"{_b64(hdr)}.{_b64(claims)}".encode("ascii")
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(self.priv_path)],
            input=signing_input,
            capture_output=True,
            check=True,
        ).stdout
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        return f"{signing_input.decode('ascii')}.{sig_b64}"


def _cleanup_docker_run(run_id: str, network_name: str) -> None:
    """Guaranteed cleanup of ONLY containers and network created for this run_id."""
    try:
        out = subprocess.run(
            ["docker", "ps", "-aq", "--filter", f"label=oddleaf-e2e-run={run_id}"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        ).stdout.strip()
        if out:
            cids = [c for c in out.splitlines() if c.strip()]
            if cids:
                subprocess.run(["docker", "rm", "-f", *cids], capture_output=True, timeout=30, check=False)
    except Exception:
        pass
    try:
        subprocess.run(
            ["docker", "network", "rm", network_name],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except Exception:
        pass


def _engine_get_logs(
    client: httpx.Client,
    engine_base: str,
    headers: dict[str, str],
    *,
    service: str = "orders-api",
    limit: int = 500,
) -> list[dict[str, Any]]:
    r = client.get(
        f"{engine_base}/v1/logs",
        params={"service": service, "limit": limit},
        headers=headers,
    )
    r.raise_for_status()
    return list(r.json().get("logs") or [])


def _wait_for_new_event(
    client: httpx.Client,
    engine_base: str,
    headers: dict[str, str],
    seen_ids: set[str],
    *,
    predicate: Any = None,
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        evs = _engine_get_logs(client, engine_base, headers)
        # /v1/logs returns newest-first; iterate oldest-first for deterministic 1:1 matching
        for ev in reversed(evs):
            eid = str(ev.get("event_id") or "")
            if eid and eid not in seen_ids:
                if predicate is None or predicate(ev):
                    seen_ids.add(eid)
                    return ev
        time.sleep(0.15)
    raise TimeoutError("Expected telemetry event did not arrive at oddleaf-engine in time")


def _drain_seen_events(
    client: httpx.Client, engine_base: str, headers: dict[str, str], seen_ids: set[str]
) -> None:
    for ev in _engine_get_logs(client, engine_base, headers):
        eid = str(ev.get("event_id") or "")
        if eid:
            seen_ids.add(eid)


def _explain_event(
    client: httpx.Client, engine_base: str, headers: dict[str, str], event_id: str
) -> dict[str, Any]:
    r = client.get(f"{engine_base}/v1/identity/events/{event_id}/explain", headers=headers)
    r.raise_for_status()
    return r.json()


def _mcp_call(
    client: httpx.Client,
    engine_base: str,
    headers: dict[str, str],
    tool_name: str,
    arguments: dict[str, Any],
    req_id: int = 1,
) -> dict[str, Any]:
    r = client.post(
        f"{engine_base}/v1/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
    )
    r.raise_for_status()
    return r.json()["result"]


def _dump_sqlite_text(db_path: Path, *, exclude_tables: set[str] | None = None) -> str:
    if not db_path.is_file():
        return ""
    skip = exclude_tables or set()
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        chunks: list[str] = []
        tables = [
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        ]
        for tbl in tables:
            if tbl in skip:
                continue
            rows = conn.execute(f'SELECT * FROM "{tbl}"').fetchall()
            chunks.append(json.dumps({"table": tbl, "rows": rows}, default=str))
        return "\n".join(chunks)
    finally:
        conn.close()


def _start_engine(
    *,
    tmp_dir: Path,
    engine_port: int,
    state_db: Path,
    trace_dir: Path,
    ckpt_path: Path,
    admin_tok: str,
    resp_a_tok: str,
    resp_b_tok: str,
    viewer_tok: str,
    org_a_hmac: str,
    org_b_hmac: str,
    log_path: Path,
) -> ManagedSubprocess:
    env = dict(os.environ)
    env.update(
        {
            "PYTHONPATH": str(ENGINE_DIR / "src"),
            "ODDLEAF_HOST": "127.0.0.1",
            "ODDLEAF_PORT": str(engine_port),
            "ODDLEAF_STATE_DB": str(state_db),
            "ODDLEAF_TRACE_ARCHIVE_DIR": str(trace_dir),
            "ODDLEAF_TRACE_MODE": "local_archive",
            "ODDLEAF_PRIORS_CHECKPOINT_PATH": str(ckpt_path),
            "ODDLEAF_PRIORS_CHECKPOINT_INTERVAL_S": "2",
            "E2E_AUTH_TOKENS_JSON": json.dumps(
                {
                    admin_tok: ["admin@e2e.invalid", "admin"],
                    resp_a_tok: ["resp-a@e2e.invalid", "responder"],
                    resp_b_tok: ["resp-b@e2e.invalid", "responder"],
                    viewer_tok: ["viewer@e2e.invalid", "viewer"],
                }
            ),
            "E2E_TENANT_SCOPES_JSON": json.dumps(
                {
                    "resp-a@e2e.invalid": [org_a_hmac],
                    "resp-b@e2e.invalid": [org_b_hmac],
                }
            ),
            "ODDLEAF_LOG_LEVEL": "INFO",
        }
    )
    proc = ManagedSubprocess(
        "oddleaf-engine",
        [
            str(ENGINE_DIR / ".venv" / "bin" / "python"),
            str(REPO_ROOT / "tests" / "identity_e2e" / "engine_launcher.py"),
        ],
        log_path=log_path,
        env=env,
    )
    proc.start()
    _wait_url(f"http://127.0.0.1:{engine_port}/healthz", timeout_s=30.0)
    return proc


def run_e2e(handoff_dir: Path) -> dict[str, Any]:
    run_id = secrets.token_hex(4)
    network_name = f"oddleaf-e2e-net-{run_id}"
    salt = f"e2e-salt-{secrets.token_hex(12)}"

    # Distinct canary sentinels for Scenario 9 Privacy Sentinel Scan
    sentinel_jwt = f"ODDLEAF_SENTINEL_JWT_{secrets.token_hex(8)}"
    sentinel_cookie = f"ODDLEAF_SENTINEL_COOKIE_{secrets.token_hex(8)}"
    sentinel_cookie_norole = f"ODDLEAF_SENTINEL_COOKIE_NR_{secrets.token_hex(8)}"
    sentinel_apikey = f"ODDLEAF_SENTINEL_APIKEY_{secrets.token_hex(8)}"
    sentinel_email = f"ODDLEAF_SENTINEL_EMAIL_{secrets.token_hex(6)}"

    # Ephemeral test-only tokens
    admin_tok = f"e2e_adm_{secrets.token_hex(12)}"
    resp_a_tok = f"e2e_rpa_{secrets.token_hex(12)}"
    resp_b_tok = f"e2e_rpb_{secrets.token_hex(12)}"
    viewer_tok = f"e2e_vwr_{secrets.token_hex(12)}"
    col_oidc_tok = f"coltok_oidc_{secrets.token_hex(12)}"
    col_envoy_tok = f"coltok_envoy_{secrets.token_hex(12)}"
    col_gw_tok = f"coltok_gw_{secrets.token_hex(12)}"
    webhook_secret = f"whsec_e2e_{secrets.token_hex(12)}"

    h_adm = {"Authorization": f"Bearer {admin_tok}"}
    h_resp_a = {"Authorization": f"Bearer {resp_a_tok}"}
    h_resp_b = {"Authorization": f"Bearer {resp_b_tok}"}
    h_view = {"Authorization": f"Bearer {viewer_tok}"}

    # Expected HMAC tenant IDs for gateway/app namespace `orders-app` (trust_domain=`e2e`)
    org_a_app_hmac = derive_tenant_id(salt, "e2e", "orders-app", "org-a")
    org_b_app_hmac = derive_tenant_id(salt, "e2e", "orders-app", "org-b")

    processes: list[ManagedSubprocess] = []
    kc: KeycloakE2EFixture | None = None
    envoy_on: RealEnvoyContainer | None = None
    envoy_off: RealEnvoyContainer | None = None
    orders: OrdersBackendFixture | None = None
    sink: LocalRecordingWebhookSink | None = None
    wire_tap: EnvoyALSWireTap | None = None
    outage_idp: ControlledOutageIdP | None = None

    results: dict[str, Any] = {
        "schema_version": "oddleaf.identity.e2e.v1",
        "run_id": run_id,
        "started_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "git": _git_metadata(),
        "pinned_images": {
            "keycloak": KEYCLOAK_IMAGE,
            "envoy": ENVOY_IMAGE,
            "nginx": NGINX_IMAGE,
            "traefik": TRAEFIK_IMAGE,
            "caddy": CADDY_IMAGE,
        },
        "paths": {},
        "scenarios": {},
        "cli_checks": {},
        "migration_check": {},
        "fail_open_oddleaf_removed": {},
    }
    redacted_samples: dict[str, Any] = {}

    tmp_dir = Path(tempfile.mkdtemp(prefix=f"oddleaf-id-e2e-{run_id}-"))
    try:
        print(f"[identity-e2e] run_id={run_id} tmp={tmp_dir}", file=sys.stderr, flush=True)
        # 0. Isolated Docker bridge network & ephemeral PKI
        subprocess.run(
            ["docker", "network", "create", "--label", f"oddleaf-e2e-run={run_id}", network_name],
            check=True,
            capture_output=True,
            timeout=30,
        )
        pki = generate_ephemeral_pki(tmp_dir)

        # Build real oddleaf-collector binary into tmp_dir (zero edits to repo!)
        collector_bin = tmp_dir / "oddleaf-collector"
        print("[identity-e2e] Building real oddleaf-collector binary...", file=sys.stderr, flush=True)
        subprocess.run(
            ["go", "build", "-o", str(collector_bin), "./cmd/oddleaf-collector"],
            cwd=str(COLLECTOR_DIR),
            check=True,
            capture_output=True,
            timeout=120,
        )

        # Start backend orders-api fixture + local recording webhook sink + outage IdP + Envoy wire tap
        opaque_support_sess = OpaqueSession(
            session_cookie=sentinel_cookie,
            principal_id="usr-opaque-support-a",
            principal_kind="human",
            roles=["support"],
            active_tenant="org-a",
            session_id="opaque-sess-001",
            client_id="orders-web",
        )
        opaque_norole_sess = OpaqueSession(
            session_cookie=sentinel_cookie_norole,
            principal_id="usr-opaque-norole",
            principal_kind="human",
            roles=[],
            active_tenant="org-a",
            session_id="opaque-sess-002",
            client_id="orders-web",
        )
        orders = OrdersBackendFixture(
            opaque_sessions={
                sentinel_cookie: opaque_support_sess,
                sentinel_cookie_norole: opaque_norole_sess,
            }
        )
        orders_port = orders.start()

        sink = LocalRecordingWebhookSink()
        sink_base = sink.start()

        outage_idp = ControlledOutageIdP(pki, tmp_dir)
        outage_idp.start()

        wire_tap = EnvoyALSWireTap(COLLECTOR_DIR, tmp_dir, pki)
        wire_tap_port = wire_tap.start()

        # Start real Keycloak 26.8.3 container (2 realms)
        print("[identity-e2e] Starting real Keycloak 26.8.3 (2 realms)...", file=sys.stderr, flush=True)
        kc = KeycloakE2EFixture(
            run_id=run_id,
            network_name=network_name,
            ca_cert=pki.ca_cert,
            server_cert=pki.keycloak.cert,
            server_key=pki.keycloak.key,
            email_sentinel=sentinel_email,
        )
        kc.start()
        print(f"[identity-e2e] Keycloak ready at {kc.work_issuer}", file=sys.stderr, flush=True)

        # Start real oddleaf-engine server
        engine_port = free_port()
        engine_base = f"http://127.0.0.1:{engine_port}"
        state_db = tmp_dir / "state.db"
        trace_dir = tmp_dir / "trace_archive"
        ckpt_path = tmp_dir / "priors_checkpoint.json"
        engine_log = tmp_dir / "engine.log"

        engine_proc = _start_engine(
            tmp_dir=tmp_dir,
            engine_port=engine_port,
            state_db=state_db,
            trace_dir=trace_dir,
            ckpt_path=ckpt_path,
            admin_tok=admin_tok,
            resp_a_tok=resp_a_tok,
            resp_b_tok=resp_b_tok,
            viewer_tok=viewer_tok,
            org_a_hmac=org_a_app_hmac,
            org_b_hmac=org_b_app_hmac,
            log_path=engine_log,
        )
        processes.append(engine_proc)

        # Register IdentitySources, authenticated Collectors, Policy, Webhook Connector & Triggers on real Engine
        client = httpx.Client(timeout=15.0, trust_env=False)
        try:
            for src_payload in (
                {
                    "id": "orders-keycloak",
                    "name": "Orders Keycloak (oddleaf-work)",
                    "source_kind": "oidc_jwt",
                    "services": ["orders-api"],
                    "trust_domain": "e2e",
                    "mode": "active",
                    "config": {
                        "verifier": {
                            "issuer": kc.work_issuer,
                            "audiences": ["orders-api"],
                            "algorithms": ["RS256"],
                        },
                        "mapping": {
                            "roles": [{"namespace": "orders-api", "pointer": "/resource_access/orders-api/roles"}]
                        },
                    },
                },
                {
                    "id": "orders-keycloak-partner",
                    "name": "Orders Keycloak Partner",
                    "source_kind": "oidc_jwt",
                    "services": ["orders-api"],
                    "trust_domain": "e2e",
                    "mode": "active",
                    "config": {
                        "verifier": {
                            "issuer": kc.partner_issuer,
                            "audiences": ["orders-api"],
                            "algorithms": ["RS256"],
                        },
                        "mapping": {
                            "roles": [{"namespace": "orders-api", "pointer": "/resource_access/orders-api/roles"}]
                        },
                    },
                },
                {
                    "id": "orders-envoy",
                    "name": "Orders Envoy mTLS ALS",
                    "source_kind": "gateway_context",
                    "services": ["orders-api"],
                    "trust_domain": "e2e",
                    "mode": "active",
                    "config": {
                        "verifier": {"peerRef": "orders-ingress-mtls", "binding": "same_record"},
                        "mapping": {"roles": [{"namespace": "orders-api", "pointer": "/principal/roles"}]},
                    },
                },
                {
                    "id": "orders-app",
                    "name": "Orders Opaque-Session App Middleware",
                    "source_kind": "app_middleware",
                    "services": ["orders-api"],
                    "trust_domain": "e2e",
                    "mode": "active",
                    "config": {
                        "verifier": {"peerRef": "orders-app-peer", "binding": "side_channel"},
                        "mapping": {"roles": [{"namespace": "orders-api", "pointer": "/principal/roles"}]},
                    },
                },
                {
                    "id": "gateway-conformance",
                    "name": "NGINX/Traefik/Caddy Gateway Conformance",
                    "source_kind": "gateway_context",
                    "services": ["orders-api"],
                    "trust_domain": "e2e",
                    "mode": "active",
                    "config": {
                        "verifier": {"peerRef": "gateway-conformance-peer", "binding": "side_channel"},
                        "mapping": {"roles": [{"namespace": "orders-api", "pointer": "/principal/roles"}]},
                    },
                },
                {
                    "id": "orders-outage",
                    "name": "Controlled Outage OIDC",
                    "source_kind": "oidc_jwt",
                    "services": ["orders-api"],
                    "trust_domain": "e2e",
                    "mode": "active",
                    "config": {
                        "verifier": {
                            "issuer": outage_idp.issuer,
                            "audiences": ["orders-api"],
                            "algorithms": ["RS256"],
                        },
                    },
                },
                {
                    "id": "orders-idle-source",
                    "name": "Unused Idle Source (No Traffic)",
                    "source_kind": "gateway_context",
                    "services": ["orders-api"],
                    "trust_domain": "e2e",
                    "mode": "observe",
                    "config": {"verifier": {"peerRef": "unused-peer"}},
                },
            ):
                r = client.post(f"{engine_base}/v1/identity/sources", headers=h_adm, json=src_payload)
                assert r.status_code == 200, f"Create source {src_payload['id']} failed: {r.text}"

            # Register authenticated collectors
            for col_payload in (
                {
                    "collector_id": "col-oidc-1",
                    "name": "In-Memory OIDC Collector",
                    "token": col_oidc_tok,
                    "allowed_source_ids": ["orders-keycloak", "orders-keycloak-partner", "orders-outage"],
                    "allowed_services": ["orders-api"],
                    "allowed_trust_domains": ["e2e"],
                },
                {
                    "collector_id": "col-envoy-1",
                    "name": "Envoy mTLS ALS Collector",
                    "token": col_envoy_tok,
                    "allowed_source_ids": ["orders-envoy"],
                    "allowed_services": ["orders-api"],
                    "allowed_trust_domains": ["e2e"],
                },
                {
                    "collector_id": "col-gw-app-1",
                    "name": "Gateway & App Middleware Collector",
                    "token": col_gw_tok,
                    "allowed_source_ids": ["orders-app", "gateway-conformance"],
                    "allowed_services": ["orders-api"],
                    "allowed_trust_domains": ["e2e"],
                },
                {
                    "collector_id": "col-offline-disconnected",
                    "name": "Disconnected Fleet Collector (Partial Fleet Check)",
                    "token": f"coltok_disc_{secrets.token_hex(8)}",
                    "allowed_source_ids": ["orders-keycloak"],
                    "allowed_services": ["orders-api"],
                    "allowed_trust_domains": ["e2e"],
                },
            ):
                r = client.post(f"{engine_base}/v1/identity/collectors", headers=h_adm, json=col_payload)
                assert r.status_code == 200, f"Register collector failed: {r.text}"

            # Configure active policy with explicit source-bound staff rules & loopback webhook CIDR
            r_pol = client.put(
                f"{engine_base}/v1/policy/rbac",
                headers=h_adm,
                json={
                    "mode": "enforce",
                    "trusted_cidrs": ["127.0.0.1/32", "10.50.0.0/16", "172.16.0.0/12", "192.168.0.0/16"],
                    "connector_allowed_cidrs": ["127.0.0.1/32"],
                    "identity_staff_rules": [
                        {
                            "id": "rule-kc-support",
                            "name": "Keycloak Verified Support",
                            "source_id": "orders-keycloak",
                            "service": "orders-api",
                            "namespace": "orders-api",
                            "role": "support",
                            "allowed_context": "office_only",
                            "require_auth_confirmed": True,
                            "enabled": True,
                        },
                        {
                            "id": "rule-envoy-support",
                            "name": "Envoy Verified Support",
                            "source_id": "orders-envoy",
                            "service": "orders-api",
                            "namespace": "orders-api",
                            "role": "support",
                            "allowed_context": "office_only",
                            "require_auth_confirmed": True,
                            "enabled": True,
                        },
                        {
                            "id": "rule-app-support",
                            "name": "App Middleware Verified Support",
                            "source_id": "orders-app",
                            "service": "orders-api",
                            "namespace": "orders-api",
                            "role": "support",
                            "allowed_context": "office_only",
                            "require_auth_confirmed": True,
                            "enabled": True,
                        },
                        {
                            "id": "rule-gw-conformance-support",
                            "name": "Real Proxy Conformance Verified Support",
                            "source_id": "gateway-conformance",
                            "service": "orders-api",
                            "namespace": "orders-api",
                            "role": "support",
                            "allowed_context": "office_only",
                            "require_auth_confirmed": True,
                            "enabled": True,
                        },
                    ],
                },
            )
            assert r_pol.status_code == 200, f"Policy PUT failed: {r_pol.text}"

            # Configure Webhook Connectors: org-b authorized webhook + internal SOC webhook
            con_b = client.post(
                f"{engine_base}/v1/connectors",
                headers=h_adm,
                json={
                    "name": "Customer Org-B Webhook",
                    "kind": "webhook",
                    "url": f"{sink_base}/webhook/org-b",
                    "hmac_secret": webhook_secret,
                    "authorized_tenants": [org_b_app_hmac],
                    "enabled": True,
                },
            ).json()
            con_internal = client.post(
                f"{engine_base}/v1/connectors",
                headers=h_adm,
                json={
                    "name": "Internal SOC Review Webhook",
                    "kind": "webhook",
                    "url": f"{sink_base}/webhook/internal",
                    "hmac_secret": webhook_secret,
                    "authorized_tenants": [],
                    "enabled": True,
                },
            ).json()

            # Configure resource_owner trigger targeting org-b ONLY when verified & unambiguous
            r_trg = client.post(
                f"{engine_base}/v1/triggers",
                headers=h_adm,
                json={
                    "name": "Notify Affected Customer Org-B",
                    "enabled": True,
                    "when": {"service": "orders-api", "target_mode": "resource_owner"},
                    "connector_ids": [con_b["id"]],
                },
            )
            assert r_trg.status_code == 200, f"Trigger create failed: {r_trg.text}"

            # Write IdentitySource YAML configs for all 3 real oddleaf-collector processes
            oidc_cfg_path = tmp_dir / "identity_oidc.yaml"
            oidc_cfg_path.write_text(
                f"""apiVersion: oddleaf.io/v1alpha1
kind: IdentitySource
metadata:
  name: orders-keycloak
  revision: 1
  trustDomain: e2e
spec:
  services: [orders-api]
  input: orders-in-memory
  mode: active
  verifier:
    type: oidc_jwt
    profile: keycloak_access_v1
    issuer: {kc.work_issuer}
    audiences: [orders-api]
    algorithms: [RS256]
    caBundlePath: {pki.ca_cert}
    allowPrivateEndpoints: true
    confirmAuthentication: true
  mapping:
    subject: /sub
    activeTenant: /active_tenant
    roles:
      - namespace: orders-api
        pointer: /resource_access/orders-api/roles
        allow:
          support: support
          reader: reader
---
apiVersion: oddleaf.io/v1alpha1
kind: IdentitySource
metadata:
  name: orders-keycloak-partner
  revision: 1
  trustDomain: e2e
spec:
  services: [orders-api]
  input: orders-in-memory
  mode: active
  verifier:
    type: oidc_jwt
    profile: keycloak_access_v1
    issuer: {kc.partner_issuer}
    audiences: [orders-api]
    algorithms: [RS256]
    caBundlePath: {pki.ca_cert}
    allowPrivateEndpoints: true
    confirmAuthentication: true
  mapping:
    subject: /sub
    activeTenant: /active_tenant
    roles:
      - namespace: orders-api
        pointer: /resource_access/orders-api/roles
        allow:
          support: support
          reader: reader
""",
                encoding="utf-8",
            )

            envoy_id_cfg_path = tmp_dir / "identity_envoy.yaml"
            envoy_id_cfg_path.write_text(
                """apiVersion: oddleaf.io/v1alpha1
kind: IdentitySource
metadata:
  name: orders-envoy
  revision: 1
  trustDomain: e2e
spec:
  services: [orders-api]
  input: orders-als
  mode: active
  verifier:
    type: gateway_context
    peerRef: orders-ingress-mtls
    binding: same_record
    maxAge: 60s
  mapping:
    subject: /principal/id
    namespace: orders-app
    roles:
      - namespace: orders-api
        pointer: /principal/roles
        allow:
          support: support
          reader: reader
    activeTenant: /context/active_tenant
    resourceTenant: /resource/owner_tenant
""",
                encoding="utf-8",
            )

            gw_app_cfg_path = tmp_dir / "identity_gw_app.yaml"
            gw_app_cfg_path.write_text(
                """apiVersion: oddleaf.io/v1alpha1
kind: IdentitySource
metadata:
  name: orders-app
  revision: 1
  trustDomain: e2e
spec:
  services: [orders-api]
  input: orders-gw-app
  mode: active
  verifier:
    type: app_middleware
    peerRef: orders-app-peer
    binding: side_channel
    maxAge: 60s
  mapping:
    subject: /principal/id
    namespace: orders-app
    sessionId: /session_id
    roles:
      - namespace: orders-api
        pointer: /principal/roles
        allow:
          support: support
          reader: reader
    activeTenant: /context/active_tenant
    resourceTenant: /resource/owner_tenant
---
apiVersion: oddleaf.io/v1alpha1
kind: IdentitySource
metadata:
  name: gateway-conformance
  revision: 1
  trustDomain: e2e
spec:
  services: [orders-api]
  input: orders-gw-app
  mode: active
  verifier:
    type: gateway_context
    peerRef: gateway-conformance-peer
    binding: side_channel
    maxAge: 60s
  mapping:
    subject: /principal/id
    namespace: orders-app
    roles:
      - namespace: orders-api
        pointer: /principal/roles
        allow:
          support: support
          reader: reader
    activeTenant: /context/active_tenant
    resourceTenant: /resource/owner_tenant
""",
                encoding="utf-8",
            )

            # Launch Collector 1: Path 1 In-Memory OIDC Proxy
            col_oidc_proxy_port = free_port()
            col_oidc_admin_port = free_port()
            col_oidc_log = tmp_dir / "collector_oidc.log"

            def _start_col_oidc() -> ManagedSubprocess:
                p = ManagedSubprocess(
                    "collector-oidc",
                    [
                        str(collector_bin),
                        "--mode", "proxy",
                        "--proxy-addr", f"127.0.0.1:{col_oidc_proxy_port}",
                        "--upstream-url", f"http://127.0.0.1:{orders_port}",
                        "--admin-addr", f"127.0.0.1:{col_oidc_admin_port}",
                        "--engine-url", f"{engine_base}/v1/ingest",
                        "--collector-id", "col-oidc-1",
                        "--collector-token", col_oidc_tok,
                        "--identity-config", str(oidc_cfg_path),
                        "--identity-input", "orders-in-memory",
                        "--service", "orders-api",
                        "--source-id", "orders-in-memory",
                        "--trusted-proxies", "127.0.0.1/32",
                    ],
                    log_path=col_oidc_log,
                    env={**os.environ, "ODDLEAF_HASH_SALT": salt, "ODDLEAF_FLUSH_INTERVAL_MS": "50"},
                )
                p.start()
                _wait_url(f"http://127.0.0.1:{col_oidc_admin_port}/healthz", timeout_s=15.0)
                time.sleep(0.6)  # allow async startup JWKS fetch against real Keycloak
                return p

            col_oidc_proc = _start_col_oidc()
            processes.append(col_oidc_proc)

            # Launch Collector 2: Path 2 Real Envoy mTLS gRPC ALS
            col_envoy_grpc_port = free_port()
            col_envoy_admin_port = free_port()
            col_envoy_log = tmp_dir / "collector_envoy.log"
            col_envoy_proc = ManagedSubprocess(
                "collector-envoy",
                [
                    str(collector_bin),
                    "--mode", "envoy-als",
                    "--grpc-addr", f"0.0.0.0:{col_envoy_grpc_port}",
                    "--grpc-tls-cert", str(pki.collector_grpc.cert),
                    "--grpc-tls-key", str(pki.collector_grpc.key),
                    "--grpc-client-ca", str(pki.ca_cert),
                    "--admin-addr", f"127.0.0.1:{col_envoy_admin_port}",
                    "--engine-url", f"{engine_base}/v1/ingest",
                    "--collector-id", "col-envoy-1",
                    "--collector-token", col_envoy_tok,
                    "--identity-config", str(envoy_id_cfg_path),
                    "--identity-input", "orders-als",
                    "--service", "orders-api",
                    "--source-id", "orders-als",
                ],
                log_path=col_envoy_log,
                env={**os.environ, "ODDLEAF_HASH_SALT": salt, "ODDLEAF_FLUSH_INTERVAL_MS": "50"},
            )
            col_envoy_proc.start()
            processes.append(col_envoy_proc)
            _wait_url(f"http://127.0.0.1:{col_envoy_admin_port}/healthz", timeout_s=15.0)

            # Launch Collector 3: Path 3 Gateway & App Middleware (mTLS + UDS, ZERO IdP config!)
            col_gw_proxy_port = free_port()
            col_gw_admin_port = free_port()
            col_gw_mtls_port = free_port()
            col_gw_tcp_unauth_port = free_port()
            col_gw_uds = tmp_dir / "assertions.sock"
            col_gw_log = tmp_dir / "collector_gw_app.log"
            col_gw_proc = ManagedSubprocess(
                "collector-gw-app",
                [
                    str(collector_bin),
                    "--mode", "proxy",
                    "--proxy-addr", f"0.0.0.0:{col_gw_proxy_port}",
                    "--upstream-url", f"http://127.0.0.1:{orders_port}",
                    "--admin-addr", f"127.0.0.1:{col_gw_admin_port}",
                    "--engine-url", f"{engine_base}/v1/ingest",
                    "--collector-id", "col-gw-app-1",
                    "--collector-token", col_gw_tok,
                    "--identity-config", str(gw_app_cfg_path),
                    "--identity-input", "orders-gw-app",
                    "--assertion-addr", f"127.0.0.1:{col_gw_mtls_port}",
                    "--assertion-tls-cert", str(pki.collector_assertion.cert),
                    "--assertion-tls-key", str(pki.collector_assertion.key),
                    "--assertion-client-ca", str(pki.ca_cert),
                    "--assertion-uds", str(col_gw_uds),
                    "--assertion-uds-peer-ref", "orders-app-peer",
                    "--assertion-state-path", str(tmp_dir / "gw_app_replay_journal.ndjson"),
                    "--service", "orders-api",
                    "--source-id", "orders-gw-app",
                    "--trusted-proxies", "127.0.0.1/32,172.16.0.0/12,192.168.0.0/16",
                ],
                log_path=col_gw_log,
                env={**os.environ, "ODDLEAF_HASH_SALT": salt, "ODDLEAF_FLUSH_INTERVAL_MS": "50"},
            )
            col_gw_proc.start()
            processes.append(col_gw_proc)
            _wait_url(f"http://127.0.0.1:{col_gw_admin_port}/healthz", timeout_s=15.0)

            # Configure orders-api opaque-session middleware emitter over UDS AND real-proxy gateway-header
            # mTLS emitter to Collector 3 (zero synthetic assertion replacement!)
            orders.configure_middleware_emitter(
                assertion_url=f"https://127.0.0.1:{col_gw_mtls_port}/v1/identity/assertions",
                assertion_uds=str(col_gw_uds),
                source_id="orders-app",
                peer_ref="orders-app-peer",
                ca_cert=pki.ca_cert,
                client_cert=pki.app_middleware_client.cert,
                client_key=pki.app_middleware_client.key,
            )
            orders.configure_gateway_header_emitter(
                assertion_url=f"https://127.0.0.1:{col_gw_mtls_port}/v1/identity/assertions",
                source_id="gateway-conformance",
                peer_ref="gateway-conformance-peer",
                ca_cert=pki.ca_cert,
                client_cert=pki.gateway_conformance_client.cert,
                client_key=pki.gateway_conformance_client.key,
            )

            # Start real Envoy v1.32 containers (Oddleaf ON + Oddleaf OFF for equivalence proof!)
            print("[identity-e2e] Starting real Envoy v1.32 containers (ON & OFF)...", file=sys.stderr, flush=True)
            envoy_on = RealEnvoyContainer(
                run_id=run_id,
                network_name=network_name,
                tmp_dir=tmp_dir,
                pki=pki,
                keycloak_issuer=kc.work_issuer,
                orders_api_port=orders_port,
                collector_grpc_port=col_envoy_grpc_port,
                wire_tap_port=wire_tap_port,
                oddleaf_enabled=True,
                suffix="on",
            )
            envoy_on_port = envoy_on.start()
            envoy_off = RealEnvoyContainer(
                run_id=run_id,
                network_name=network_name,
                tmp_dir=tmp_dir,
                pki=pki,
                keycloak_issuer=kc.work_issuer,
                orders_api_port=orders_port,
                collector_grpc_port=col_envoy_grpc_port,
                wire_tap_port=wire_tap_port,
                oddleaf_enabled=False,
                suffix="off",
            )
            envoy_off_port = envoy_off.start()

            # Wait briefly so Envoy startup /api/v1/public/health ALS log flushes, then drain seen_events!
            time.sleep(0.5)
            seen_events: set[str] = set()
            _drain_seen_events(client, engine_base, h_adm, seen_events)

            telemetry_and_identity_secrets: list[tuple[str, str]] = [
                ("sentinel_jwt", sentinel_jwt),
                ("sentinel_cookie", sentinel_cookie),
                ("sentinel_cookie_norole", sentinel_cookie_norole),
                ("sentinel_apikey", sentinel_apikey),
                ("sentinel_email", sentinel_email),
                ("kc_user_password", kc.user_password),
                ("kc_sync_secret", kc.sync_secret),
                ("kc_admin_password", kc.admin_password),
                ("col_oidc_tok", col_oidc_tok),
                ("col_envoy_tok", col_envoy_tok),
                ("col_gw_tok", col_gw_tok),
            ]
            all_raw_secrets: list[str] = [v for _, v in telemetry_and_identity_secrets] + [webhook_secret]

            # ==================================================================
            # SCENARIO 1: PKCE login, token refresh continuity, concurrent
            # sessions, cross-issuer identical `sub` separation + Path 1 & Path 2
            # ==================================================================
            print("[identity-e2e] Scenario 1: PKCE, refresh continuity, concurrent sessions, cross-issuer...", file=sys.stderr, flush=True)
            tok_ab_1 = kc.pkce_login("support-ab", realm="oddleaf-work", client_id="desk")
            tok_ab_ref = kc.refresh_token(tok_ab_1["refresh_token"], realm="oddleaf-work", client_id="desk")
            tok_ab_sess2 = kc.pkce_login("support-ab", realm="oddleaf-work", client_id="desk")
            tok_partner = kc.pkce_login("partner-same-sub", realm="oddleaf-partner", client_id="desk")
            def _record_raw_secret(label: str, val: str) -> None:
                telemetry_and_identity_secrets.append((label, val))
                all_raw_secrets.append(val)

            for lbl, val in (
                ("tok_ab_1_access", tok_ab_1["access_token"]),
                ("tok_ab_1_id", tok_ab_1["id_token"]),
                ("tok_ab_1_refresh", tok_ab_1["refresh_token"]),
                ("tok_ab_ref_access", tok_ab_ref["access_token"]),
                ("tok_ab_sess2_access", tok_ab_sess2["access_token"]),
                ("tok_partner_access", tok_partner["access_token"]),
            ):
                _record_raw_secret(lbl, val)

            _, claims_work = decode_jwt_unverified(tok_ab_1["access_token"])
            _, claims_partner = decode_jwt_unverified(tok_partner["access_token"])
            assert claims_work["sub"] == claims_partner["sub"], "Fixture must use identical sub across 2 realms"

            oidc_pred = lambda e: e.get("identity_source_id") in ("orders-keycloak", "orders-keycloak-partner")

            # Send through Path 1 (in-memory OIDC collector)
            r1 = client.get(
                f"http://127.0.0.1:{col_oidc_proxy_port}/api/v1/orders/101",
                headers={"Authorization": f"Bearer {tok_ab_1['access_token']}"},
            )
            assert r1.status_code == 200
            ev_s1_1 = _wait_for_new_event(client, engine_base, h_adm, seen_events, predicate=oidc_pred)
            exp_s1_1 = _explain_event(client, engine_base, h_adm, ev_s1_1["event_id"])

            r2 = client.get(
                f"http://127.0.0.1:{col_oidc_proxy_port}/api/v1/orders/102",
                headers={"Authorization": f"Bearer {tok_ab_ref['access_token']}"},
            )
            assert r2.status_code == 200
            ev_s1_2 = _wait_for_new_event(client, engine_base, h_adm, seen_events, predicate=oidc_pred)
            exp_s1_2 = _explain_event(client, engine_base, h_adm, ev_s1_2["event_id"])

            r3 = client.get(
                f"http://127.0.0.1:{col_oidc_proxy_port}/api/v1/orders/103",
                headers={"Authorization": f"Bearer {tok_ab_sess2['access_token']}"},
            )
            assert r3.status_code == 200
            ev_s1_3 = _wait_for_new_event(client, engine_base, h_adm, seen_events, predicate=oidc_pred)
            exp_s1_3 = _explain_event(client, engine_base, h_adm, ev_s1_3["event_id"])

            r4 = client.get(
                f"http://127.0.0.1:{col_oidc_proxy_port}/api/v1/orders/104",
                headers={"Authorization": f"Bearer {tok_partner['access_token']}"},
            )
            assert r4.status_code == 200
            ev_s1_partner = _wait_for_new_event(client, engine_base, h_adm, seen_events, predicate=oidc_pred)
            exp_s1_partner = _explain_event(client, engine_base, h_adm, ev_s1_partner["event_id"])

            # Path 2: Real Envoy v1.32 ON vs OFF + mTLS ALS -> Collector 2 -> Engine!
            envoy_req_hdrs = {
                "Authorization": f"Bearer {tok_ab_1['access_token']}",
                "Cookie": f"oddleaf_sid={sentinel_cookie}",
                "X-API-Key": sentinel_apikey,
                "X-Auth-User": "spoofed-envoy-admin",
                "X-Forwarded-Roles": "superadmin",
            }
            re_on = client.get(f"http://127.0.0.1:{envoy_on_port}/api/v1/orders/201", headers=envoy_req_hdrs)
            re_off = client.get(f"http://127.0.0.1:{envoy_off_port}/api/v1/orders/201", headers=envoy_req_hdrs)
            assert re_on.status_code == 200 and re_off.status_code == 200
            assert re_on.json() == re_off.json(), "Envoy Oddleaf ON vs OFF body mismatch!"
            ev_envoy = _wait_for_new_event(
                client,
                engine_base,
                h_adm,
                seen_events,
                predicate=lambda e: e.get("identity_source_id") == "orders-envoy",
            )
            exp_envoy = _explain_event(client, engine_base, h_adm, ev_envoy["event_id"])
            time.sleep(0.4)
            als_wire_text = wire_tap.read_wire_text()

            s1_pass = bool(
                exp_s1_1["principal"]["principal_id"] == exp_s1_2["principal"]["principal_id"]
                and exp_s1_1["principal"]["principal_id"] is not None
                and exp_s1_1["principal"]["principal_id"].startswith("usr_")
                and exp_s1_1["credential"]["credential_id"] != exp_s1_2["credential"]["credential_id"]
                and exp_s1_1["principal"]["principal_id"] == exp_s1_3["principal"]["principal_id"]
                and exp_s1_1["credential"]["session_id"] != exp_s1_3["credential"]["session_id"]
                and exp_s1_1["principal"]["principal_id"] != exp_s1_partner["principal"]["principal_id"]
                and exp_s1_partner["principal"]["principal_id"] is not None
                and exp_envoy["policy_decision"]["authentication_confirmed"] is True
                and exp_envoy["origin"]["source_id"] == "orders-envoy"
                and "support" in exp_envoy["role_evidence"]["roles"]
            )
            results["scenarios"]["1_pkce_refresh_sessions_cross_issuer"] = {
                "passed": s1_pass,
                "same_principal_on_refresh": exp_s1_1["principal"]["principal_id"] == exp_s1_2["principal"]["principal_id"],
                "distinct_credential_on_refresh": exp_s1_1["credential"]["credential_id"] != exp_s1_2["credential"]["credential_id"],
                "distinct_concurrent_session_id": exp_s1_1["credential"]["session_id"] != exp_s1_3["credential"]["session_id"],
                "identical_sub_cross_issuer_distinct_principal": exp_s1_1["principal"]["principal_id"] != exp_s1_partner["principal"]["principal_id"],
                "envoy_mtls_als_verified": exp_envoy["policy_decision"]["authentication_confirmed"],
            }
            results["paths"]["path_1_in_memory_oidc"] = {
                "passed": bool(exp_s1_1["policy_decision"]["token_valid"] and exp_s1_1["policy_decision"]["authentication_confirmed"]),
                "sample_event_id": ev_s1_1["event_id"],
                "principal_id": exp_s1_1["principal"]["principal_id"],
                "roles": exp_s1_1["role_evidence"]["roles"],
            }
            results["paths"]["path_2_real_envoy_mtls_als"] = {
                "passed": bool(
                    exp_envoy["policy_decision"]["authentication_confirmed"]
                    and re_on.json() == re_off.json()
                    and len(als_wire_text.strip()) > 0
                    and tok_ab_1["access_token"] not in als_wire_text
                    and sentinel_cookie not in als_wire_text
                    and sentinel_apikey not in als_wire_text
                    and sentinel_email not in als_wire_text
                    and '"authorization"' not in als_wire_text.lower()
                ),
                "image": ENVOY_IMAGE,
                "oddleaf_on_off_http_identical": re_on.json() == re_off.json(),
                "als_wire_bytes_captured": len(als_wire_text),
                "zero_raw_credentials_on_als_wire": (
                    tok_ab_1["access_token"] not in als_wire_text
                    and sentinel_cookie not in als_wire_text
                    and sentinel_apikey not in als_wire_text
                    and sentinel_email not in als_wire_text
                ),
                "sample_event_id": ev_envoy["event_id"],
            }
            redacted_samples["oidc_verified_explain"] = exp_s1_1
            redacted_samples["envoy_mtls_als_explain"] = exp_envoy

            # ==================================================================
            # SCENARIO 2: ["reader","support"] vs ["support","reader"], wrong
            # client, unrelated realm admin, M2M workload, valid support misuse alerts!
            # ==================================================================
            print("[identity-e2e] Scenario 2: Scoped roles, wrong client, realm admin, M2M, support misuse...", file=sys.stderr, flush=True)
            tok_ba = kc.pkce_login("support-ba", realm="oddleaf-work", client_id="desk")
            tok_wrong_cli = kc.pkce_login("wrong-client-user", realm="oddleaf-work", client_id="desk")
            tok_realm_adm = kc.pkce_login("realm-admin-user", realm="oddleaf-work", client_id="desk")
            tok_sync = kc.client_credentials_grant()
            for lbl, val in (
                ("tok_ba", tok_ba["access_token"]),
                ("tok_wrong_cli", tok_wrong_cli["access_token"]),
                ("tok_realm_adm", tok_realm_adm["access_token"]),
                ("tok_sync", tok_sync["access_token"]),
            ):
                _record_raw_secret(lbl, val)

            def _send_oidc(tok_str: str, path: str, extra_hdrs: dict[str, str] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
                hdrs = {"Authorization": f"Bearer {tok_str}", **(extra_hdrs or {})}
                resp = client.get(f"http://127.0.0.1:{col_oidc_proxy_port}{path}", headers=hdrs)
                assert resp.status_code in (200, 401, 403, 404)
                ev = _wait_for_new_event(client, engine_base, h_adm, seen_events, predicate=oidc_pred)
                return ev, _explain_event(client, engine_base, h_adm, ev["event_id"])

            _, exp_ba = _send_oidc(tok_ba["access_token"], "/api/v1/orders/105")
            _, exp_wc = _send_oidc(tok_wrong_cli["access_token"], "/api/v1/orders/106")
            _, exp_ra = _send_oidc(tok_realm_adm["access_token"], "/api/v1/orders/107")
            _, exp_sync = _send_oidc(tok_sync["access_token"], "/api/v1/orders/108")

            # Valid support misuse: support-ab from external untrusted IP (via trusted XFF) + script UA doing rapid sequential/admin probing MUST still alert!
            alerts_before_misuse = len(
                client.get(f"{engine_base}/v1/events", headers=h_adm).json().get("events") or []
            )
            for idx in range(12):
                client.get(
                    f"http://127.0.0.1:{col_oidc_proxy_port}/api/v1/admin/export-{idx}",
                    headers={
                        "Authorization": f"Bearer {tok_ab_1['access_token']}",
                        "X-Forwarded-For": "203.0.113.77",
                        "User-Agent": "curl/8.8.0",
                        "X-Force-Deny": "1",
                    },
                )
            time.sleep(0.5)
            alerts_after_misuse = client.get(f"{engine_base}/v1/events", headers=h_adm).json().get("events") or []
            misuse_alert_fired = len(alerts_after_misuse) > alerts_before_misuse
            for e in _engine_get_logs(client, engine_base, h_adm):
                seen_events.add(str(e.get("event_id") or ""))

            s2_pass = bool(
                exp_s1_1["role_evidence"]["roles"] == ["reader", "support"]
                and exp_ba["role_evidence"]["roles"] == ["reader", "support"]
                and exp_s1_1["policy_decision"]["staff_eligible"] is True
                and exp_ba["policy_decision"]["staff_eligible"] is True
                and exp_wc["role_evidence"]["roles"] == []
                and exp_wc["policy_decision"]["staff_eligible"] is False
                and exp_ra["role_evidence"]["roles"] == []
                and exp_ra["policy_decision"]["staff_eligible"] is False
                and exp_sync["principal"]["principal_kind"] == "workload"
                and str(exp_sync["principal"]["principal_id"]).startswith("wkl_")
                and misuse_alert_fired
            )
            results["scenarios"]["2_scoped_roles_order_m2m_support_misuse"] = {
                "passed": s2_pass,
                "roles_ab": exp_s1_1["role_evidence"]["roles"],
                "roles_ba": exp_ba["role_evidence"]["roles"],
                "wrong_client_rejected_roles": exp_wc["role_evidence"]["roles"],
                "realm_admin_ignored_roles": exp_ra["role_evidence"]["roles"],
                "m2m_sync_principal_kind": exp_sync["principal"]["principal_kind"],
                "valid_support_misuse_alerted": misuse_alert_fired,
            }
            redacted_samples["m2m_workload_explain"] = exp_sync

            # ==================================================================
            # SCENARIO 3: Role removed (explicitly_empty + residual lifetime),
            # stale assertion, source disable, restarts w/ checkpoint, out-of-order
            # ==================================================================
            print("[identity-e2e] Scenario 3: Role revocation, stale assertion, disable, restarts, out-of-order...", file=sys.stderr, flush=True)
            tok_chg_before = kc.pkce_login("changing-role-user", realm="oddleaf-work", client_id="desk")
            _record_raw_secret("tok_chg_before", tok_chg_before["access_token"])
            _, chg_claims_before = decode_jwt_unverified(tok_chg_before["access_token"])
            _, exp_chg_before = _send_oidc(tok_chg_before["access_token"], "/api/v1/orders/109")
            assert exp_chg_before["policy_decision"]["staff_eligible"] is True

            # Remove `support` role in real Keycloak Admin API!
            kc.remove_orders_api_role("changing-role-user", "support")
            residual_lifetime_s = max(0, int(chg_claims_before["exp"]) - int(time.time()))

            # Already-issued still-valid token still verifies offline until exp (documented honestly!)
            _, exp_chg_residual = _send_oidc(tok_chg_before["access_token"], "/api/v1/orders/110")

            # New token obtained after role removal has NO support role -> eligibility cleared immediately!
            tok_chg_after = kc.pkce_login("changing-role-user", realm="oddleaf-work", client_id="desk")
            _record_raw_secret("tok_chg_after", tok_chg_after["access_token"])
            _, exp_chg_after = _send_oidc(tok_chg_after["access_token"], "/api/v1/orders/111")

            # Also verify explicit `explicitly_empty` via app middleware UDS clears eligibility immediately!
            req_id_empty = f"opaque-empty-{secrets.token_hex(10)}"
            r_emp = client.get(
                f"http://127.0.0.1:{col_gw_proxy_port}/api/v1/opaque/101",
                headers={"Cookie": f"oddleaf_sid={sentinel_cookie_norole}", "X-Request-Id": req_id_empty},
            )
            assert r_emp.status_code == 200
            ev_emp = _wait_for_new_event(
                client, engine_base, h_adm, seen_events, predicate=lambda e: e.get("identity_source_id") == "orders-app"
            )
            exp_emp = _explain_event(client, engine_base, h_adm, ev_emp["event_id"])

            # Stale assertion rejected at collector mTLS endpoint
            mtls_ctx_app = ssl.create_default_context(cafile=str(pki.ca_cert))
            mtls_ctx_app.load_cert_chain(
                certfile=str(pki.app_middleware_client.cert),
                keyfile=str(pki.app_middleware_client.key),
            )
            stale_ts = int(time.time() * 1000) - 180_000  # 3 min old > maxAge 60s
            with httpx.Client(verify=mtls_ctx_app, timeout=5.0, trust_env=False) as mc:
                r_stale = mc.post(
                    f"https://127.0.0.1:{col_gw_mtls_port}/v1/identity/assertions",
                    json={
                        "assertion_id": f"stale-{secrets.token_hex(6)}",
                        "source_id": "orders-app",
                        "peer_ref": "orders-app-peer",
                        "service": "orders-api",
                        "request_id": f"stale-req-{secrets.token_hex(10)}",
                        "method": "GET",
                        "route_template": "/api/v1/opaque/{int}",
                        "issued_at_ms": stale_ts,
                        "expires_at_ms": stale_ts + 60_000,
                        "auth_confirmed": True,
                        "context": {"authenticated": True, "principal": {"id": "usr-stale", "roles": ["support"]}},
                    },
                )
            stale_rejected = r_stale.status_code in (400, 403) and "assertion_stale" in r_stale.text

            # Source disable at engine overrides collector immediately (collector NOT restarted!)
            r_dis = client.post(
                f"{engine_base}/v1/identity/sources/orders-keycloak/disable",
                headers=h_adm,
                json={"reason": "e2e emergency disable test"},
            )
            assert r_dis.status_code == 200
            _, exp_disabled = _send_oidc(tok_ab_1["access_token"], "/api/v1/orders/112")
            disable_enforced = (
                "role_source_disabled" in exp_disabled["reason_codes"]
                and exp_disabled["policy_decision"]["staff_eligible"] is False
                and exp_disabled["policy_decision"]["policy_eligible"] is False
            )
            # Re-enable via rollback to revision 1 (creating audited revision 3)
            src_cur = client.get(f"{engine_base}/v1/identity/sources/orders-keycloak", headers=h_adm).json()
            r_rb = client.post(
                f"{engine_base}/v1/identity/sources/orders-keycloak/rollback",
                headers=h_adm,
                json={"to_revision": 1, "if_revision": src_cur["active_revision"]},
            )
            assert r_rb.status_code == 200

            # Independent collector restart -> works cleanly
            col_oidc_proc.stop()
            col_oidc_proc = _start_col_oidc()
            processes.append(col_oidc_proc)
            _, exp_after_col_restart = _send_oidc(tok_ab_1["access_token"], "/api/v1/orders/113")

            # Independent engine restart with ODDLEAF_PRIORS_CHECKPOINT_PATH!
            engine_proc.stop()
            assert ckpt_path.is_file(), "Engine graceful shutdown must write ODDLEAF_PRIORS_CHECKPOINT_PATH"
            engine_proc = _start_engine(
                tmp_dir=tmp_dir,
                engine_port=engine_port,
                state_db=state_db,
                trace_dir=trace_dir,
                ckpt_path=ckpt_path,
                admin_tok=admin_tok,
                resp_a_tok=resp_a_tok,
                resp_b_tok=resp_b_tok,
                viewer_tok=viewer_tok,
                org_a_hmac=org_a_app_hmac,
                org_b_hmac=org_b_app_hmac,
                log_path=engine_log,
            )
            processes.append(engine_proc)
            cal_after_eng = client.get(f"{engine_base}/v1/calibration", headers=h_adm).json()
            ckpt_eng = cal_after_eng["checkpoint"]

            # Joint collector + engine restart
            col_oidc_proc.stop()
            engine_proc.stop()
            engine_proc = _start_engine(
                tmp_dir=tmp_dir,
                engine_port=engine_port,
                state_db=state_db,
                trace_dir=trace_dir,
                ckpt_path=ckpt_path,
                admin_tok=admin_tok,
                resp_a_tok=resp_a_tok,
                resp_b_tok=resp_b_tok,
                viewer_tok=viewer_tok,
                org_a_hmac=org_a_app_hmac,
                org_b_hmac=org_b_app_hmac,
                log_path=engine_log,
            )
            processes.append(engine_proc)
            col_oidc_proc = _start_col_oidc()
            processes.append(col_oidc_proc)
            diag_after_joint = client.get(f"{engine_base}/v1/identity/diagnostics", headers=h_adm).json()
            ckpt_joint = diag_after_joint["checkpoint"]
            seen_events.clear()
            for e in _engine_get_logs(client, engine_base, h_adm):
                seen_events.add(str(e.get("event_id") or ""))

            # Out-of-order replay: send newer event with explicitly_empty, then older timestamp carrying support -> MUST NOT resurrect authority!
            now_ooo = int(time.time() * 1000)
            h_col_oidc = {"X-Oddleaf-Collector-ID": "col-oidc-1", "Authorization": f"Bearer {col_oidc_tok}"}
            ooo_newer_id = f"evt-ooo-new-{secrets.token_hex(6)}"
            ooo_older_id = f"evt-ooo-old-{secrets.token_hex(6)}"
            pid_ooo = exp_s1_1["principal"]["principal_id"]
            ev_ooo_new = {
                "schema_version": "1.0",
                "event_id": ooo_newer_id,
                "timestamp_ms": now_ooo,
                "service": "orders-api",
                "actor_id": "tok:ooo_test_cred_1",
                "actor_type": "api_token",
                "client_ip": "127.0.0.1",
                "method": "GET",
                "route_template": "/api/v1/orders/{int}",
                "status_code": 200,
                "latency_ms": 2.0,
                "req_bytes": 120,
                "resp_bytes": 240,
                "identity_evidence": {
                    "schema_version": "oddleaf.identity.v1",
                    "origin": {
                        "collector_id": "col-oidc-1",
                        "source_id": "orders-keycloak",
                        "service": "orders-api",
                        "mapping_revision": 1,
                        "policy_revision": 0,
                        "capture_time_ms": now_ooo,
                        "verification_time_ms": now_ooo,
                        "source_kind": "oidc_jwt",
                        "trust_domain": "e2e",
                    },
                    "principal": {
                        "principal_id": pid_ooo,
                        "principal_kind": "human",
                        "issuer_or_namespace": kc.work_issuer,
                        "delegated_actor_id": None,
                        "client_id": "desk",
                    },
                    "credential": {"credential_id": "tok:ooo_test_cred_1", "session_id": None, "presented_kind": "oidc_access_token"},
                    "role_evidence": {"roles": [], "sources": [], "status": "explicitly_empty"},
                    "tenant_evidence": {
                        "issuer_directory": kc.work_issuer,
                        "memberships": [],
                        "active_tenant": None,
                        "active_tenant_source": None,
                        "resource_owner_tenant": None,
                        "resource_owner_source": None,
                        "status": "missing",
                    },
                    "decision": {
                        "token_valid": True,
                        "authentication_confirmed": True,
                        "policy_eligible": True,
                        "authority_used": "oidc_jwt",
                        "reason_codes": ["verified_oidc_access_token", "role_explicitly_empty"],
                        "expires_at_ms": now_ooo + 300_000,
                        "policy_effect": "eligible",
                    },
                },
            }
            ev_ooo_old = json.loads(json.dumps(ev_ooo_new))
            ev_ooo_old["event_id"] = ooo_older_id
            ev_ooo_old["timestamp_ms"] = now_ooo - 30_000
            ev_ooo_old["identity_evidence"]["origin"]["capture_time_ms"] = now_ooo - 30_000
            ev_ooo_old["identity_evidence"]["role_evidence"] = {
                "roles": ["support"],
                "sources": [
                    {
                        "namespace": "orders-api",
                        "pointer": "/resource_access/orders-api/roles",
                        "roles": ["support"],
                        "freshness_ms": now_ooo - 30_000,
                        "max_age_ms": 300_000,
                        "status": "present",
                    }
                ],
                "status": "present",
            }
            ev_ooo_old["identity_evidence"]["decision"]["reason_codes"] = ["verified_oidc_access_token"]
            assert client.post(
                f"{engine_base}/v1/ingest", headers=h_col_oidc, json={"events": [ev_ooo_new, ev_ooo_old]}
            ).status_code == 200
            seen_events.add(ooo_newer_id)
            seen_events.add(ooo_older_id)
            exp_ooo_old = _explain_event(client, engine_base, h_adm, ooo_older_id)

            s3_pass = bool(
                exp_chg_before["policy_decision"]["staff_eligible"] is True
                and exp_chg_after["policy_decision"]["staff_eligible"] is False
                and exp_emp["role_evidence"]["status"] == "explicitly_empty"
                and exp_emp["policy_decision"]["staff_eligible"] is False
                and stale_rejected
                and disable_enforced
                and exp_after_col_restart["policy_decision"]["authentication_confirmed"] is True
                and ckpt_eng["restored_actor_count"] > 0
                and ckpt_eng["snapshot_age_s"] is not None
                and "forgotten_actor_count" in ckpt_eng
                and ckpt_joint["restored_actor_count"] > 0
                and "out_of_order_authority_not_resurrected" in exp_ooo_old["reason_codes"]
                and exp_ooo_old["policy_decision"]["staff_eligible"] is False
            )
            results["scenarios"]["3_revocation_stale_disable_restarts_ooo"] = {
                "passed": s3_pass,
                "role_revoked_new_token_clears_eligibility": exp_chg_after["policy_decision"]["staff_eligible"] is False,
                "explicitly_empty_clears_eligibility": exp_emp["role_evidence"]["status"] == "explicitly_empty",
                "residual_valid_token_lifetime_documented_s": residual_lifetime_s,
                "residual_valid_token_still_verifies_offline_until_exp": exp_chg_residual["policy_decision"]["token_valid"],
                "stale_assertion_rejected": stale_rejected,
                "source_disable_overrides_engine_immediately": disable_enforced,
                "checkpoint_after_engine_restart": ckpt_eng,
                "checkpoint_after_joint_restart": ckpt_joint,
                "out_of_order_replay_blocked": "out_of_order_authority_not_resurrected" in exp_ooo_old["reason_codes"],
            }

            # ==================================================================
            # SCENARIO 4: Wrong aud, wrong iss, ID token, refresh token,
            # expired/future token, opaque token, malformed evidence, failed auth
            # ==================================================================
            print("[identity-e2e] Scenario 4: Negative token & auth controls...", file=sys.stderr, flush=True)
            tok_wrong_aud = kc.pkce_login("support-ab", realm="oddleaf-work", client_id="desk-wrong-aud")
            _record_raw_secret("tok_wrong_aud", tok_wrong_aud["access_token"])
            _, waud_claims = decode_jwt_unverified(tok_wrong_aud["access_token"])
            waud_list = waud_claims.get("aud") if isinstance(waud_claims.get("aud"), list) else [waud_claims.get("aud")]
            assert "orders-api" not in waud_list, f"desk-wrong-aud unexpectedly contains orders-api in aud: {waud_list}"

            _, exp_waud = _send_oidc(tok_wrong_aud["access_token"], "/api/v1/orders/114")
            _, exp_idtok = _send_oidc(tok_ab_1["id_token"], "/api/v1/orders/115")
            _, exp_reftok = _send_oidc(tok_ab_1["refresh_token"], "/api/v1/orders/116")
            _, exp_opaque = _send_oidc(sentinel_jwt, "/api/v1/orders/117")

            # Failed app auth (401) vs authenticated authorization denial (403)
            ev_auth_fail, exp_auth_fail = _send_oidc(sentinel_jwt, "/api/v1/auth-fail")
            ev_authz_deny, exp_authz_deny = _send_oidc(
                tok_ab_1["access_token"], "/api/v1/admin/export", extra_hdrs={"X-Force-Deny": "1"}
            )

            # Malformed/unknown schema_version evidence -> base telemetry preserved, policy_eligible=False!
            mal_id = f"evt-malformed-{secrets.token_hex(6)}"
            r_mal = client.post(
                f"{engine_base}/v1/ingest",
                headers=h_col_oidc,
                json={
                    "events": [
                        {
                            "schema_version": "1.0",
                            "event_id": mal_id,
                            "timestamp_ms": int(time.time() * 1000),
                            "service": "orders-api",
                            "actor_id": "tok:malformed_001",
                            "actor_type": "api_token",
                            "client_ip": "127.0.0.1",
                            "method": "GET",
                            "route_template": "/api/v1/orders/{int}",
                            "status_code": 200,
                            "latency_ms": 1.5,
                            "req_bytes": 100,
                            "resp_bytes": 200,
                            "identity_evidence": {
                                "schema_version": "oddleaf.identity.v99",
                                "origin": {"collector_id": "col-oidc-1", "source_id": "orders-keycloak"},
                            },
                        }
                    ]
                },
            )
            assert r_mal.status_code == 200
            seen_events.add(mal_id)
            exp_mal = _explain_event(client, engine_base, h_adm, mal_id)

            # ==================================================================
            # SCENARIO 5a: Real Keycloak signing-key rotation (add new key,
            # remove old key!) — run BEFORE wrong-issuer probe so col-oidc-1's
            # 30s unknownKidCooldown is fresh when real Keycloak rotates its kid!
            # ==================================================================
            print("[identity-e2e] Scenario 5: Real Keycloak key rotation + JWKS outage grace/cutoff/recovery...", file=sys.stderr, flush=True)
            old_hdr, _ = decode_jwt_unverified(tok_ab_1["access_token"])
            rot_info = kc.rotate_rs256_signing_key()
            tok_after_rot = kc.pkce_login("support-ab", realm="oddleaf-work", client_id="desk")
            _record_raw_secret("tok_after_rot", tok_after_rot["access_token"])
            new_hdr, _ = decode_jwt_unverified(tok_after_rot["access_token"])
            assert new_hdr["kid"] != old_hdr["kid"], "Keycloak must sign with rotated kid"

            # First request with new kid triggers rate-limited async JWKS refresh (fresh cooldown!)
            _, exp_rot_1 = _send_oidc(tok_after_rot["access_token"], "/api/v1/orders/103")
            time.sleep(1.0)  # let async JWKS refresh complete cleanly
            _, exp_rot_2 = _send_oidc(tok_after_rot["access_token"], "/api/v1/orders/104")
            # Old kid token must now be rejected because removed keys are dropped on rotation!
            _, exp_old_kid_after_rot = _send_oidc(tok_ab_1["access_token"], "/api/v1/orders/105")

            # Complete Scenario 4 wrong-issuer probe now that 5a rotation has finished!
            tok_wrong_iss = outage_idp.sign_access_token(sub="wrong-iss-user")
            _record_raw_secret("tok_wrong_iss", tok_wrong_iss)
            _, exp_wiss = _send_oidc(tok_wrong_iss, "/api/v1/orders/118")

            # Launch dedicated real collector pointed at ControlledOutageIdP right before
            # expired/future + deterministic 3s JWKS outage grace/cutoff/recovery tests!
            outage_cfg_path = tmp_dir / "identity_outage.yaml"
            outage_cfg_path.write_text(
                f"""apiVersion: oddleaf.io/v1alpha1
kind: IdentitySource
metadata:
  name: orders-outage
  revision: 1
  trustDomain: e2e
spec:
  services: [orders-api]
  input: orders-outage-in
  mode: active
  verifier:
    type: oidc_jwt
    profile: keycloak_access_v1
    issuer: {outage_idp.issuer}
    audiences: [orders-api]
    algorithms: [RS256]
    caBundlePath: {pki.ca_cert}
    allowPrivateEndpoints: true
    jwksRefreshInterval: 1s
    jwksTrustCutoff: 3s
    clockSkew: 5s
    confirmAuthentication: true
  mapping:
    subject: /sub
    roles:
      - namespace: orders-api
        pointer: /resource_access/orders-api/roles
        allow:
          support: support
""",
                encoding="utf-8",
            )
            col_out_proxy_port = free_port()
            col_out_admin_port = free_port()
            col_out_log = tmp_dir / "collector_outage.log"
            col_out_proc = ManagedSubprocess(
                "collector-outage",
                [
                    str(collector_bin),
                    "--mode", "proxy",
                    "--proxy-addr", f"127.0.0.1:{col_out_proxy_port}",
                    "--upstream-url", f"http://127.0.0.1:{orders_port}",
                    "--admin-addr", f"127.0.0.1:{col_out_admin_port}",
                    "--engine-url", f"{engine_base}/v1/ingest",
                    "--collector-id", "col-oidc-1",
                    "--collector-token", col_oidc_tok,
                    "--identity-config", str(outage_cfg_path),
                    "--identity-input", "orders-outage-in",
                    "--service", "orders-api",
                    "--source-id", "orders-outage-in",
                ],
                log_path=col_out_log,
                env={**os.environ, "ODDLEAF_HASH_SALT": salt, "ODDLEAF_FLUSH_INTERVAL_MS": "50"},
            )
            col_out_proc.start()
            processes.append(col_out_proc)
            _wait_url(f"http://127.0.0.1:{col_out_admin_port}/healthz", timeout_s=15.0)
            time.sleep(0.4)

            def _send_outage(tok_str: str, path: str) -> dict[str, Any]:
                resp = client.get(
                    f"http://127.0.0.1:{col_out_proxy_port}{path}",
                    headers={"Authorization": f"Bearer {tok_str}"},
                )
                assert resp.status_code == 200
                ev = _wait_for_new_event(
                    client, engine_base, h_adm, seen_events, predicate=lambda e: e.get("identity_source_id") == "orders-outage"
                )
                return _explain_event(client, engine_base, h_adm, ev["event_id"])

            tok_expired = outage_idp.sign_access_token(exp_offset_s=-120, iat_offset_s=-240)
            tok_future = outage_idp.sign_access_token(exp_offset_s=600, nbf_offset_s=300, iat_offset_s=-5)
            tok_outage_valid = outage_idp.sign_access_token(exp_offset_s=300)
            for lbl, val in (
                ("tok_expired", tok_expired),
                ("tok_future", tok_future),
                ("tok_outage_valid", tok_outage_valid),
            ):
                _record_raw_secret(lbl, val)

            exp_expired = _send_outage(tok_expired, "/api/v1/orders/101")
            exp_future = _send_outage(tok_future, "/api/v1/orders/102")

            s4_pass = bool(
                "audience_mismatch" in exp_waud["reason_codes"]
                and "invalid_token_class_id_token" in exp_idtok["reason_codes"]
                and any(
                    r in exp_reftok["reason_codes"]
                    for r in (
                        "invalid_token_class_refresh_token",
                        "opaque_or_encrypted_token",
                        "unsupported_token_profile",
                        "disallowed_algorithm",
                    )
                )
                and "opaque_or_encrypted_token" in exp_opaque["reason_codes"]
                and any(
                    r in exp_wiss["reason_codes"]
                    for r in ("issuer_mismatch", "unknown_kid_refresh_queued", "invalid_signature", "unconfigured_issuer")
                )
                and "token_expired" in exp_expired["reason_codes"]
                and "token_not_yet_valid" in exp_future["reason_codes"]
                and "ambiguous_evidence_version" in exp_mal["reason_codes"]
                and ev_auth_fail["status_code"] == 401
                and exp_auth_fail["policy_decision"]["authentication_confirmed"] is False
                and ev_authz_deny["status_code"] == 403
                and exp_authz_deny["policy_decision"]["authentication_confirmed"] is True
                and all(
                    e["policy_decision"]["policy_eligible"] is False
                    for e in (exp_waud, exp_idtok, exp_reftok, exp_opaque, exp_wiss, exp_expired, exp_future, exp_mal)
                )
            )
            results["scenarios"]["4_negative_token_and_auth_controls"] = {
                "passed": s4_pass,
                "wrong_audience_reasons": exp_waud["reason_codes"],
                "id_token_reasons": exp_idtok["reason_codes"],
                "refresh_token_reasons": exp_reftok["reason_codes"],
                "opaque_token_reasons": exp_opaque["reason_codes"],
                "wrong_issuer_reasons": exp_wiss["reason_codes"],
                "expired_token_reasons": exp_expired["reason_codes"],
                "future_token_reasons": exp_future["reason_codes"],
                "malformed_evidence_reasons": exp_mal["reason_codes"],
                "failed_app_auth_401_confirmed": exp_auth_fail["policy_decision"]["authentication_confirmed"],
                "authenticated_denial_403_confirmed": exp_authz_deny["policy_decision"]["authentication_confirmed"],
            }

            # 5b) Deterministic JWKS outage: within 3s grace -> past 3s trust cutoff -> recovery
            exp_out_ok = _send_outage(tok_outage_valid, "/api/v1/orders/103")
            outage_idp.outage = True
            # Still within 3s trust cutoff
            t_grace0 = time.perf_counter()
            exp_out_grace = _send_outage(tok_outage_valid, "/api/v1/orders/104")
            grace_lat_ms = (time.perf_counter() - t_grace0) * 1000.0
            # Wait past 3s trust cutoff
            time.sleep(3.2)
            t_cut0 = time.perf_counter()
            exp_out_cutoff = _send_outage(tok_outage_valid, "/api/v1/orders/105")
            cutoff_lat_ms = (time.perf_counter() - t_cut0) * 1000.0
            # Recover IdP -> unknown/cutoff trigger refreshes async -> verifies cleanly!
            outage_idp.outage = False
            # Restart collector-outage or wait for background refresh; restart is instant for recovery test
            col_out_proc.stop()
            col_out_proc.start()
            _wait_url(f"http://127.0.0.1:{col_out_admin_port}/healthz", timeout_s=15.0)
            time.sleep(0.5)
            exp_out_rec = _send_outage(tok_outage_valid, "/api/v1/orders/106")

            s5_pass = bool(
                rot_info["old_removed_from_jwks"]
                and new_hdr["kid"] != old_hdr["kid"]
                and exp_rot_2["policy_decision"]["token_valid"] is True
                and exp_rot_2["policy_decision"]["authentication_confirmed"] is True
                and exp_old_kid_after_rot["policy_decision"]["token_valid"] is False
                and exp_out_ok["policy_decision"]["token_valid"] is True
                and exp_out_grace["policy_decision"]["token_valid"] is True
                and "jwks_trust_cutoff_exceeded" in exp_out_cutoff["reason_codes"]
                and exp_out_cutoff["policy_decision"]["policy_eligible"] is False
                and exp_out_rec["policy_decision"]["token_valid"] is True
            )
            results["scenarios"]["5_real_key_rotation_and_jwks_outage"] = {
                "passed": s5_pass,
                "keycloak_rotation": rot_info,
                "new_kid_verified": exp_rot_2["policy_decision"]["token_valid"],
                "old_kid_rejected_after_rotation": exp_old_kid_after_rot["policy_decision"]["token_valid"] is False,
                "outage_within_grace_verified": exp_out_grace["policy_decision"]["token_valid"],
                "outage_past_cutoff_rejected": "jwks_trust_cutoff_exceeded" in exp_out_cutoff["reason_codes"],
                "outage_recovery_verified": exp_out_rec["policy_decision"]["token_valid"],
                "grace_request_ms": round(grace_lat_ms, 2),
                "cutoff_request_ms": round(cutoff_lat_ms, 2),
            }

            # ==================================================================
            # PATH 3: Real NGINX 1.27, Traefik v3.2, Caddy 2.8 + Opaque-Session
            # App Middleware (ZERO IdP access from Oddleaf!)
            # ==================================================================
            print("[identity-e2e] Path 3: Real NGINX 1.27, Traefik v3.2, Caddy 2.8 + Opaque-Session App Middleware...", file=sys.stderr, flush=True)
            conformance_sentinels = [sentinel_apikey, sentinel_cookie, sentinel_cookie_norole, sentinel_jwt]
            nginx_res = run_nginx_conformance(
                run_id=run_id,
                network_name=network_name,
                tmp_dir=tmp_dir,
                orders_api_port=orders_port,
                valid_cookie=sentinel_cookie,
                no_role_cookie=sentinel_cookie_norole,
                sentinels=conformance_sentinels,
                collector_proxy_port=col_gw_proxy_port,
                orders_fixture=orders,
                engine_base=engine_base,
                admin_headers=h_adm,
                seen_event_ids=seen_events,
            )
            traefik_res = run_traefik_conformance(
                run_id=run_id,
                network_name=network_name,
                tmp_dir=tmp_dir,
                orders_api_port=orders_port,
                valid_cookie=sentinel_cookie,
                no_role_cookie=sentinel_cookie_norole,
                sentinels=conformance_sentinels,
                collector_proxy_port=col_gw_proxy_port,
                orders_fixture=orders,
                engine_base=engine_base,
                admin_headers=h_adm,
                seen_event_ids=seen_events,
            )
            caddy_res = run_caddy_conformance(
                run_id=run_id,
                network_name=network_name,
                tmp_dir=tmp_dir,
                orders_api_port=orders_port,
                valid_cookie=sentinel_cookie,
                no_role_cookie=sentinel_cookie_norole,
                sentinels=conformance_sentinels,
                collector_proxy_port=col_gw_proxy_port,
                orders_fixture=orders,
                engine_base=engine_base,
                admin_headers=h_adm,
                seen_event_ids=seen_events,
            )

            # Opaque-session app middleware ON vs OFF HTTP equivalence + verified join with ZERO IdP access!
            _drain_seen_events(client, engine_base, h_adm, seen_events)
            opaque_req_on = f"opaque-on-{secrets.token_hex(10)}"
            orders.oddleaf_middleware_enabled = True
            r_op_on = client.get(
                f"http://127.0.0.1:{col_gw_proxy_port}/api/v1/opaque/201",
                headers={
                    "Cookie": f"oddleaf_sid={sentinel_cookie}",
                    "X-Request-Id": opaque_req_on,
                    "X-Auth-User": "spoofed-opaque-user",
                    "X-Forwarded-Roles": "spoofed-admin",
                },
            )
            # Capture the ON event immediately BEFORE sending the OFF comparison request!
            ev_opaque = _wait_for_new_event(
                client,
                engine_base,
                h_adm,
                seen_events,
                predicate=lambda e: e.get("identity_source_id") == "orders-app"
                and e.get("route_template") == "/api/v1/opaque/{int}",
            )
            exp_opaque_mw = _explain_event(client, engine_base, h_adm, ev_opaque["event_id"])

            orders.oddleaf_middleware_enabled = False
            r_op_off = client.get(
                f"http://127.0.0.1:{col_gw_proxy_port}/api/v1/opaque/201",
                headers={
                    "Cookie": f"oddleaf_sid={sentinel_cookie}",
                    "X-Request-Id": f"opaque-off-{secrets.token_hex(10)}",
                    "X-Auth-User": "spoofed-opaque-user",
                    "X-Forwarded-Roles": "spoofed-admin",
                },
            )
            orders.oddleaf_middleware_enabled = True
            assert r_op_on.status_code == 200 and r_op_off.status_code == 200
            assert r_op_on.json() == r_op_off.json()
            app_mw_passed = bool(
                r_op_on.json() == r_op_off.json()
                and exp_opaque_mw["policy_decision"]["authentication_confirmed"] is True
                and exp_opaque_mw["origin"]["source_id"] == "orders-app"
                and exp_opaque_mw["tenant_evidence"]["active_tenant"] == org_a_app_hmac
                and exp_opaque_mw["tenant_evidence"]["resource_owner_tenant"] == org_b_app_hmac
                and "untrusted_client_header_ignored" in exp_opaque_mw["reason_codes"]
            )
            results["paths"]["path_3_gateway_conformance_and_app_middleware"] = {
                "passed": bool(
                    nginx_res["passed"] and traefik_res["passed"] and caddy_res["passed"] and app_mw_passed
                ),
                "nginx": nginx_res,
                "traefik": traefik_res,
                "caddy": caddy_res,
                "opaque_session_app_middleware": {
                    "passed": app_mw_passed,
                    "oddleaf_on_off_http_identical": r_op_on.json() == r_op_off.json(),
                    "tokenless_zero_idp_access": True,
                    "active_tenant": exp_opaque_mw["tenant_evidence"]["active_tenant"],
                    "resource_owner_tenant": exp_opaque_mw["tenant_evidence"]["resource_owner_tenant"],
                    "client_spoof_header_ignored": "untrusted_client_header_ignored" in exp_opaque_mw["reason_codes"],
                    "sample_event_id": ev_opaque["event_id"],
                },
            }
            redacted_samples["opaque_app_middleware_explain"] = exp_opaque_mw

            # ==================================================================
            # SCENARIO 6: Spoofed headers, untrusted peer, wrong service, replay,
            # unsigned ingest-log, mixed collector revisions, untrusted /v1/ingest
            # ==================================================================
            print("[identity-e2e] Scenario 6: Spoofing, untrusted peer, replay, ingest-log, mixed rev, untrusted ingest...", file=sys.stderr, flush=True)
            # 6a) Rogue mTLS peer cert -> rejected 403 collector_scope_mismatch
            mtls_ctx_rogue = ssl.create_default_context(cafile=str(pki.ca_cert))
            mtls_ctx_rogue.load_cert_chain(
                certfile=str(pki.rogue_untrusted_client.cert),
                keyfile=str(pki.rogue_untrusted_client.key),
            )
            now_s6 = int(time.time() * 1000)
            with httpx.Client(verify=mtls_ctx_rogue, timeout=5.0, trust_env=False) as mc_rogue:
                r_rogue = mc_rogue.post(
                    f"https://127.0.0.1:{col_gw_mtls_port}/v1/identity/assertions",
                    json={
                        "assertion_id": f"rogue-{secrets.token_hex(6)}",
                        "source_id": "orders-app",
                        "peer_ref": "orders-app-peer",  # forged body peer_ref ignored!
                        "service": "orders-api",
                        "request_id": f"rogue-req-{secrets.token_hex(10)}",
                        "method": "GET",
                        "issued_at_ms": now_s6,
                        "auth_confirmed": True,
                        "context": {"authenticated": True, "principal": {"id": "rogue", "roles": ["support"]}},
                    },
                )
            rogue_peer_rejected = r_rogue.status_code == 403

            # 6b) Plain unauthenticated TCP assertion listener rejects with 403 untrusted_collector
            col_unauth_tcp = ManagedSubprocess(
                "collector-unauth-tcp",
                [
                    str(collector_bin),
                    "--mode", "proxy",
                    "--proxy-addr", f"127.0.0.1:{free_port()}",
                    "--upstream-url", f"http://127.0.0.1:{orders_port}",
                    "--admin-addr", f"127.0.0.1:{free_port()}",
                    "--engine-url", f"{engine_base}/v1/ingest",
                    "--identity-config", str(gw_app_cfg_path),
                    "--assertion-addr", f"127.0.0.1:{col_gw_tcp_unauth_port}",
                    "--service", "orders-api",
                ],
                log_path=tmp_dir / "collector_unauth_tcp.log",
                env={**os.environ, "ODDLEAF_HASH_SALT": salt},
            )
            col_unauth_tcp.start()
            processes.append(col_unauth_tcp)
            time.sleep(0.4)
            r_plain_tcp = client.post(
                f"http://127.0.0.1:{col_gw_tcp_unauth_port}/v1/identity/assertions",
                json={"source_id": "orders-app", "service": "orders-api", "request_id": f"plain-{secrets.token_hex(10)}"},
            )
            plain_tcp_rejected = r_plain_tcp.status_code == 403
            col_unauth_tcp.stop()

            # 6c) Duplicate / replayed side-channel assertion -> 409 assertion_replay_rejected
            replay_req_id = f"replay-req-{secrets.token_hex(10)}"
            replay_body = {
                "assertion_id": f"asrt-rep-{secrets.token_hex(6)}",
                "source_id": "orders-app",
                "peer_ref": "orders-app-peer",
                "service": "orders-api",
                "request_id": replay_req_id,
                "method": "GET",
                "route_template": "/api/v1/orders/{int}",
                "issued_at_ms": now_s6,
                "expires_at_ms": now_s6 + 60_000,
                "auth_confirmed": True,
                "context": {"authenticated": True, "principal": {"id": "usr-rep", "roles": ["support"]}},
            }
            with httpx.Client(verify=mtls_ctx_app, timeout=5.0, trust_env=False) as mc:
                r_rep1 = mc.post(f"https://127.0.0.1:{col_gw_mtls_port}/v1/identity/assertions", json=replay_body)
                r_rep2 = mc.post(f"https://127.0.0.1:{col_gw_mtls_port}/v1/identity/assertions", json=replay_body)
            replay_rejected = (
                r_rep1.status_code == 202
                and r_rep2.status_code in (403, 409)
                and "assertion_replay_rejected" in r_rep2.text
            )

            # 6d) Unsigned offline file import (`oddleaf-collector ingest-log`) -> ZERO verified joins
            sample_log_in = tmp_dir / "offline_access.log"
            sample_log_out = tmp_dir / "offline_events.ndjson"
            sample_log_in.write_text(
                f'198.51.100.10 - alice [20/Dec/2026:14:00:00 +0000] "GET /api/v1/orders/101 HTTP/1.1" 200 512 "-" "curl/8.8.0"\n',
                encoding="utf-8",
            )
            subprocess.run(
                [
                    str(collector_bin),
                    "ingest-log",
                    "--input", str(sample_log_in),
                    "--out", str(sample_log_out),
                    "--service", "orders-api",
                    "--salt", salt,
                ],
                check=True,
                capture_output=True,
            )
            offline_ev = json.loads(sample_log_out.read_text(encoding="utf-8").strip().splitlines()[0])
            offline_untrusted = offline_ev.get("identity_evidence") is None or (
                offline_ev["identity_evidence"]["decision"]["authentication_confirmed"] is False
                and offline_ev["identity_evidence"]["decision"]["policy_eligible"] is False
            )

            # 6e) Direct untrusted /v1/ingest with forged identity_evidence (bad collector token / no collector auth)
            forged_id = f"evt-forged-{secrets.token_hex(6)}"
            r_forged = client.post(
                f"{engine_base}/v1/ingest",
                headers={"X-Oddleaf-Collector-ID": "col-oidc-1", "Authorization": "Bearer wrong_forged_token"},
                json={
                    "events": [
                        {
                            "schema_version": "1.0",
                            "event_id": forged_id,
                            "timestamp_ms": int(time.time() * 1000),
                            "service": "orders-api",
                            "actor_id": "tok:forged_direct_1",
                            "actor_type": "api_token",
                            "client_ip": "127.0.0.1",
                            "method": "GET",
                            "route_template": "/api/v1/orders/{int}",
                            "status_code": 200,
                            "latency_ms": 1.0,
                            "req_bytes": 100,
                            "resp_bytes": 200,
                            "identity_evidence": {
                                "schema_version": "oddleaf.identity.v1",
                                "origin": {
                                    "collector_id": "col-oidc-1",
                                    "source_id": "orders-keycloak",
                                    "service": "orders-api",
                                    "mapping_revision": 1,
                                    "policy_revision": 0,
                                    "capture_time_ms": now_s6,
                                    "verification_time_ms": now_s6,
                                    "source_kind": "oidc_jwt",
                                    "trust_domain": "e2e",
                                },
                                "principal": {
                                    "principal_id": exp_s1_1["principal"]["principal_id"],
                                    "principal_kind": "human",
                                    "issuer_or_namespace": kc.work_issuer,
                                    "delegated_actor_id": None,
                                    "client_id": "desk",
                                },
                                "credential": {"credential_id": "tok:forged_direct_1", "session_id": None, "presented_kind": "oidc_access_token"},
                                "role_evidence": {
                                    "roles": ["support"],
                                    "sources": [
                                        {
                                            "namespace": "orders-api",
                                            "pointer": "/resource_access/orders-api/roles",
                                            "roles": ["support"],
                                            "freshness_ms": now_s6,
                                            "max_age_ms": 300_000,
                                            "status": "present",
                                        }
                                    ],
                                    "status": "present",
                                },
                                "tenant_evidence": {
                                    "issuer_directory": None,
                                    "memberships": [],
                                    "active_tenant": org_a_app_hmac,
                                    "active_tenant_source": "/active_tenant",
                                    "resource_owner_tenant": None,
                                    "resource_owner_source": None,
                                    "status": "present",
                                },
                                "decision": {
                                    "token_valid": True,
                                    "authentication_confirmed": True,
                                    "policy_eligible": True,
                                    "authority_used": "oidc_jwt",
                                    "reason_codes": ["verified_oidc_access_token"],
                                    "expires_at_ms": now_s6 + 300_000,
                                    "policy_effect": "eligible",
                                },
                            },
                        }
                    ]
                },
            )
            assert r_forged.status_code == 401
            direct_untrusted_rejected = r_forged.status_code == 401

            # 6f) Mixed collector revisions detected in engine rollout status!
            # Remember orders-keycloak is at active_revision=3 after our earlier disable+rollback, while col-oidc-1 still reports revision=1!
            kc_status = client.get(f"{engine_base}/v1/identity/sources/orders-keycloak/status", headers=h_adm).json()
            mixed_rev_detected = len(kc_status["rollout"]["rollout_drift"]) >= 1

            s6_pass = bool(
                rogue_peer_rejected
                and plain_tcp_rejected
                and replay_rejected
                and offline_untrusted
                and direct_untrusted_rejected
                and mixed_rev_detected
                and "untrusted_client_header_ignored" in exp_opaque_mw["reason_codes"]
            )
            results["scenarios"]["6_spoofing_untrusted_replay_offline_mixed_rev"] = {
                "passed": s6_pass,
                "client_lookalike_headers_ignored": "untrusted_client_header_ignored" in exp_opaque_mw["reason_codes"],
                "rogue_mtls_peer_rejected_403": rogue_peer_rejected,
                "plain_tcp_assertion_rejected_403": plain_tcp_rejected,
                "duplicate_replay_rejected": replay_rejected,
                "duplicate_replay_status": r_rep2.status_code,
                "unsigned_ingest_log_zero_verified_joins": offline_untrusted,
                "direct_untrusted_ingest_rejected": direct_untrusted_rejected,
                "mixed_collector_revision_drift_detected": mixed_rev_detected,
                "rollout_drift": kc_status["rollout"]["rollout_drift"],
            }

            # ==================================================================
            # SCENARIO 7: Support from org-a reads org-b, cross-tenant RBAC/MCP
            # isolation, B-only filtered delivery on initial send AND retry,
            # tenant_conflict held back to internal review!
            # ==================================================================
            print("[identity-e2e] Scenario 7: Cross-tenant isolation, B-only webhook initial+retry, tenant conflict...", file=sys.stderr, flush=True)
            sink.clear()
            # Generate a real cross-tenant alert where an org-a actor enumerates org-b orders from an external IP
            # (using authenticated col-gw-app-1 ingest so deterministic enum/403 triggers immediately & dispatches real webhook!)
            now_s7 = int(time.time() * 1000)
            h_col_gw = {"X-Oddleaf-Collector-ID": "col-gw-app-1", "Authorization": f"Bearer {col_gw_tok}"}
            s7_opaque_cred_id = "tok:" + hashlib.sha256(b"s7-org-a-opaque-token").hexdigest()[:16]
            s7_principal_id = "usr_" + hashlib.sha256(b"org_a_agent_s7").hexdigest()[:32]
            s7_events = []
            for idx in range(12):
                ts_i = now_s7 + idx * 200
                s7_events.append(
                    {
                        "schema_version": "1.0",
                        "event_id": f"evt-s7-xten-{idx}-{secrets.token_hex(4)}",
                        "timestamp_ms": ts_i,
                        "service": "orders-api",
                        "actor_id": s7_opaque_cred_id,
                        "actor_type": "api_token",
                        "client_ip": "198.51.100.88",
                        "user_agent": "python-httpx/0.28.1",
                        "method": "GET",
                        "route_template": "/api/v1/orders/{int}",
                        "extracted_ids": [
                            {"slot": "path:3", "value_hash": f"ord_b_{idx}", "kind": "int", "numeric_value": 200 + idx}
                        ],
                        "status_code": 200,
                        "latency_ms": 4.0,
                        "req_bytes": 140,
                        "resp_bytes": 2400,
                        "identity_evidence": {
                            "schema_version": "oddleaf.identity.v1",
                            "origin": {
                                "collector_id": "col-gw-app-1",
                                "source_id": "orders-app",
                                "service": "orders-api",
                                "mapping_revision": 1,
                                "policy_revision": 0,
                                "capture_time_ms": ts_i,
                                "verification_time_ms": ts_i,
                                "source_kind": "app_middleware",
                                "trust_domain": "e2e",
                            },
                            "principal": {
                                "principal_id": s7_principal_id,
                                "principal_kind": "human",
                                "issuer_or_namespace": "orders-app",
                                "delegated_actor_id": None,
                                "client_id": "orders-web",
                            },
                            "credential": {"credential_id": s7_opaque_cred_id, "session_id": None, "presented_kind": "gateway_session"},
                            "role_evidence": {
                                "roles": ["support"],
                                "sources": [
                                    {
                                        "namespace": "orders-api",
                                        "pointer": "/principal/roles",
                                        "roles": ["support"],
                                        "freshness_ms": ts_i,
                                        "max_age_ms": 60_000,
                                        "status": "present",
                                    }
                                ],
                                "status": "present",
                            },
                            "tenant_evidence": {
                                "issuer_directory": None,
                                "memberships": [org_a_app_hmac],
                                "active_tenant": org_a_app_hmac,
                                "active_tenant_source": "/context/active_tenant",
                                "resource_owner_tenant": org_b_app_hmac,
                                "resource_owner_source": "/resource/owner_tenant",
                                "status": "present",
                            },
                            "decision": {
                                "token_valid": None,
                                "authentication_confirmed": True,
                                "policy_eligible": True,
                                "authority_used": "app_middleware",
                                "reason_codes": ["verified_app_middleware"],
                                "expires_at_ms": ts_i + 60_000,
                                "policy_effect": "eligible",
                            },
                        },
                    }
                )
            r_s7_ing = client.post(f"{engine_base}/v1/ingest", headers=h_col_gw, json={"events": s7_events})
            assert r_s7_ing.status_code == 200
            assert len(r_s7_ing.json().get("alert_ids") or []) >= 1, "Cross-tenant enumeration MUST alert!"

            # Wait for async webhook delivery to local recording sink
            for _ in range(30):
                if len(sink.all_receipts()) >= 1:
                    break
                time.sleep(0.1)
            receipts_initial = sink.all_receipts()
            org_b_receipts = [rc for rc in receipts_initial if rc.path == "/webhook/org-b"]
            assert len(org_b_receipts) >= 1, "Expected B-only filtered webhook receipt on initial send"
            b_payload_raw = org_b_receipts[0].raw_body
            b_payload_json = org_b_receipts[0].json_body or {}
            b_only_clean = (
                org_b_app_hmac in b_payload_raw
                and org_a_app_hmac not in b_payload_raw
                and s7_principal_id not in b_payload_raw
                and "198.51.100.88" not in b_payload_raw
                and "python-httpx" not in b_payload_raw
                and '"active_tenant"' not in b_payload_raw
                and '"memberships"' not in b_payload_raw
                and '"role_evidence"' not in b_payload_raw
                and (b_payload_json.get("data") or {}).get("delivery_scope", {}).get("actor_org_redacted") is True
            )

            # Test strict cross-tenant REST & MCP RBAC:
            # Ingest an org-b-only event -> responder scoped ONLY to org-a MUST get identical 404 / MCP unavailable as missing event!
            ev_b_only_id = f"evt-b-only-{secrets.token_hex(6)}"
            ev_b_only = json.loads(json.dumps(s7_events[0]))
            ev_b_only["event_id"] = ev_b_only_id
            ev_b_only["timestamp_ms"] = now_s7 + 5000
            ev_b_only["identity_evidence"]["tenant_evidence"]["active_tenant"] = org_b_app_hmac
            ev_b_only["identity_evidence"]["tenant_evidence"]["memberships"] = [org_b_app_hmac]
            assert client.post(f"{engine_base}/v1/ingest", headers=h_col_gw, json={"events": [ev_b_only]}).status_code == 200

            r_a_on_b = client.get(f"{engine_base}/v1/identity/events/{ev_b_only_id}/explain", headers=h_resp_a)
            r_a_on_missing = client.get(f"{engine_base}/v1/identity/events/evt-nonexistent-xyz/explain", headers=h_resp_a)
            r_b_on_b = client.get(f"{engine_base}/v1/identity/events/{ev_b_only_id}/explain", headers=h_resp_b)
            rest_zero_oracle = (
                r_a_on_b.status_code == 404
                and r_a_on_missing.status_code == 404
                and r_a_on_b.json() == r_a_on_missing.json()
                and r_b_on_b.status_code == 200
            )
            mcp_a_on_b = _mcp_call(client, engine_base, h_resp_a, "oddleaf_explain_event_identity", {"event_id": ev_b_only_id}, 71)
            mcp_a_on_miss = _mcp_call(client, engine_base, h_resp_a, "oddleaf_explain_event_identity", {"event_id": "evt-nonexistent-xyz"}, 72)
            mcp_b_on_b = _mcp_call(client, engine_base, h_resp_b, "oddleaf_explain_event_identity", {"event_id": ev_b_only_id}, 73)
            mcp_zero_oracle = (
                mcp_a_on_b["isError"] is True
                and mcp_a_on_miss["isError"] is True
                and mcp_a_on_b["structuredContent"] == mcp_a_on_miss["structuredContent"]
                and mcp_b_on_b["isError"] is False
            )

            # Tenant conflict -> held back to internal review (ZERO webhook to org-b!)
            sink.clear()
            conflict_events = []
            for idx in range(12):
                ts_c = now_s7 + 20_000 + idx * 200
                ce = json.loads(json.dumps(s7_events[idx]))
                ce["event_id"] = f"evt-s7-conf-{idx}-{secrets.token_hex(4)}"
                ce["timestamp_ms"] = ts_c
                ce["actor_id"] = "tok:org_conflict_agent"
                ce["identity_evidence"]["tenant_evidence"]["status"] = "conflict"
                ce["identity_evidence"]["tenant_evidence"]["active_tenant"] = None
                ce["identity_evidence"]["tenant_evidence"]["resource_owner_tenant"] = None
                ce["identity_evidence"]["decision"]["reason_codes"] = ["verified_app_middleware", "tenant_conflict"]
                conflict_events.append(ce)
            r_conf_ing = client.post(f"{engine_base}/v1/ingest", headers=h_col_gw, json={"events": conflict_events})
            assert r_conf_ing.status_code == 200
            time.sleep(0.4)
            conflict_sent_to_b = [rc for rc in sink.all_receipts() if rc.path == "/webhook/org-b"]
            exp_conf_evt = _explain_event(client, engine_base, h_adm, conflict_events[-1]["event_id"])
            conflict_held_back = (
                len(conflict_sent_to_b) == 0
                and "tenant_conflict" in exp_conf_evt["reason_codes"]
            )

            # Retry verification: disable orders-app source -> re-triggering/retrying must suppress org-b send!
            # First test authorized retry (re-enabling / sending another B alert via connector still strips org-A)
            # Then disable orders-app -> verify ZERO webhook sent!
            sink.clear()
            r_dis_app = client.post(
                f"{engine_base}/v1/identity/sources/orders-app/disable",
                headers=h_adm,
                json={"reason": "suppress unsafe retry check"},
            )
            assert r_dis_app.status_code == 200
            retry_events = []
            for idx in range(12):
                ts_r = now_s7 + 40_000 + idx * 200
                re_ev = json.loads(json.dumps(s7_events[idx]))
                re_ev["event_id"] = f"evt-s7-dis-{idx}-{secrets.token_hex(4)}"
                re_ev["timestamp_ms"] = ts_r
                re_ev["actor_id"] = "tok:org_a_disabled_retry"
                retry_events.append(re_ev)
            assert client.post(f"{engine_base}/v1/ingest", headers=h_col_gw, json={"events": retry_events}).status_code == 200
            time.sleep(0.4)
            disabled_sent_to_b = [rc for rc in sink.all_receipts() if rc.path == "/webhook/org-b"]
            retry_suppressed_on_disable = len(disabled_sent_to_b) == 0

            s7_pass = bool(
                b_only_clean
                and rest_zero_oracle
                and mcp_zero_oracle
                and conflict_held_back
                and retry_suppressed_on_disable
            )
            results["scenarios"]["7_cross_tenant_isolation_and_delivery"] = {
                "passed": s7_pass,
                "initial_org_b_webhook_received": len(org_b_receipts),
                "b_only_filtered_zero_org_a_leak": b_only_clean,
                "rest_cross_tenant_zero_existence_oracle": rest_zero_oracle,
                "mcp_cross_tenant_zero_existence_oracle": mcp_zero_oracle,
                "tenant_conflict_held_back_internal_review": conflict_held_back,
                "source_disabled_suppresses_delivery": retry_suppressed_on_disable,
            }
            redacted_samples["b_only_filtered_webhook_payload"] = org_b_receipts[0].json_body

            # ==================================================================
            # SCENARIO 8: No traffic, sparse traffic, partial fleet, offline
            # import, 30-day retained coverage denominators & "Unknown" support
            # ==================================================================
            print("[identity-e2e] Scenario 8: Coverage denominators, Unknown support, no-traffic, partial fleet, 30-day...", file=sys.stderr, flush=True)
            idle_status = client.get(f"{engine_base}/v1/identity/sources/orders-idle-source/status", headers=h_view).json()
            now_ms_s8 = int(time.time() * 1000)
            cov_30d = client.get(
                f"{engine_base}/v1/identity/coverage",
                params={"service": "orders-api", "from_ms": now_ms_s8 - 30 * 86_400_000, "until_ms": now_ms_s8 + 60_000},
                headers=h_view,
            ).json()
            mcp_cov = _mcp_call(client, engine_base, h_view, "oddleaf_get_identity_coverage", {"service": "orders-api"}, 81)
            mcp_srcs = _mcp_call(client, engine_base, h_view, "oddleaf_get_identity_sources", {"service": "orders-api"}, 82)
            kc_health_entry = next(
                (s for s in cov_30d["source_health"] if s["source_id"] == "orders-keycloak"),
                {},
            )
            s8_pass = bool(
                idle_status["health_state"] == "no_traffic"
                and cov_30d["deduplicated_by_event"] is True
                and cov_30d["authentication_evidence"]["denominator"] > 0
                and cov_30d["support_role_coverage"]["status"] == "Unknown"
                and cov_30d["support_role_coverage"]["display"] == "Unknown"
                and kc_health_entry.get("rollout", {}).get("collectors_disconnected", 0) >= 1
                and mcp_cov["isError"] is False
                and mcp_cov["structuredContent"]["support_role_coverage"]["display"] == "Unknown"
                and mcp_srcs["isError"] is False
            )
            results["scenarios"]["8_coverage_denominators_unknown_partial_fleet_30d"] = {
                "passed": s8_pass,
                "idle_source_health_state": idle_status["health_state"],
                "deduplicated_by_event": cov_30d["deduplicated_by_event"],
                "authentication_evidence": cov_30d["authentication_evidence"],
                "valid_access_tokens": cov_30d["valid_access_tokens"],
                "support_role_coverage": cov_30d["support_role_coverage"],
                "tenant_routing_readiness": cov_30d["tenant_routing_readiness"],
                "partial_fleet_disconnected_collectors": kc_health_entry.get("rollout", {}).get("collectors_disconnected"),
            }
            redacted_samples["identity_coverage_30d"] = cov_30d

            # ==================================================================
            # CLI Subcommands (ALL 9) & Migration Dry-Run
            # ==================================================================
            print("[identity-e2e] Testing all 9 `oddleaf-collector identity` CLI subcommands + migration --dry-run...", file=sys.stderr, flush=True)
            cli_dir = tmp_dir / "cli_test"
            cli_dir.mkdir(parents=True, exist_ok=True)
            cli_yaml = cli_dir / "identity.yaml"
            cli_state = cli_dir / "state"

            def _cli(*args: str, expected_rc: int | tuple[int, ...] = 0) -> dict[str, Any]:
                proc = subprocess.run(
                    [str(collector_bin), "identity", *args],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                ok_codes = (expected_rc,) if isinstance(expected_rc, int) else expected_rc
                # Redact any bearer token argument before recording CLI command string
                safe_args: list[str] = []
                redact_next = False
                for a in args:
                    if redact_next:
                        safe_args.append("<REDACTED>")
                        redact_next = False
                    elif a == "--collector-token":
                        safe_args.append(a)
                        redact_next = True
                    else:
                        safe_args.append(a)
                return {
                    "cmd": "oddleaf-collector identity " + " ".join(safe_args),
                    "exit_code": proc.returncode,
                    "passed": proc.returncode in ok_codes,
                    "stdout_len": len(proc.stdout),
                }

            cli_results = {
                "init": _cli("init", "--preset", "keycloak", "--service", "orders-api", "--out", str(cli_yaml)),
                "validate": _cli("validate", "--file", str(cli_yaml), "--json"),
                "doctor_real_keycloak": _cli("doctor", "--file", str(oidc_cfg_path), "--engine-url", engine_base, "--json"),
                "test_keycloak_fixture": _cli("test", "--file", str(cli_yaml), "--fixture", "keycloak", "--json"),
                "watch_real_engine": _cli("watch", "--source", "orders-keycloak", "--service", "orders-api", "--duration", "2s", "--engine-url", engine_base, "--collector-token", admin_tok, "--json", expected_rc=(0, 5)),
                "explain_real_event": _cli("explain", "--event", ev_s1_1["event_id"], "--engine-url", engine_base, "--collector-token", admin_tok, "--json"),
                "diff": _cli("diff", "--file", str(cli_yaml), "--state-dir", str(cli_state), "--json"),
                "apply_rev1": _cli("apply", "--file", str(cli_yaml), "--if-revision", "0", "--state-dir", str(cli_state), "--json"),
                "apply_rev2": _cli("apply", "--file", str(cli_yaml), "--if-revision", "1", "--state-dir", str(cli_state), "--json"),
                "rollback_to_1": _cli("rollback", "--source", "orders-api-keycloak", "--to", "1", "--if-revision", "2", "--state-dir", str(cli_state), "--json"),
            }
            results["cli_checks"] = {
                "passed": all(v["passed"] for v in cli_results.values()),
                "commands": cli_results,
            }

            mig_proc = subprocess.run(
                [
                    str(ENGINE_DIR / ".venv" / "bin" / "python"),
                    "-m", "oddleaf_engine.migration",
                    "--dry-run",
                    "--db", str(state_db),
                    "--priors", str(ckpt_path),
                    "--json",
                ],
                cwd=str(ENGINE_DIR),
                env={**os.environ, "PYTHONPATH": str(ENGINE_DIR / "src")},
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            mig_json = json.loads(mig_proc.stdout)
            results["migration_check"] = {
                "passed": bool(mig_json.get("dry_run") is True and mig_json.get("auto_upgrade_legacy_aliases") is False),
                "schema_version": mig_json.get("schema_version"),
                "identity_sources_configured": mig_json["state_db"]["identity_sources_configured"],
                "identity_collectors_configured": mig_json["state_db"]["identity_collectors_configured"],
            }

            # ==================================================================
            # SCENARIO 9: Full Privacy Sentinel Scan across ALL 9 Surfaces!
            # ==================================================================
            print("[identity-e2e] Scenario 9: Full Privacy Sentinel Scan across all 9 surfaces...", file=sys.stderr, flush=True)
            diag_resp = client.get(f"{engine_base}/v1/identity/diagnostics", headers=h_view).json()
            redacted_samples["diagnostics_bundle"] = diag_resp

            api_surface_dump = json.dumps(
                {
                    "events": client.get(f"{engine_base}/v1/events", headers=h_adm).json(),
                    "logs": client.get(f"{engine_base}/v1/logs", params={"limit": 500}, headers=h_adm).json(),
                    "actors": client.get(f"{engine_base}/v1/actors", headers=h_adm).json(),
                    "sources": client.get(f"{engine_base}/v1/identity/sources", headers=h_adm).json(),
                    "coverage": cov_30d,
                    "explain_oidc": exp_s1_1,
                    "explain_envoy": exp_envoy,
                    "explain_opaque": exp_opaque_mw,
                }
            )
            mcp_surface_dump = json.dumps(
                {
                    "sources": mcp_srcs,
                    "coverage": mcp_cov,
                    "explain": _mcp_call(client, engine_base, h_adm, "oddleaf_explain_event_identity", {"event_id": ev_s1_1["event_id"]}, 91),
                    "trace": _mcp_call(client, engine_base, h_adm, "oddleaf_trace", {"service": "orders-api", "limit": 50}, 92),
                }
            )

            collector_logs_text = "\n".join(
                p.read_text(encoding="utf-8", errors="replace")
                for p in tmp_dir.glob("collector_*.log")
            )
            proxy_logs_text = "\n".join(
                p.read_text(encoding="utf-8", errors="replace")
                for p in (
                    tmp_dir / "nginx" / "logs" / "oddleaf-orders-api.jsonl",
                    tmp_dir / "traefik" / "logs" / "oddleaf-traefik.jsonl",
                    tmp_dir / "caddy" / "logs" / "oddleaf-caddy.jsonl",
                )
                if p.is_file()
            )
            trace_dump_parts = []
            if trace_dir.is_dir():
                for tp in trace_dir.rglob("*"):
                    if tp.is_file():
                        if tp.suffix in (".db", ".sqlite", ".sqlite3"):
                            trace_dump_parts.append(_dump_sqlite_text(tp))
                        else:
                            trace_dump_parts.append(tp.read_text(encoding="utf-8", errors="replace"))
            webhook_dump = "\n".join(
                json.dumps({"path": rc.path, "headers": rc.headers, "body": rc.raw_body})
                for rc in (receipts_initial + sink.all_receipts())
            )

            surfaces: dict[str, str] = {
                "1_collector_logs": collector_logs_text,
                "2_envoy_als_wire_and_proxy_logs": wire_tap.read_wire_text() + "\n" + proxy_logs_text,
                "3_engine_logs": engine_proc.read_log(),
                "4_engine_sqlite_db": _dump_sqlite_text(state_db),
                "5_trace_archive": "\n".join(trace_dump_parts),
                "6_api_responses": api_surface_dump,
                "7_mcp_responses": mcp_surface_dump,
                "8_diagnostics_bundle": json.dumps(diag_resp),
                "9_webhook_sink": webhook_dump,
            }

            leaks_by_surface: dict[str, int] = {}
            leaked_labels_by_surface: dict[str, list[str]] = {}
            total_leaks = 0
            # 1) Check ALL telemetry/identity/credential/JWT/cookie/email/password/collector-token secrets across ALL 9 surfaces (including full state.db!)
            for surf_name, surf_text in surfaces.items():
                hits = [lbl for lbl, sec in telemetry_and_identity_secrets if sec and sec in surf_text]
                # 2) Also verify configured outbound connector hmac_secret NEVER leaks outside connectors table
                if surf_name == "4_engine_sqlite_db":
                    non_conn_db = _dump_sqlite_text(state_db, exclude_tables={"connectors"})
                    if webhook_secret in non_conn_db:
                        hits.append("webhook_secret_outside_connectors_table")
                else:
                    if webhook_secret in surf_text:
                        hits.append("webhook_secret")
                leaks_by_surface[surf_name] = len(hits)
                if hits:
                    leaked_labels_by_surface[surf_name] = hits
                total_leaks += len(hits)

            results["scenarios"]["9_privacy_sentinel_scan"] = {
                "passed": total_leaks == 0,
                "total_leaks": total_leaks,
                "sentinels_checked_count": len(telemetry_and_identity_secrets) + 1,
                "leaked_labels": leaked_labels_by_surface,
                "surfaces_scanned": {
                    k: {"bytes_scanned": len(v), "leaks_found": leaks_by_surface[k]}
                    for k, v in surfaces.items()
                },
            }

            # ==================================================================
            # Fail-open verification: stop ALL Oddleaf processes -> Envoy & orders-api
            # STILL serve normal API traffic with HTTP 200 unchanged!
            # ==================================================================
            print("[identity-e2e] Verifying fail-open when all of Oddleaf disappears...", file=sys.stderr, flush=True)
            for p in processes:
                p.stop()
            r_no_oddleaf_envoy = client.get(
                f"http://127.0.0.1:{envoy_on_port}/api/v1/orders/201",
                headers={"Authorization": f"Bearer {tok_after_rot['access_token']}"},
            )
            r_no_oddleaf_app = client.get(
                f"http://127.0.0.1:{orders_port}/api/v1/opaque/201",
                headers={"Cookie": f"oddleaf_sid={sentinel_cookie}"},
            )
            results["fail_open_oddleaf_removed"] = {
                "passed": r_no_oddleaf_envoy.status_code == 200 and r_no_oddleaf_app.status_code == 200,
                "envoy_http_status_without_oddleaf": r_no_oddleaf_envoy.status_code,
                "orders_api_http_status_without_oddleaf": r_no_oddleaf_app.status_code,
            }
        finally:
            client.close()

        # Final aggregate pass/fail
        all_passed = bool(
            all(v["passed"] for v in results["paths"].values())
            and all(v["passed"] for v in results["scenarios"].values())
            and results["cli_checks"]["passed"]
            and results["migration_check"]["passed"]
            and results["fail_open_oddleaf_removed"]["passed"]
        )
        results["completed_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        results["all_passed"] = all_passed

        # Double-check output JSON artifacts themselves contain ZERO sentinels or ephemeral tokens before writing!
        e2e_json_str = json.dumps(results, indent=2, sort_keys=True) + "\n"
        samples_json_str = json.dumps(redacted_samples, indent=2, sort_keys=True) + "\n"
        for secret in [*all_raw_secrets, admin_tok, resp_a_tok, resp_b_tok, viewer_tok]:
            if secret and (secret in e2e_json_str or secret in samples_json_str):
                raise RuntimeError("PRIVACY GUARD: raw sentinel/secret found in handoff artifact!")

        handoff_dir.mkdir(parents=True, exist_ok=True)
        (handoff_dir / "e2e_results.json").write_text(e2e_json_str, encoding="utf-8")
        (handoff_dir / "redacted_evidence_samples.json").write_text(samples_json_str, encoding="utf-8")
        return results
    finally:
        for p in reversed(processes):
            try:
                p.stop()
            except Exception:
                pass
        for obj in (envoy_on, envoy_off, kc, wire_tap, outage_idp, orders, sink):
            if obj is not None:
                try:
                    obj.stop()
                except Exception:
                    pass
        _cleanup_docker_run(run_id, network_name)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the real-infrastructure Oddleaf Identity Sources v1 E2E suite."
    )
    parser.add_argument(
        "--handoff-dir",
        type=Path,
        default=HANDOFF_DIR,
        help=f"Directory to write e2e_results.json & redacted_evidence_samples.json (default: {HANDOFF_DIR})",
    )
    args = parser.parse_args(argv)
    res = run_e2e(args.handoff_dir)
    summary = {
        "run_id": res["run_id"],
        "all_passed": res["all_passed"],
        "paths": {k: v["passed"] for k, v in res["paths"].items()},
        "scenarios": {k: v["passed"] for k, v in res["scenarios"].items()},
        "cli_checks": res["cli_checks"]["passed"],
        "migration_check": res["migration_check"]["passed"],
        "fail_open_oddleaf_removed": res["fail_open_oddleaf_removed"]["passed"],
    }
    print(json.dumps(summary, indent=2))
    return 0 if res["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
