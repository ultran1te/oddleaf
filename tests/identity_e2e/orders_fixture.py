"""Fixture `orders-api` backend app, external auth verifier (for NGINX/Traefik/Caddy),
opaque-session application middleware emitter, and local recording webhook sink.

All state is strictly in-memory / ephemeral. Zero external network calls.
"""

from __future__ import annotations

import base64
import json
import secrets
import ssl
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx


@dataclass
class OpaqueSession:
    session_cookie: str
    principal_id: str
    principal_kind: str
    roles: list[str]
    active_tenant: str
    session_id: str
    delegated_actor_id: str | None = None
    client_id: str = "orders-web"


@dataclass
class GroundTruthRecord:
    request_id: str
    method: str
    path: str
    status_code: int
    auth_mode: str
    auth_succeeded: bool
    actor_subject: str | None
    active_tenant: str | None
    resource_owner_tenant: str | None
    received_headers: dict[str, str]
    oddleaf_middleware_enabled: bool
    timestamp_ms: int


@dataclass
class WebhookReceipt:
    path: str
    headers: dict[str, str]
    raw_body: str
    json_body: dict[str, Any] | None
    received_at_ms: int


class OrdersBackendFixture:
    """Backend `orders-api` with 2 customers (`org-a`, `org-b`), opaque sessions,
    auth verifier endpoint (`/verify`) for NGINX/Traefik/Caddy, and optional
    mTLS/UDS side-channel middleware emitter to `oddleaf-collector`.
    """

    def __init__(
        self,
        *,
        host: str = "0.0.0.0",
        port: int = 0,
        opaque_sessions: dict[str, OpaqueSession] | None = None,
        valid_gateway_tokens: dict[str, OpaqueSession] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self.opaque_sessions: dict[str, OpaqueSession] = dict(opaque_sessions or {})
        self.valid_gateway_tokens: dict[str, OpaqueSession] = dict(valid_gateway_tokens or {})
        self.ground_truth: list[GroundTruthRecord] = []
        self.oddleaf_middleware_enabled: bool = True

        # Optional side-channel assertion target (mTLS or UDS)
        self.assertion_url: str | None = None
        self.assertion_uds: str | None = None
        self.assertion_source_id: str = "orders-app"
        self.assertion_peer_ref: str = "orders-app-peer"
        self.assertion_ca_cert: Path | None = None
        self.assertion_client_cert: Path | None = None
        self.assertion_client_key: Path | None = None
        self.assertions_emitted: int = 0
        self.assertions_failed: int = 0
        self._mtls_client: httpx.Client | None = None
        self._uds_client: httpx.Client | None = None

        # Optional real-proxy gateway-header emitter (reads ONLY proxy-forwarded X-Verified-* headers!)
        self.gateway_emitter_enabled: bool = False
        self.gw_assertion_url: str | None = None
        self.gw_source_id: str = "gateway-conformance"
        self.gw_peer_ref: str = "gateway-conformance-peer"
        self._gw_mtls_client: httpx.Client | None = None
        self.gw_assertions_emitted: int = 0
        self.gw_assertions_failed: int = 0

        # 2 customers: org-a owns orders 100..199, org-b owns orders 200..299
        self.orders_db: dict[str, dict[str, Any]] = {}
        for oid in range(100, 120):
            self.orders_db[str(oid)] = {
                "order_id": str(oid),
                "owner_tenant": "org-a",
                "amount_cents": 4200 + oid,
                "status": "fulfilled",
            }
        for oid in range(200, 220):
            self.orders_db[str(oid)] = {
                "order_id": str(oid),
                "owner_tenant": "org-b",
                "amount_cents": 9500 + oid,
                "status": "open",
            }

        fixture = self

        class _Handler(BaseHTTPRequestHandler):
            def _handle_all(self, method: str) -> None:
                parsed = urlparse(self.path)
                path = parsed.path
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                req_id = hdrs.get("x-request-id") or f"req-{secrets.token_hex(12)}"

                # 1) External Auth Verifier for NGINX auth_request / Traefik ForwardAuth / Caddy forward_auth
                if path == "/verify":
                    fixture._handle_gateway_verify(self, hdrs)
                    return

                # 2) Public health endpoint (no auth required)
                if path == "/api/v1/public/health":
                    fixture._respond_json(self, 200, {"status": "ok", "service": "orders-api"})
                    fixture._record_gt(
                        req_id, method, path, 200, "public", False, None, None, None, hdrs
                    )
                    return

                # 3) Explicit failed-auth route to prove 401/403 vs authenticated denial
                if path == "/api/v1/auth-fail":
                    fixture._respond_json(self, 401, {"error": "authentication_failed"})
                    fixture._record_gt(
                        req_id, method, path, 401, "failed_auth", False, None, None, None, hdrs
                    )
                    return

                # 4) Resolve app-level opaque session cookie if present
                sess: OpaqueSession | None = None
                cookie_raw = hdrs.get("cookie", "")
                if cookie_raw:
                    for part in cookie_raw.split(";"):
                        if "=" in part:
                            ck, cv = part.strip().split("=", 1)
                            if ck.strip() == "oddleaf_sid" and cv.strip() in fixture.opaque_sessions:
                                sess = fixture.opaque_sessions[cv.strip()]
                                break

                # Also recognize Bearer JWT or X-Verified-Principal from gateway
                auth_hdr = hdrs.get("authorization", "")
                bearer_sub: str | None = None
                bearer_tenant: str | None = None
                if auth_hdr.lower().startswith("bearer "):
                    tok = auth_hdr[7:].strip()
                    parts = tok.split(".")
                    if len(parts) == 3:
                        try:
                            pad = "=" * (-len(parts[1]) % 4)
                            claims = json.loads(base64.urlsafe_b64decode(parts[1] + pad))
                            bearer_sub = claims.get("sub")
                            bearer_tenant = claims.get("active_tenant")
                        except Exception:
                            pass

                # Determine resource owner from path
                resource_owner: str | None = None
                response_payload: dict[str, Any] = {"ok": True, "path": path}
                status_code = 200

                if path.startswith("/api/v1/orders/"):
                    oid = path.rsplit("/", 1)[-1]
                    order = fixture.orders_db.get(oid)
                    if order is None:
                        status_code = 404
                        response_payload = {"error": "order_not_found", "order_id": oid}
                    else:
                        resource_owner = order["owner_tenant"]
                        response_payload = {
                            "order": order,
                            "forwarded_verified_principal": hdrs.get("x-verified-principal", ""),
                            "forwarded_verified_roles": hdrs.get("x-verified-roles", ""),
                            "forwarded_verified_auth": hdrs.get("x-verified-auth", ""),
                            "forwarded_spoof_x_user": hdrs.get("x-user", ""),
                            "forwarded_spoof_x_auth_user": hdrs.get("x-auth-user", ""),
                            "forwarded_spoof_x_roles": hdrs.get("x-roles", ""),
                            "forwarded_spoof_x_forwarded_roles": hdrs.get("x-forwarded-roles", ""),
                        }
                elif path.startswith("/api/v1/customers/"):
                    segs = [s for s in path.split("/") if s]
                    # /api/v1/customers/{org}/invoices/{id}
                    if len(segs) >= 4 and segs[3] in ("org-a", "org-b"):
                        resource_owner = segs[3]
                    response_payload = {
                        "customer": resource_owner or "unknown",
                        "invoice_id": segs[-1] if segs else "0",
                        "total_cents": 12500,
                    }
                elif path.startswith("/api/v1/admin/"):
                    if sess is not None and "admin" not in sess.roles:
                        status_code = 403
                        response_payload = {"error": "forbidden_admin_only"}
                    elif hdrs.get("x-force-deny") == "1":
                        status_code = 403
                        response_payload = {"error": "forbidden_policy_denied"}
                    else:
                        status_code = 200
                        response_payload = {"admin_export": "ok"}

                # Require auth on /api/v1/opaque/* routes (fail 401 if cookie invalid/missing)
                if path.startswith("/api/v1/opaque/"):
                    oid = path.rsplit("/", 1)[-1]
                    if oid in fixture.orders_db:
                        resource_owner = fixture.orders_db[oid]["owner_tenant"]
                    if sess is None:
                        fixture._respond_json(self, 401, {"error": "opaque_session_required"})
                        fixture._record_gt(
                            req_id, method, path, 401, "opaque_session", False, None, None, resource_owner, hdrs
                        )
                        return
                    response_payload = {
                        "opaque_authenticated": True,
                        "order": fixture.orders_db.get(oid, {"order_id": oid}),
                        "owner_tenant": resource_owner,
                    }

                # Determine ground truth
                if sess is not None:
                    auth_mode = "opaque_session"
                    auth_ok = True
                    actor_sub = sess.principal_id
                    active_ten = sess.active_tenant
                elif hdrs.get("x-verified-auth") == "true" and hdrs.get("x-verified-principal"):
                    auth_mode = "gateway_forward_auth"
                    auth_ok = True
                    actor_sub = hdrs["x-verified-principal"]
                    active_ten = hdrs.get("x-verified-tenant") or None
                elif bearer_sub:
                    auth_mode = "bearer_jwt"
                    auth_ok = True
                    actor_sub = bearer_sub
                    active_ten = bearer_tenant
                else:
                    auth_mode = "none"
                    auth_ok = False
                    actor_sub = None
                    active_ten = None

                # Emit Oddleaf assertion synchronously before response completes so oddleaf-collector's
                # side-channel store holds it on response completion. NEVER mutates HTTP status/headers/body!
                if (
                    fixture.gateway_emitter_enabled
                    and hdrs.get("x-verified-auth") == "true"
                    and hdrs.get("x-verified-principal")
                ):
                    # Real proxy conformance mode: construct assertion STRICTLY from the proxy-forwarded
                    # X-Verified-Principal / X-Verified-Roles / X-Verified-Tenant headers (NO cookie lookup,
                    # NO synthetic role replacement!).
                    raw_roles_hdr = hdrs.get("x-verified-roles", "").strip()
                    forwarded_roles = (
                        [r.strip() for r in raw_roles_hdr.split(",") if r.strip()]
                        if raw_roles_hdr
                        else []
                    )
                    fixture.emit_gateway_header_assertion(
                        method=method,
                        request_id=req_id,
                        route_template=(
                            "/api/v1/opaque/{int}"
                            if path.startswith("/api/v1/opaque/")
                            else ("/api/v1/orders/{int}" if path.startswith("/api/v1/orders/") else path)
                        ),
                        principal_id=hdrs["x-verified-principal"],
                        roles=forwarded_roles,
                        active_tenant=hdrs.get("x-verified-tenant", "").strip() or None,
                        resource_owner_tenant=resource_owner,
                    )
                elif sess is not None and fixture.oddleaf_middleware_enabled:
                    fixture.emit_app_assertion(
                        method=method,
                        request_id=req_id,
                        route_template=(
                            "/api/v1/opaque/{int}"
                            if path.startswith("/api/v1/opaque/")
                            else ("/api/v1/orders/{int}" if path.startswith("/api/v1/orders/") else path)
                        ),
                        session=sess,
                        resource_owner_tenant=resource_owner,
                    )

                fixture._record_gt(
                    req_id, method, path, status_code, auth_mode, auth_ok, actor_sub, active_ten, resource_owner, hdrs
                )
                fixture._respond_json(self, status_code, response_payload)

            def do_GET(self) -> None:  # noqa: N802
                self._handle_all("GET")

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                if n > 0:
                    _ = self.rfile.read(n)
                self._handle_all("POST")

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer((host, port), _Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def configure_middleware_emitter(
        self,
        *,
        assertion_url: str | None = None,
        assertion_uds: str | None = None,
        source_id: str = "orders-app",
        peer_ref: str = "orders-app-peer",
        ca_cert: Path | None = None,
        client_cert: Path | None = None,
        client_key: Path | None = None,
    ) -> None:
        self.assertion_url = assertion_url
        self.assertion_uds = assertion_uds
        self.assertion_source_id = source_id
        self.assertion_peer_ref = peer_ref
        self.assertion_ca_cert = ca_cert
        self.assertion_client_cert = client_cert
        self.assertion_client_key = client_key

        if self._mtls_client is not None:
            self._mtls_client.close()
            self._mtls_client = None
        if self._uds_client is not None:
            self._uds_client.close()
            self._uds_client = None

        if assertion_url and ca_cert and client_cert and client_key:
            ctx = ssl.create_default_context(cafile=str(ca_cert))
            ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
            self._mtls_client = httpx.Client(verify=ctx, timeout=2.0)
        if assertion_uds:
            transport = httpx.HTTPTransport(uds=assertion_uds)
            self._uds_client = httpx.Client(transport=transport, timeout=2.0)

    def configure_gateway_header_emitter(
        self,
        *,
        assertion_url: str,
        source_id: str = "gateway-conformance",
        peer_ref: str = "gateway-conformance-peer",
        ca_cert: Path,
        client_cert: Path,
        client_key: Path,
    ) -> None:
        """Configure mTLS assertion emitter driven STRICTLY by real proxy-forwarded X-Verified-* headers."""
        self.gw_assertion_url = assertion_url
        self.gw_source_id = source_id
        self.gw_peer_ref = peer_ref
        if self._gw_mtls_client is not None:
            self._gw_mtls_client.close()
            self._gw_mtls_client = None
        ctx = ssl.create_default_context(cafile=str(ca_cert))
        ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
        self._gw_mtls_client = httpx.Client(verify=ctx, timeout=2.0, trust_env=False)

    def emit_gateway_header_assertion(
        self,
        *,
        method: str,
        request_id: str,
        route_template: str,
        principal_id: str,
        roles: list[str],
        active_tenant: str | None,
        resource_owner_tenant: str | None,
    ) -> bool:
        """Emit minimized gateway_context assertion derived strictly from real proxy-forwarded headers."""
        if self._gw_mtls_client is None or not self.gw_assertion_url:
            return False
        now_ms = int(time.time() * 1000)
        ctx_map: dict[str, Any] = {
            "authenticated": True,
            "issued_at_ms": now_ms,
            "principal": {
                "id": principal_id,
                "kind": "human",
                "roles": list(roles),
            },
        }
        if active_tenant:
            ctx_map["context"] = {"active_tenant": active_tenant}
        if resource_owner_tenant:
            ctx_map["resource"] = {"owner_tenant": resource_owner_tenant}

        payload = {
            "assertion_id": f"gw-asrt-{secrets.token_hex(8)}",
            "source_id": self.gw_source_id,
            "peer_ref": self.gw_peer_ref,
            "service": "orders-api",
            "request_id": request_id,
            "method": method,
            "route_template": route_template,
            "issued_at_ms": now_ms,
            "expires_at_ms": now_ms + 60_000,
            "auth_confirmed": True,
            "context": ctx_map,
        }
        try:
            r = self._gw_mtls_client.post(self.gw_assertion_url, json=payload)
            ok = 200 <= r.status_code < 300
            with self._lock:
                if ok:
                    self.gw_assertions_emitted += 1
                else:
                    self.gw_assertions_failed += 1
            return ok
        except Exception:
            with self._lock:
                self.gw_assertions_failed += 1
            return False

    def emit_app_assertion(
        self,
        *,
        method: str,
        request_id: str,
        route_template: str,
        session: OpaqueSession,
        resource_owner_tenant: str | None,
    ) -> bool:
        """Emit a minimized, secret-free app_middleware assertion (NEVER emits cookie/secret!)."""
        now_ms = int(time.time() * 1000)
        ctx_map: dict[str, Any] = {
            "authenticated": True,
            "issued_at_ms": now_ms,
            "session_id": session.session_id,
            "principal": {
                "id": session.principal_id,
                "kind": session.principal_kind,
                "roles": list(session.roles),
                "client_id": session.client_id,
            },
            "context": {"active_tenant": session.active_tenant},
        }
        if session.delegated_actor_id:
            ctx_map["principal"]["delegated_actor_id"] = session.delegated_actor_id
        if resource_owner_tenant:
            ctx_map["resource"] = {"owner_tenant": resource_owner_tenant}

        payload = {
            "assertion_id": f"asrt-{secrets.token_hex(8)}",
            "source_id": self.assertion_source_id,
            "peer_ref": self.assertion_peer_ref,
            "service": "orders-api",
            "request_id": request_id,
            "method": method,
            "route_template": route_template,
            "issued_at_ms": now_ms,
            "expires_at_ms": now_ms + 60_000,
            "auth_confirmed": True,
            "context": ctx_map,
        }
        try:
            if self._uds_client is not None and self.assertion_uds:
                r = self._uds_client.post("http://unix/v1/identity/assertions", json=payload)
                ok = 200 <= r.status_code < 300
            elif self._mtls_client is not None and self.assertion_url:
                r = self._mtls_client.post(self.assertion_url, json=payload)
                ok = 200 <= r.status_code < 300
            else:
                return False
            with self._lock:
                if ok:
                    self.assertions_emitted += 1
                else:
                    self.assertions_failed += 1
            return ok
        except Exception:
            with self._lock:
                self.assertions_failed += 1
            return False

    def _handle_gateway_verify(
        self, handler: BaseHTTPRequestHandler, hdrs: dict[str, str]
    ) -> None:
        """Auth subrequest endpoint for NGINX auth_request, Traefik ForwardAuth, and Caddy forward_auth."""
        auth = hdrs.get("authorization", "")
        cookie = hdrs.get("cookie", "")

        sess: OpaqueSession | None = None
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
            sess = self.valid_gateway_tokens.get(tok)
        if sess is None and cookie:
            for part in cookie.split(";"):
                if "=" in part:
                    ck, cv = part.strip().split("=", 1)
                    if ck.strip() == "oddleaf_sid" and cv.strip() in self.opaque_sessions:
                        sess = self.opaque_sessions[cv.strip()]
                        break

        if sess is None:
            body = b'{"authenticated":false}'
            handler.send_response(401)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return

        # Note: intentionally omit X-Verified-Roles when sess.roles is empty so we prove
        # proxies do NOT fall back to client-supplied spoofed X-Verified-Roles / X-Roles!
        body = b'{"authenticated":true}'
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("X-Verified-Auth", "true")
        handler.send_header("X-Verified-Principal", sess.principal_id)
        if sess.roles:
            handler.send_header("X-Verified-Roles", ",".join(sess.roles))
        if sess.active_tenant:
            handler.send_header("X-Verified-Tenant", sess.active_tenant)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _respond_json(
        self, handler: BaseHTTPRequestHandler, code: int, payload: dict[str, Any]
    ) -> None:
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("X-Orders-Fixture", "v1")
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.wfile.write(raw)

    def _record_gt(
        self,
        req_id: str,
        method: str,
        path: str,
        status_code: int,
        auth_mode: str,
        auth_ok: bool,
        actor_sub: str | None,
        active_ten: str | None,
        res_owner: str | None,
        hdrs: dict[str, str],
    ) -> None:
        # Never store raw authorization/cookie values in ground truth records!
        safe_hdrs = {
            k: v
            for k, v in hdrs.items()
            if k not in ("authorization", "cookie", "x-api-key", "proxy-authorization")
        }
        with self._lock:
            self.ground_truth.append(
                GroundTruthRecord(
                    request_id=req_id,
                    method=method,
                    path=path,
                    status_code=status_code,
                    auth_mode=auth_mode,
                    auth_succeeded=auth_ok,
                    actor_subject=actor_sub,
                    active_tenant=active_ten,
                    resource_owner_tenant=res_owner,
                    received_headers=safe_hdrs,
                    oddleaf_middleware_enabled=self.oddleaf_middleware_enabled,
                    timestamp_ms=int(time.time() * 1000),
                )
            )

    def start(self) -> int:
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._mtls_client is not None:
            self._mtls_client.close()
        if self._uds_client is not None:
            self._uds_client.close()
        if self._gw_mtls_client is not None:
            self._gw_mtls_client.close()


class LocalRecordingWebhookSink:
    """Loopback-only HTTP webhook receiver recording every Oddleaf alert delivery."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._lock = threading.Lock()
        self.receipts: list[WebhookReceipt] = []
        sink = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode("utf-8", errors="replace") if n > 0 else ""
                parsed = None
                try:
                    parsed = json.loads(raw)
                except Exception:
                    pass
                with sink._lock:
                    sink.receipts.append(
                        WebhookReceipt(
                            path=self.path,
                            headers={k.lower(): v for k, v in self.headers.items()},
                            raw_body=raw,
                            json_body=parsed,
                            received_at_ms=int(time.time() * 1000),
                        )
                    )
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer((host, port), _Handler)
        self._server.daemon_threads = True
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://{host}:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> str:
        self._thread.start()
        return self.base_url

    def all_receipts(self) -> list[WebhookReceipt]:
        with self._lock:
            return list(self.receipts)

    def clear(self) -> None:
        with self._lock:
            self.receipts.clear()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
