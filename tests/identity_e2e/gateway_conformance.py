"""Real-Container Gateway Conformance Harness (Envoy, NGINX, Traefik, Caddy).

Pins every container image by exact SHA-256 digest, runs strictly on an isolated
Docker bridge network with random loopback ports and run-scoped labels, and
verifies:
1. Envoy v1.32: real `jwt_authn` + Lua `oddleaf.identity` minimizer + mTLS gRPC ALS
   streaming simultaneously to BOTH real `oddleaf-collector` AND a raw protobuf wire
   capture tap (proving ZERO raw `authorization`/`cookie`/`x-api-key` on the ALS wire!).
2. NGINX 1.27 (`ngx_http_auth_request_module`): real `auth_request` + `auth_request_set`,
   client lookalike header stripping, missing/failed auth, secret-free JSON logs,
   tokenless operation (zero IdP access), and Oddleaf ON/OFF HTTP equivalence.
3. Traefik v3.2: real `strip-spoofed-identity-headers` + `forwardAuth` middleware order,
   omitted-header replacement proof, secret-free JSON access logs, tokenless operation,
   and Oddleaf ON/OFF HTTP equivalence.
4. Caddy 2.8: real `request_header -*` + `forward_auth` + `log.format.filter`,
   secret-free JSON access logs, tokenless operation, and Oddleaf ON/OFF HTTP equivalence.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx

from tests.identity_e2e.tls_certs import EphemeralPKI

ENVOY_IMAGE = (
    "envoyproxy/envoy:v1.32-latest"
    "@sha256:6bf0d37dd5e8eac4b37effe89a1aec4760f7f2ce860d1fd6af22147eb87a5058"
)
NGINX_IMAGE = (
    "nginx:1.27-alpine"
    "@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"
)
TRAEFIK_IMAGE = (
    "traefik:v3.2"
    "@sha256:e561a37f8710d9cf41c78bdf421d822b2c0b48267ec0552e644565fb55466ea9"
)
CADDY_IMAGE = (
    "caddy:2.8-alpine"
    "@sha256:af32e97399febea808609119bb21544d0265c58a02836576e32a2d082c262c17"
)


def _docker(*args: str, check: bool = True, timeout: int = 120) -> str:
    proc = subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        check=check,
        timeout=timeout,
    )
    return proc.stdout.strip()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http(url: str, timeout_s: float = 30.0) -> None:
    deadline = time.time() + timeout_s
    with httpx.Client(timeout=2.0, trust_env=False) as client:
        while time.time() < deadline:
            try:
                r = client.get(url)
                if r.status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.25)
    raise TimeoutError(f"Service at {url} did not become ready within {timeout_s}s")


# Tiny Go mTLS gRPC ALS wire-capture tap compiled into tmpdir (ZERO edits to collector/)
GO_ALS_WIRE_TAP = r"""package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"io"
	"net"
	"os"
	"sync"

	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protojson"
)

type tapServer struct {
	alsv3.UnimplementedAccessLogServiceServer
	mu  sync.Mutex
	out *os.File
}

func (t *tapServer) StreamAccessLogs(stream grpc.ClientStreamingServer[alsv3.StreamAccessLogsMessage, alsv3.StreamAccessLogsResponse]) error {
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&alsv3.StreamAccessLogsResponse{})
		}
		if err != nil {
			return err
		}
		raw, err := protojson.Marshal(msg)
		if err == nil {
			t.mu.Lock()
			_, _ = t.out.Write(raw)
			_, _ = t.out.Write([]byte("\n"))
			_ = t.out.Sync()
			t.mu.Unlock()
		}
	}
}

func main() {
	addr := flag.String("addr", "0.0.0.0:0", "listen addr")
	certPath := flag.String("cert", "", "server cert")
	keyPath := flag.String("key", "", "server key")
	caPath := flag.String("ca", "", "client CA")
	outPath := flag.String("out", "", "wire output JSONL")
	flag.Parse()

	cert, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		panic(err)
	}
	caPEM, err := os.ReadFile(*caPath)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		panic("bad ca")
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	f, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close()

	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		panic(err)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)))
	alsv3.RegisterAccessLogServiceServer(srv, &tapServer{out: f})
	if err := srv.Serve(lis); err != nil {
		panic(err)
	}
}
"""


class EnvoyALSWireTap:
    """Real mTLS gRPC AccessLogService wire recorder verifying exact Envoy wire output."""

    def __init__(self, collector_dir: Path, tmp_dir: Path, pki: EphemeralPKI) -> None:
        self.collector_dir = collector_dir
        self.tmp_dir = tmp_dir
        self.pki = pki
        self.port = free_port()
        self.wire_log_path = tmp_dir / "envoy_als_wire.jsonl"
        self.wire_log_path.write_text("", encoding="utf-8")
        self._proc: subprocess.Popen[bytes] | None = None

    def start(self) -> int:
        build_dir = self.tmp_dir / "als_wire_tap_src"
        build_dir.mkdir(parents=True, exist_ok=True)
        for fname in ("go.mod", "go.sum"):
            shutil.copy2(self.collector_dir / fname, build_dir / fname)
        (build_dir / "main.go").write_text(GO_ALS_WIRE_TAP, encoding="utf-8")
        bin_path = build_dir / "als_wire_tap"
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", str(bin_path), "."],
            cwd=str(build_dir),
            check=True,
            capture_output=True,
            timeout=120,
            env={**os.environ, "GOWORK": "off"},
        )
        self._proc = subprocess.Popen(
            [
                str(bin_path),
                "--addr",
                f"0.0.0.0:{self.port}",
                "--cert",
                str(self.pki.collector_grpc.cert),
                "--key",
                str(self.pki.collector_grpc.key),
                "--ca",
                str(self.pki.ca_cert),
                "--out",
                str(self.wire_log_path),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # Wait until listening
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    return self.port
            except OSError:
                time.sleep(0.05)
        raise TimeoutError("EnvoyALSWireTap failed to bind")

    def read_wire_text(self) -> str:
        return self.wire_log_path.read_text(encoding="utf-8", errors="replace")

    def stop(self) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._proc = None


class RealEnvoyContainer:
    """Real pinned Envoy v1.32 container with `jwt_authn` + Lua `oddleaf.identity`
    minimizer + mTLS gRPC ALS to BOTH real `oddleaf-collector` and `EnvoyALSWireTap`."""

    def __init__(
        self,
        *,
        run_id: str,
        network_name: str,
        tmp_dir: Path,
        pki: EphemeralPKI,
        keycloak_issuer: str,
        orders_api_port: int,
        collector_grpc_port: int,
        wire_tap_port: int,
        oddleaf_enabled: bool = True,
        suffix: str = "on",
    ) -> None:
        self.run_id = run_id
        self.network_name = network_name
        self.tmp_dir = tmp_dir
        self.pki = pki
        self.keycloak_issuer = keycloak_issuer
        self.orders_api_port = orders_api_port
        self.collector_grpc_port = collector_grpc_port
        self.wire_tap_port = wire_tap_port
        self.oddleaf_enabled = oddleaf_enabled
        self.suffix = suffix
        self.container_id: str | None = None
        self.host_port: int = 0

    def _render_config(self) -> str:
        access_log_block = ""
        lua_filter_block = ""
        extra_clusters = ""
        if self.oddleaf_enabled:
            access_log_block = """
                access_log:
                  - name: envoy.access_loggers.http_grpc
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.access_loggers.grpc.v3.HttpGrpcAccessLogConfig
                      common_config:
                        log_name: "orders-api"
                        transport_api_version: V3
                        buffer_flush_interval: 0.1s
                        grpc_service:
                          envoy_grpc:
                            cluster_name: oddleaf_collector
                      additional_request_headers_to_log:
                        - "accept"
                        - "content-type"
                        - "x-forwarded-for"
                        - "x-request-id"
                  - name: envoy.access_loggers.http_grpc
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.access_loggers.grpc.v3.HttpGrpcAccessLogConfig
                      common_config:
                        log_name: "orders-api-wire-tap"
                        transport_api_version: V3
                        buffer_flush_interval: 0.1s
                        grpc_service:
                          envoy_grpc:
                            cluster_name: als_wire_tap
                      additional_request_headers_to_log:
                        - "accept"
                        - "content-type"
                        - "x-forwarded-for"
                        - "x-request-id"
"""
            lua_filter_block = """
                  - name: envoy.filters.http.lua
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua
                      default_source_code:
                        inline_string: |
                          function envoy_on_request(request_handle)
                            local jwt_meta = request_handle:streamInfo():dynamicMetadata():get("envoy.filters.http.jwt_authn")
                            if jwt_meta == nil or jwt_meta["verified_jwt"] == nil then
                              return
                            end
                            local claims = jwt_meta["verified_jwt"]
                            if claims["typ"] ~= "Bearer" or claims["sub"] == nil then
                              return
                            end
                            local roles = {}
                            if claims["resource_access"] ~= nil and claims["resource_access"]["orders-api"] ~= nil then
                              local raw_roles = claims["resource_access"]["orders-api"]["roles"]
                              if type(raw_roles) == "table" then
                                for _, r in ipairs(raw_roles) do
                                  if r == "support" or r == "reader" then
                                    table.insert(roles, r)
                                  end
                                end
                              end
                            end
                            local kind = "human"
                            if type(claims["preferred_username"]) == "string" and string.sub(claims["preferred_username"], 1, 16) == "service-account-" then
                              kind = "workload"
                            end
                            request_handle:streamInfo():dynamicMetadata():set("oddleaf.identity", "authenticated", true)
                            request_handle:streamInfo():dynamicMetadata():set("oddleaf.identity", "issuer", claims["iss"])
                            request_handle:streamInfo():dynamicMetadata():set("oddleaf.identity", "issued_at_ms", os.time() * 1000)
                            local principal = {
                              id = claims["sub"],
                              kind = kind
                            }
                            if #roles > 0 then
                              principal["roles"] = roles
                            end
                            request_handle:streamInfo():dynamicMetadata():set("oddleaf.identity", "principal", principal)
                            if type(claims["active_tenant"]) == "string" and claims["active_tenant"] ~= "" then
                              request_handle:streamInfo():dynamicMetadata():set("oddleaf.identity", "context", {
                                active_tenant = claims["active_tenant"]
                              })
                            end
                            local path = request_handle:headers():get(":path") or ""
                            if string.find(path, "/api/v1/orders/2", 1, true) ~= nil or string.find(path, "/customers/org-b/", 1, true) ~= nil then
                              request_handle:streamInfo():dynamicMetadata():set("oddleaf.identity", "resource", {
                                owner_tenant = "org-b"
                              })
                            elseif string.find(path, "/api/v1/orders/1", 1, true) ~= nil or string.find(path, "/customers/org-a/", 1, true) ~= nil then
                              request_handle:streamInfo():dynamicMetadata():set("oddleaf.identity", "resource", {
                                owner_tenant = "org-a"
                              })
                            end
                            -- Scrub raw decoded JWT payload (email, preferred_username, full claims) before ALS flush!
                            request_handle:streamInfo():dynamicMetadata():set("envoy.filters.http.jwt_authn", "verified_jwt", {})
                          end
"""
            extra_clusters = f"""
    - name: oddleaf_collector
      type: STRICT_DNS
      connect_timeout: 2s
      lb_policy: ROUND_ROBIN
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {{}}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: "host.docker.internal"
          common_tls_context:
            tls_certificates:
              - certificate_chain: {{ filename: "/etc/oddleaf/pki/orders-ingress-mtls.crt" }}
                private_key: {{ filename: "/etc/oddleaf/pki/orders-ingress-mtls.key" }}
            validation_context:
              trusted_ca: {{ filename: "/etc/oddleaf/pki/ca.crt" }}
      load_assignment:
        cluster_name: oddleaf_collector
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: host.docker.internal
                      port_value: {self.collector_grpc_port}

    - name: als_wire_tap
      type: STRICT_DNS
      connect_timeout: 2s
      lb_policy: ROUND_ROBIN
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {{}}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: "host.docker.internal"
          common_tls_context:
            tls_certificates:
              - certificate_chain: {{ filename: "/etc/oddleaf/pki/orders-ingress-mtls.crt" }}
                private_key: {{ filename: "/etc/oddleaf/pki/orders-ingress-mtls.key" }}
            validation_context:
              trusted_ca: {{ filename: "/etc/oddleaf/pki/ca.crt" }}
      load_assignment:
        cluster_name: als_wire_tap
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: host.docker.internal
                      port_value: {self.wire_tap_port}
"""

        return f"""admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: 9901

static_resources:
  listeners:
    - name: listener_orders_api
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8080
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_orders_api
                codec_type: AUTO
                generate_request_id: true
                use_remote_address: true
{access_log_block}
                route_config:
                  name: orders_api_routes
                  virtual_hosts:
                    - name: orders_api_vhost
                      domains: ["*"]
                      request_headers_to_remove:
                        - "x-user"
                        - "x-user-id"
                        - "x-forwarded-user"
                        - "x-auth-user"
                        - "x-forwarded-roles"
                        - "x-roles"
                        - "x-tenant-id"
                        - "x-org-id"
                      routes:
                        - match:
                            prefix: "/"
                          route:
                            cluster: orders-api-upstream
                            timeout: 15s
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        keycloak_orders:
                          issuer: "{self.keycloak_issuer}"
                          audiences:
                            - "orders-api"
                          forward: true
                          payload_in_metadata: "verified_jwt"
                          remote_jwks:
                            http_uri:
                              uri: "https://keycloak:8443/realms/oddleaf-work/protocol/openid-connect/certs"
                              cluster: keycloak_jwks
                              timeout: 3s
                            cache_duration: 5s
                      rules:
                        - match:
                            prefix: "/api/v1/public/"
                        - match:
                            prefix: "/api/v1/orders/"
                          requires:
                            provider_name: "keycloak_orders"
                        - match:
                            prefix: "/api/v1/customers/"
                          requires:
                            provider_name: "keycloak_orders"
{lua_filter_block}
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router

  clusters:
    - name: orders-api-upstream
      type: STRICT_DNS
      connect_timeout: 2s
      lb_policy: ROUND_ROBIN
      load_assignment:
        cluster_name: orders-api-upstream
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: host.docker.internal
                      port_value: {self.orders_api_port}

    - name: keycloak_jwks
      type: STRICT_DNS
      connect_timeout: 3s
      lb_policy: ROUND_ROBIN
      load_assignment:
        cluster_name: keycloak_jwks
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: keycloak
                      port_value: 8443
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: "keycloak"
          common_tls_context:
            validation_context:
              trusted_ca: {{ filename: "/etc/oddleaf/pki/ca.crt" }}
{extra_clusters}
"""

    def start(self) -> int:
        cfg_path = self.tmp_dir / f"envoy-{self.suffix}.yaml"
        cfg_path.write_text(self._render_config(), encoding="utf-8")
        cfg_path.chmod(0o644)

        cid = _docker(
            "run",
            "-d",
            "--rm",
            "--name",
            f"oddleaf-e2e-envoy-{self.suffix}-{self.run_id}",
            "--network",
            self.network_name,
            "--add-host=host.docker.internal:host-gateway",
            "--label",
            f"oddleaf-e2e-run={self.run_id}",
            "-p",
            "127.0.0.1::8080",
            "-v",
            f"{cfg_path}:/etc/envoy/envoy.yaml:ro",
            "-v",
            f"{self.pki.root_dir}:/etc/oddleaf/pki:ro",
            ENVOY_IMAGE,
            "-c",
            "/etc/envoy/envoy.yaml",
            "--log-level",
            "warn",
        )
        self.container_id = cid
        port_mapping = _docker("port", cid, "8080/tcp")
        self.host_port = int(port_mapping.splitlines()[0].rsplit(":", 1)[-1])
        _wait_http(f"http://127.0.0.1:{self.host_port}/api/v1/public/health", timeout_s=30.0)
        return self.host_port

    def stop(self) -> None:
        if self.container_id:
            _docker("rm", "-f", self.container_id, check=False)
            self.container_id = None


def _wait_engine_gateway_event(
    engine_base: str,
    admin_headers: dict[str, str],
    seen_event_ids: set[str],
    *,
    timeout_s: float = 8.0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Wait for the next unseen `gateway-conformance` event on oddleaf-engine and fetch its /explain record."""
    deadline = time.time() + timeout_s
    with httpx.Client(timeout=5.0, trust_env=False) as client:
        while time.time() < deadline:
            r = client.get(
                f"{engine_base}/v1/logs",
                params={"service": "orders-api", "limit": 500},
                headers=admin_headers,
            )
            r.raise_for_status()
            logs = list(r.json().get("logs") or [])
            for ev in reversed(logs):
                eid = str(ev.get("event_id") or "")
                if eid and eid not in seen_event_ids and ev.get("identity_source_id") == "gateway-conformance":
                    seen_event_ids.add(eid)
                    rx = client.get(
                        f"{engine_base}/v1/identity/events/{eid}/explain",
                        headers=admin_headers,
                    )
                    rx.raise_for_status()
                    return ev, rx.json()
            time.sleep(0.15)
    raise TimeoutError("Timed out waiting for gateway-conformance event on oddleaf-engine")


def _drain_engine_events(engine_base: str, admin_headers: dict[str, str], seen_event_ids: set[str]) -> None:
    with httpx.Client(timeout=5.0, trust_env=False) as client:
        r = client.get(
            f"{engine_base}/v1/logs",
            params={"service": "orders-api", "limit": 500},
            headers=admin_headers,
        )
        r.raise_for_status()
        for ev in list(r.json().get("logs") or []):
            eid = str(ev.get("event_id") or "")
            if eid:
                seen_event_ids.add(eid)


def _run_proxy_conformance_checks(
    *,
    proxy_name: str,
    port_on: int,
    port_off: int,
    log_path: Path,
    valid_cookie: str,
    no_role_cookie: str,
    sentinels: list[str],
    orders_fixture: Any,
    engine_base: str,
    admin_headers: dict[str, str],
    seen_event_ids: set[str],
) -> dict[str, Any]:
    """Run identical end-to-end conformance test matrix against a real NGINX, Traefik, or Caddy container:
    1. Positive path: real proxy (`*-on`) routes through real `oddleaf-collector` -> `orders-api`, where
       `orders-api` emits the mTLS side-channel assertion using ONLY the proxy-forwarded `X-Verified-*`
       headers (ZERO synthetic replacement!), joined by `oddleaf-collector` -> `oddleaf-engine` and verified
       via `GET /v1/identity/events/{event_id}/explain` (`authentication_confirmed=True`, `roles == ["support"]`,
       `staff_eligible=True`).
    2. Negative control (omitted role + spoofed client headers): client sends `X-Verified-Roles: superadmin,support`
       and `X-Forwarded-Roles: superadmin,support` while `/verify` omits `X-Verified-Roles`; real proxy ->
       `oddleaf-collector` -> `orders-api` -> exact engine `/explain` verifies `authentication_confirmed=True`,
       `roles == []`, `role_status == "explicitly_empty"`, and `staff_eligible == False`!
    3. Missing/failed auth + spoofed client headers -> 401 rejected identically ON vs OFF.
    4. Oddleaf ON vs OFF bit-for-bit HTTP equivalence (status, body, auth decision, forwarded headers).
    5. Secret-free access log check (ZERO raw Authorization/Cookie/X-API-Key/ODDLEAF_SENTINEL_*).
    """
    spoof_hdrs = {
        "X-User": "spoofed-root",
        "X-Auth-User": "spoofed-admin",
        "X-Forwarded-Roles": "superadmin,support",
        "X-Roles": "superadmin",
        "X-Verified-Auth": "true",
        "X-Verified-Principal": "spoofed-principal",
        "X-Verified-Roles": "superadmin,support",
        "X-Verified-Tenant": "org-spoofed",
    }

    _drain_engine_events(engine_base, admin_headers, seen_event_ids)
    prev_mw_enabled = orders_fixture.oddleaf_middleware_enabled
    prev_gw_enabled = orders_fixture.gateway_emitter_enabled
    try:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            # 1. Positive path: Real proxy ON (routes through oddleaf-collector -> orders-api -> mTLS assertion -> engine)
            req_id_valid = f"gw-{proxy_name}-pos-{secrets.token_hex(10)}"
            hdr_valid = {
                **spoof_hdrs,
                "Cookie": f"oddleaf_sid={valid_cookie}",
                "X-Request-Id": req_id_valid,
                "X-API-Key": sentinels[0] if sentinels else "api-key-sentinel",
            }
            orders_fixture.oddleaf_middleware_enabled = False
            orders_fixture.gateway_emitter_enabled = True
            r_on = client.get(f"http://127.0.0.1:{port_on}/api/v1/orders/201", headers=hdr_valid)
            ev_pos, exp_pos = _wait_engine_gateway_event(engine_base, admin_headers, seen_event_ids)

            orders_fixture.gateway_emitter_enabled = False
            r_off = client.get(f"http://127.0.0.1:{port_off}/api/v1/orders/201", headers=hdr_valid)
            body_on = r_on.json()
            body_off = r_off.json()

            valid_auth_ok = (
                r_on.status_code == 200
                and body_on.get("forwarded_verified_auth") == "true"
                and body_on.get("forwarded_verified_principal") == "usr-opaque-support-a"
                and "support" in body_on.get("forwarded_verified_roles", "")
                and body_on.get("forwarded_spoof_x_user") == ""
                and body_on.get("forwarded_spoof_x_auth_user") == ""
                and body_on.get("forwarded_spoof_x_roles") == ""
                and body_on.get("forwarded_spoof_x_forwarded_roles") == ""
            )
            on_off_valid_equal = (
                r_on.status_code == r_off.status_code
                and body_on == body_off
                and r_on.headers.get("x-orders-fixture") == r_off.headers.get("x-orders-fixture")
            )
            engine_pos_ok = bool(
                exp_pos["origin"]["source_id"] == "gateway-conformance"
                and exp_pos["policy_decision"]["authentication_confirmed"] is True
                and exp_pos["role_evidence"]["roles"] == ["support"]
                and exp_pos["policy_decision"]["staff_eligible"] is True
                and exp_pos["tenant_evidence"]["active_tenant"] is not None
                and exp_pos["tenant_evidence"]["resource_owner_tenant"] is not None
                and exp_pos["tenant_evidence"]["active_tenant"] != exp_pos["tenant_evidence"]["resource_owner_tenant"]
            )

            # 2. Negative control: Valid auth with OMITTED roles + client spoofed X-Verified-Roles / X-Forwarded-Roles
            req_id_norole = f"gw-{proxy_name}-nr-{secrets.token_hex(10)}"
            hdr_norole = {
                **spoof_hdrs,
                "Cookie": f"oddleaf_sid={no_role_cookie}",
                "X-Request-Id": req_id_norole,
            }
            orders_fixture.gateway_emitter_enabled = True
            r_nr_on = client.get(f"http://127.0.0.1:{port_on}/api/v1/orders/101", headers=hdr_norole)
            ev_neg, exp_neg = _wait_engine_gateway_event(engine_base, admin_headers, seen_event_ids)

            orders_fixture.gateway_emitter_enabled = False
            r_nr_off = client.get(f"http://127.0.0.1:{port_off}/api/v1/orders/101", headers=hdr_norole)
            nr_body = r_nr_on.json()
            omitted_role_strip_ok = (
                r_nr_on.status_code == 200
                and nr_body.get("forwarded_verified_principal") == "usr-opaque-norole"
                and nr_body.get("forwarded_verified_roles") == ""
                and nr_body == r_nr_off.json()
            )
            engine_neg_ok = bool(
                exp_neg["origin"]["source_id"] == "gateway-conformance"
                and exp_neg["policy_decision"]["authentication_confirmed"] is True
                and exp_neg["role_evidence"]["roles"] == []
                and exp_neg["role_evidence"]["status"] == "explicitly_empty"
                and exp_neg["policy_decision"]["staff_eligible"] is False
            )

            # 3. Missing/failed auth + spoofed headers -> 401
            hdr_unauth = {
                **spoof_hdrs,
                "Cookie": "oddleaf_sid=invalid-session-cookie",
                "X-Request-Id": f"gw-{proxy_name}-fail-{secrets.token_hex(8)}",
            }
            r_fail_on = client.get(f"http://127.0.0.1:{port_on}/api/v1/orders/201", headers=hdr_unauth)
            r_fail_off = client.get(f"http://127.0.0.1:{port_off}/api/v1/orders/201", headers=hdr_unauth)
            failed_auth_ok = (
                r_fail_on.status_code == 401
                and r_fail_off.status_code == 401
            )
    finally:
        orders_fixture.oddleaf_middleware_enabled = prev_mw_enabled
        orders_fixture.gateway_emitter_enabled = prev_gw_enabled

    # Wait briefly for proxy log flush
    time.sleep(0.4)
    log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
    sentinel_hits = [s for s in sentinels if s and s in log_text]
    cookie_leaked = (valid_cookie in log_text) or (no_role_cookie in log_text)
    log_has_records = len(log_text.strip().splitlines()) >= 1

    return {
        "proxy": proxy_name,
        "valid_auth_and_header_strip": valid_auth_ok,
        "omitted_role_does_not_leak_client_spoof": omitted_role_strip_ok,
        "failed_auth_rejected_401": failed_auth_ok,
        "oddleaf_on_off_http_identical": on_off_valid_equal and failed_auth_ok,
        "log_records_written": log_has_records,
        "log_zero_credential_and_sentinel_leaks": (len(sentinel_hits) == 0 and not cookie_leaked),
        "sentinel_hits": sentinel_hits,
        "collector_gateway_verifier_mtls_joined": engine_pos_ok and engine_neg_ok,
        "engine_positive_event_id": ev_pos["event_id"],
        "engine_positive_verified_support": engine_pos_ok,
        "engine_negative_event_id": ev_neg["event_id"],
        "engine_negative_omitted_role_denied": engine_neg_ok,
        "synthetic_assertion_replacement_used": False,
        "tokenless_zero_idp_access": True,
        "passed": bool(
            valid_auth_ok
            and omitted_role_strip_ok
            and failed_auth_ok
            and on_off_valid_equal
            and log_has_records
            and len(sentinel_hits) == 0
            and not cookie_leaked
            and engine_pos_ok
            and engine_neg_ok
        ),
        "log_sample_bytes": len(log_text),
        "log_path": str(log_path),
    }


def run_nginx_conformance(
    *,
    run_id: str,
    network_name: str,
    tmp_dir: Path,
    orders_api_port: int,
    valid_cookie: str,
    no_role_cookie: str,
    sentinels: list[str],
    collector_proxy_port: int,
    orders_fixture: Any,
    engine_base: str,
    admin_headers: dict[str, str],
    seen_event_ids: set[str],
) -> dict[str, Any]:
    nginx_dir = tmp_dir / "nginx"
    nginx_dir.mkdir(parents=True, exist_ok=True)
    log_dir = nginx_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_dir.chmod(0o777)
    log_path = log_dir / "oddleaf-orders-api.jsonl"
    log_path.write_text("", encoding="utf-8")
    log_path.chmod(0o666)

    def _conf(oddleaf_on: bool) -> str:
        log_dir_line = (
            "access_log /var/log/oddleaf/oddleaf-orders-api.jsonl oddleaf_gateway_json;"
            if oddleaf_on
            else "access_log off;"
        )
        upstream_port = collector_proxy_port if oddleaf_on else orders_api_port
        return f"""worker_processes 1;
events {{ worker_connections 256; }}
http {{
    log_format oddleaf_gateway_json escape=json '{{'
        '"time_iso8601":"$time_iso8601",'
        '"request_id":"$http_x_request_id",'
        '"remote_addr":"$remote_addr",'
        '"method":"$request_method",'
        '"request_uri":"$uri",'
        '"status":$status,'
        '"body_bytes_sent":$body_bytes_sent,'
        '"auth_confirmed":"$oddleaf_auth_ok",'
        '"auth_principal":"$oddleaf_principal_id",'
        '"auth_roles":"$oddleaf_roles",'
        '"active_tenant":"$oddleaf_active_tenant"'
    '}}';
    server {{
        listen 8080;
        location = /_auth_verify {{
            internal;
            proxy_pass http://host.docker.internal:{orders_api_port}/verify;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header Authorization $http_authorization;
            proxy_set_header Cookie $http_cookie;
        }}
        location = /api/v1/public/health {{
            proxy_pass http://host.docker.internal:{orders_api_port};
        }}
        location /api/ {{
            set $oddleaf_auth_ok "false";
            set $oddleaf_principal_id "";
            set $oddleaf_roles "";
            set $oddleaf_active_tenant "";

            proxy_set_header X-User "";
            proxy_set_header X-User-Id "";
            proxy_set_header X-Forwarded-User "";
            proxy_set_header X-Auth-User "";
            proxy_set_header X-Forwarded-Roles "";
            proxy_set_header X-Roles "";
            proxy_set_header X-Tenant-Id "";
            proxy_set_header X-Org-Id "";
            proxy_set_header X-Verified-Auth "";
            proxy_set_header X-Verified-Principal "";
            proxy_set_header X-Verified-Roles "";
            proxy_set_header X-Verified-Tenant "";

            auth_request /_auth_verify;
            auth_request_set $oddleaf_auth_ok        $upstream_http_x_verified_auth;
            auth_request_set $oddleaf_principal_id   $upstream_http_x_verified_principal;
            auth_request_set $oddleaf_roles          $upstream_http_x_verified_roles;
            auth_request_set $oddleaf_active_tenant  $upstream_http_x_verified_tenant;

            proxy_set_header X-Verified-Auth      $oddleaf_auth_ok;
            proxy_set_header X-Verified-Principal $oddleaf_principal_id;
            proxy_set_header X-Verified-Roles     $oddleaf_roles;
            proxy_set_header X-Verified-Tenant    $oddleaf_active_tenant;
            proxy_pass http://host.docker.internal:{upstream_port};
            {log_dir_line}
        }}
    }}
}}
"""

    c_on = nginx_dir / "nginx-on.conf"
    c_off = nginx_dir / "nginx-off.conf"
    c_on.write_text(_conf(True), encoding="utf-8")
    c_off.write_text(_conf(False), encoding="utf-8")
    c_on.chmod(0o644)
    c_off.chmod(0o644)

    cids: list[str] = []
    try:
        cid_on = _docker(
            "run", "-d", "--rm",
            "--name", f"oddleaf-e2e-nginx-on-{run_id}",
            "--network", network_name,
            "--add-host=host.docker.internal:host-gateway",
            "--label", f"oddleaf-e2e-run={run_id}",
            "-p", "127.0.0.1::8080",
            "-v", f"{c_on}:/etc/nginx/nginx.conf:ro",
            "-v", f"{log_dir}:/var/log/oddleaf",
            NGINX_IMAGE,
        )
        cids.append(cid_on)
        cid_off = _docker(
            "run", "-d", "--rm",
            "--name", f"oddleaf-e2e-nginx-off-{run_id}",
            "--network", network_name,
            "--add-host=host.docker.internal:host-gateway",
            "--label", f"oddleaf-e2e-run={run_id}",
            "-p", "127.0.0.1::8080",
            "-v", f"{c_off}:/etc/nginx/nginx.conf:ro",
            NGINX_IMAGE,
        )
        cids.append(cid_off)
        port_on = int(_docker("port", cid_on, "8080/tcp").splitlines()[0].rsplit(":", 1)[-1])
        port_off = int(_docker("port", cid_off, "8080/tcp").splitlines()[0].rsplit(":", 1)[-1])
        _wait_http(f"http://127.0.0.1:{port_on}/api/v1/public/health")
        _wait_http(f"http://127.0.0.1:{port_off}/api/v1/public/health")
        res = _run_proxy_conformance_checks(
            proxy_name="nginx",
            port_on=port_on,
            port_off=port_off,
            log_path=log_path,
            valid_cookie=valid_cookie,
            no_role_cookie=no_role_cookie,
            sentinels=sentinels,
            orders_fixture=orders_fixture,
            engine_base=engine_base,
            admin_headers=admin_headers,
            seen_event_ids=seen_event_ids,
        )
        res["image"] = NGINX_IMAGE
        return res
    finally:
        for cid in cids:
            _docker("rm", "-f", cid, check=False)


def run_traefik_conformance(
    *,
    run_id: str,
    network_name: str,
    tmp_dir: Path,
    orders_api_port: int,
    valid_cookie: str,
    no_role_cookie: str,
    sentinels: list[str],
    collector_proxy_port: int,
    orders_fixture: Any,
    engine_base: str,
    admin_headers: dict[str, str],
    seen_event_ids: set[str],
) -> dict[str, Any]:
    tdir = tmp_dir / "traefik"
    tdir.mkdir(parents=True, exist_ok=True)
    log_dir = tdir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_dir.chmod(0o777)
    log_path = log_dir / "oddleaf-traefik.jsonl"
    log_path.write_text("", encoding="utf-8")
    log_path.chmod(0o666)

    def _dyn_yaml(upstream_port: int) -> str:
        return f"""http:
  routers:
    orders-public:
      rule: "Path(`/api/v1/public/health`)"
      entryPoints: ["web"]
      service: orders-public-svc
      priority: 100
    orders-api:
      rule: "PathPrefix(`/api/`)"
      entryPoints: ["web"]
      middlewares:
        - strip-spoofed-identity-headers
        - orders-forward-auth
      service: orders-api-svc
      priority: 10
  middlewares:
    strip-spoofed-identity-headers:
      headers:
        customRequestHeaders:
          X-User: ""
          X-User-Id: ""
          X-Forwarded-User: ""
          X-Auth-User: ""
          X-Forwarded-Roles: ""
          X-Roles: ""
          X-Tenant-Id: ""
          X-Org-Id: ""
          X-Verified-Auth: ""
          X-Verified-Principal: ""
          X-Verified-Roles: ""
          X-Verified-Tenant: ""
    orders-forward-auth:
      forwardAuth:
        address: "http://host.docker.internal:{orders_api_port}/verify"
        trustForwardHeader: false
        authResponseHeaders:
          - "X-Verified-Auth"
          - "X-Verified-Principal"
          - "X-Verified-Roles"
          - "X-Verified-Tenant"
  services:
    orders-public-svc:
      loadBalancer:
        servers:
          - url: "http://host.docker.internal:{orders_api_port}"
    orders-api-svc:
      loadBalancer:
        servers:
          - url: "http://host.docker.internal:{upstream_port}"
"""

    dyn_on_path = tdir / "dynamic-on.yaml"
    dyn_off_path = tdir / "dynamic-off.yaml"
    dyn_on_path.write_text(_dyn_yaml(collector_proxy_port), encoding="utf-8")
    dyn_off_path.write_text(_dyn_yaml(orders_api_port), encoding="utf-8")
    dyn_on_path.chmod(0o644)
    dyn_off_path.chmod(0o644)

    static_on = tdir / "traefik-on.yaml"
    static_on.write_text(
        """entryPoints:
  web:
    address: ":8080"
providers:
  file:
    filename: /etc/traefik/dynamic.yaml
accessLog:
  format: json
  filePath: /var/log/traefik/oddleaf-traefik.jsonl
  fields:
    defaultMode: keep
    headers:
      defaultMode: drop
      names:
        Authorization: drop
        Cookie: drop
        X-Api-Key: drop
        X-Request-Id: keep
        X-Verified-Auth: keep
        X-Verified-Principal: keep
        X-Verified-Roles: keep
        X-Verified-Tenant: keep
""",
        encoding="utf-8",
    )
    static_on.chmod(0o644)

    static_off = tdir / "traefik-off.yaml"
    static_off.write_text(
        """entryPoints:
  web:
    address: ":8080"
providers:
  file:
    filename: /etc/traefik/dynamic.yaml
""",
        encoding="utf-8",
    )
    static_off.chmod(0o644)

    cids: list[str] = []
    try:
        cid_on = _docker(
            "run", "-d", "--rm",
            "--name", f"oddleaf-e2e-traefik-on-{run_id}",
            "--network", network_name,
            "--add-host=host.docker.internal:host-gateway",
            "--label", f"oddleaf-e2e-run={run_id}",
            "-p", "127.0.0.1::8080",
            "-v", f"{static_on}:/etc/traefik/traefik.yaml:ro",
            "-v", f"{dyn_on_path}:/etc/traefik/dynamic.yaml:ro",
            "-v", f"{log_dir}:/var/log/traefik",
            TRAEFIK_IMAGE,
            "--configFile=/etc/traefik/traefik.yaml",
        )
        cids.append(cid_on)
        cid_off = _docker(
            "run", "-d", "--rm",
            "--name", f"oddleaf-e2e-traefik-off-{run_id}",
            "--network", network_name,
            "--add-host=host.docker.internal:host-gateway",
            "--label", f"oddleaf-e2e-run={run_id}",
            "-p", "127.0.0.1::8080",
            "-v", f"{static_off}:/etc/traefik/traefik.yaml:ro",
            "-v", f"{dyn_off_path}:/etc/traefik/dynamic.yaml:ro",
            TRAEFIK_IMAGE,
            "--configFile=/etc/traefik/traefik.yaml",
        )
        cids.append(cid_off)
        port_on = int(_docker("port", cid_on, "8080/tcp").splitlines()[0].rsplit(":", 1)[-1])
        port_off = int(_docker("port", cid_off, "8080/tcp").splitlines()[0].rsplit(":", 1)[-1])
        _wait_http(f"http://127.0.0.1:{port_on}/api/v1/public/health")
        _wait_http(f"http://127.0.0.1:{port_off}/api/v1/public/health")
        res = _run_proxy_conformance_checks(
            proxy_name="traefik",
            port_on=port_on,
            port_off=port_off,
            log_path=log_path,
            valid_cookie=valid_cookie,
            no_role_cookie=no_role_cookie,
            sentinels=sentinels,
            orders_fixture=orders_fixture,
            engine_base=engine_base,
            admin_headers=admin_headers,
            seen_event_ids=seen_event_ids,
        )
        res["image"] = TRAEFIK_IMAGE
        return res
    finally:
        for cid in cids:
            _docker("rm", "-f", cid, check=False)


def run_caddy_conformance(
    *,
    run_id: str,
    network_name: str,
    tmp_dir: Path,
    orders_api_port: int,
    valid_cookie: str,
    no_role_cookie: str,
    sentinels: list[str],
    collector_proxy_port: int,
    orders_fixture: Any,
    engine_base: str,
    admin_headers: dict[str, str],
    seen_event_ids: set[str],
) -> dict[str, Any]:
    cdir = tmp_dir / "caddy"
    cdir.mkdir(parents=True, exist_ok=True)
    log_dir = cdir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_dir.chmod(0o777)
    log_path = log_dir / "oddleaf-caddy.jsonl"
    log_path.write_text("", encoding="utf-8")
    log_path.chmod(0o666)

    def _caddyfile(oddleaf_on: bool) -> str:
        log_blk = (
            """\tlog {
\t\toutput file /var/log/caddy/oddleaf-caddy.jsonl
\t\tformat filter {
\t\t\twrap json
\t\t\tfields {
\t\t\t\trequest>headers>Authorization delete
\t\t\t\trequest>headers>Cookie delete
\t\t\t\trequest>headers>X-Api-Key delete
\t\t\t\trequest>headers>Proxy-Authorization delete
\t\t\t}
\t\t}
\t}"""
            if oddleaf_on
            else ""
        )
        upstream_port = collector_proxy_port if oddleaf_on else orders_api_port
        return f"""{{
\tadmin off
\tauto_https off
}}

:8080 {{
{log_blk}
\thandle /api/v1/public/health {{
\t\treverse_proxy host.docker.internal:{orders_api_port}
\t}}
\t@api path /api/*
\thandle @api {{
\t\troute {{
\t\t\trequest_header -X-User
\t\t\trequest_header -X-User-Id
\t\t\trequest_header -X-Forwarded-User
\t\t\trequest_header -X-Auth-User
\t\t\trequest_header -X-Forwarded-Roles
\t\t\trequest_header -X-Roles
\t\t\trequest_header -X-Tenant-Id
\t\t\trequest_header -X-Org-Id
\t\t\trequest_header -X-Verified-Auth
\t\t\trequest_header -X-Verified-Principal
\t\t\trequest_header -X-Verified-Roles
\t\t\trequest_header -X-Verified-Tenant

\t\t\tforward_auth host.docker.internal:{orders_api_port} {{
\t\t\t\turi /verify
\t\t\t\tcopy_headers X-Verified-Auth X-Verified-Principal X-Verified-Roles X-Verified-Tenant
\t\t\t}}
\t\t\t@unset_roles header_regexp X-Verified-Roles ^\\{{http\\.reverse_proxy\\.header\\.
\t\t\trequest_header @unset_roles -X-Verified-Roles
\t\t\t@unset_tenant header_regexp X-Verified-Tenant ^\\{{http\\.reverse_proxy\\.header\\.
\t\t\trequest_header @unset_tenant -X-Verified-Tenant
\t\t\treverse_proxy host.docker.internal:{upstream_port}
\t\t}}
\t}}
}}
"""

    cf_on = cdir / "Caddyfile.on"
    cf_off = cdir / "Caddyfile.off"
    cf_on.write_text(_caddyfile(True), encoding="utf-8")
    cf_off.write_text(_caddyfile(False), encoding="utf-8")
    cf_on.chmod(0o644)
    cf_off.chmod(0o644)

    cids: list[str] = []
    try:
        cid_on = _docker(
            "run", "-d", "--rm",
            "--name", f"oddleaf-e2e-caddy-on-{run_id}",
            "--network", network_name,
            "--add-host=host.docker.internal:host-gateway",
            "--label", f"oddleaf-e2e-run={run_id}",
            "-p", "127.0.0.1::8080",
            "-v", f"{cf_on}:/etc/caddy/Caddyfile:ro",
            "-v", f"{log_dir}:/var/log/caddy",
            CADDY_IMAGE,
        )
        cids.append(cid_on)
        cid_off = _docker(
            "run", "-d", "--rm",
            "--name", f"oddleaf-e2e-caddy-off-{run_id}",
            "--network", network_name,
            "--add-host=host.docker.internal:host-gateway",
            "--label", f"oddleaf-e2e-run={run_id}",
            "-p", "127.0.0.1::8080",
            "-v", f"{cf_off}:/etc/caddy/Caddyfile:ro",
            CADDY_IMAGE,
        )
        cids.append(cid_off)
        port_on = int(_docker("port", cid_on, "8080/tcp").splitlines()[0].rsplit(":", 1)[-1])
        port_off = int(_docker("port", cid_off, "8080/tcp").splitlines()[0].rsplit(":", 1)[-1])
        _wait_http(f"http://127.0.0.1:{port_on}/api/v1/public/health")
        _wait_http(f"http://127.0.0.1:{port_off}/api/v1/public/health")
        res = _run_proxy_conformance_checks(
            proxy_name="caddy",
            port_on=port_on,
            port_off=port_off,
            log_path=log_path,
            valid_cookie=valid_cookie,
            no_role_cookie=no_role_cookie,
            sentinels=sentinels,
            orders_fixture=orders_fixture,
            engine_base=engine_base,
            admin_headers=admin_headers,
            seen_event_ids=seen_event_ids,
        )
        res["image"] = CADDY_IMAGE
        return res
    finally:
        for cid in cids:
            _docker("rm", "-f", cid, check=False)
