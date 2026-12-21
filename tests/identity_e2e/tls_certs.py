"""Ephemeral test-only TLS & mTLS certificate generation using OpenSSL CLI.

Generates an isolated ephemeral Root CA plus server and client certificates in a
temporary directory so zero production credentials or persistent keys ever touch
the repository.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CertPair:
    cert: Path
    key: Path


@dataclass(frozen=True)
class EphemeralPKI:
    root_dir: Path
    ca_cert: Path
    ca_key: Path
    keycloak: CertPair
    collector_grpc: CertPair
    collector_assertion: CertPair
    envoy_client: CertPair
    app_middleware_client: CertPair
    gateway_conformance_client: CertPair
    rogue_untrusted_client: CertPair


def _run_openssl(*args: str, cwd: Path) -> None:
    subprocess.run(
        ["openssl", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        timeout=30,
    )


def _issue_cert(
    out_dir: Path,
    name: str,
    ca_cert: Path,
    ca_key: Path,
    *,
    cn: str,
    san: str,
    eku: str,
) -> CertPair:
    key = out_dir / f"{name}.key"
    csr = out_dir / f"{name}.csr"
    cert = out_dir / f"{name}.crt"
    ext = out_dir / f"{name}.ext"

    ext.write_text(
        "\n".join(
            [
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature,keyEncipherment",
                f"extendedKeyUsage={eku}",
                "subjectKeyIdentifier=hash",
                "authorityKeyIdentifier=keyid,issuer",
                f"subjectAltName={san}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    _run_openssl("genrsa", "-out", str(key), "2048", cwd=out_dir)
    _run_openssl(
        "req",
        "-new",
        "-key",
        str(key),
        "-subj",
        f"/CN={cn}",
        "-out",
        str(csr),
        cwd=out_dir,
    )
    _run_openssl(
        "x509",
        "-req",
        "-in",
        str(csr),
        "-CA",
        str(ca_cert),
        "-CAkey",
        str(ca_key),
        "-CAcreateserial",
        "-out",
        str(cert),
        "-days",
        "1",
        "-sha256",
        "-extfile",
        str(ext),
        cwd=out_dir,
    )
    # World-readable inside ephemeral tmpdir so non-root container UIDs (e.g. keycloak 1000, envoy 101) can read mounted certs.
    cert.chmod(0o644)
    key.chmod(0o644)
    return CertPair(cert=cert, key=key)


def generate_ephemeral_pki(base_dir: Path) -> EphemeralPKI:
    pki_dir = base_dir / "pki"
    pki_dir.mkdir(parents=True, exist_ok=True)
    pki_dir.chmod(0o755)

    ca_key = pki_dir / "ca.key"
    ca_cert = pki_dir / "ca.crt"
    _run_openssl("genrsa", "-out", str(ca_key), "2048", cwd=pki_dir)
    _run_openssl(
        "req",
        "-x509",
        "-new",
        "-nodes",
        "-key",
        str(ca_key),
        "-sha256",
        "-days",
        "1",
        "-subj",
        "/CN=Oddleaf-E2E-Ephemeral-CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-addext",
        "subjectKeyIdentifier=hash",
        "-addext",
        "authorityKeyIdentifier=keyid:always,issuer",
        "-out",
        str(ca_cert),
        cwd=pki_dir,
    )
    ca_cert.chmod(0o644)
    ca_key.chmod(0o600)

    keycloak = _issue_cert(
        pki_dir,
        "keycloak",
        ca_cert,
        ca_key,
        cn="keycloak",
        san="DNS:localhost,DNS:keycloak,IP:127.0.0.1",
        eku="serverAuth",
    )
    collector_grpc = _issue_cert(
        pki_dir,
        "collector-grpc",
        ca_cert,
        ca_key,
        cn="oddleaf-collector",
        san="DNS:localhost,DNS:host.docker.internal,DNS:oddleaf-collector,IP:127.0.0.1",
        eku="serverAuth",
    )
    collector_assertion = _issue_cert(
        pki_dir,
        "collector-assertion",
        ca_cert,
        ca_key,
        cn="oddleaf-collector-assertion",
        san="DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1",
        eku="serverAuth",
    )
    envoy_client = _issue_cert(
        pki_dir,
        "orders-ingress-mtls",
        ca_cert,
        ca_key,
        cn="orders-ingress-mtls",
        san="DNS:orders-ingress-mtls",
        eku="clientAuth",
    )
    app_middleware_client = _issue_cert(
        pki_dir,
        "orders-app-peer",
        ca_cert,
        ca_key,
        cn="orders-app-peer",
        san="DNS:orders-app-peer",
        eku="clientAuth",
    )
    gateway_conformance_client = _issue_cert(
        pki_dir,
        "gateway-conformance-peer",
        ca_cert,
        ca_key,
        cn="gateway-conformance-peer",
        san="DNS:gateway-conformance-peer",
        eku="clientAuth",
    )
    rogue_untrusted_client = _issue_cert(
        pki_dir,
        "rogue-untrusted-peer",
        ca_cert,
        ca_key,
        cn="rogue-untrusted-peer",
        san="DNS:rogue-untrusted-peer",
        eku="clientAuth",
    )

    return EphemeralPKI(
        root_dir=pki_dir,
        ca_cert=ca_cert,
        ca_key=ca_key,
        keycloak=keycloak,
        collector_grpc=collector_grpc,
        collector_assertion=collector_assertion,
        envoy_client=envoy_client,
        app_middleware_client=app_middleware_client,
        gateway_conformance_client=gateway_conformance_client,
        rogue_untrusted_client=rogue_untrusted_client,
    )
