"""Browser-only OIDC. The collector's monitored identities are never operators."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from .operators import ROLES, Account


def endpoint(url: str) -> str:
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.fragment
    ):
        raise ValueError("Operator OIDC endpoints must use HTTPS.")
    return url


@dataclass
class Flow:
    expires: float
    nonce: str
    verifier: str
    token_url: str
    jwks_url: str
    browser: str


class Provider:
    def __init__(self, callback: str):
        self.issuer = endpoint(os.environ["ODDLEAF_OIDC_ISSUER"])
        self.client = os.environ["ODDLEAF_OIDC_CLIENT_ID"].strip()
        self.secret = os.environ["ODDLEAF_OIDC_CLIENT_SECRET"].strip()
        self.claim = os.getenv("ODDLEAF_OIDC_GROUP_CLAIM", "groups")
        self.mapping = json.loads(os.environ["ODDLEAF_OIDC_GROUPS"])
        if (
            not self.client
            or not self.secret
            or not self.claim
            or not isinstance(self.mapping, dict)
            or not self.mapping
            or not all(
                key.strip() and role in ROLES for key, role in self.mapping.items()
            )
        ):
            raise ValueError(
                "Configure an OIDC client and exact group-to-role mappings."
            )
        self.callback = callback
        self.tls = ssl.create_default_context(
            cafile=os.getenv("ODDLEAF_OIDC_CA_FILE") or None
        )
        self.pending: dict[str, Flow] = {}

    def http(self):
        return httpx.AsyncClient(
            verify=self.tls, timeout=8, trust_env=False, follow_redirects=False
        )

    async def start(self, browser: str) -> str:
        async with self.http() as client:
            discovery = (
                (
                    await client.get(
                        self.issuer.rstrip("/") + "/.well-known/openid-configuration"
                    )
                )
                .raise_for_status()
                .json()
            )
        if discovery["issuer"] != self.issuer:
            raise ValueError("Issuer mismatch")
        state = secrets.token_urlsafe(32)
        flow = Flow(
            time.monotonic() + 300,
            secrets.token_urlsafe(32),
            secrets.token_urlsafe(48),
            endpoint(discovery["token_endpoint"]),
            endpoint(discovery["jwks_uri"]),
            browser,
        )
        url = endpoint(discovery["authorization_endpoint"])
        self.pending = {
            k: v for k, v in self.pending.items() if v.expires > time.monotonic()
        }
        if len(self.pending) >= 512:
            raise ValueError("Too many outstanding sign-ins")
        self.pending[state] = flow
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(flow.verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        return (
            url
            + ("&" if "?" in url else "?")
            + urlencode(
                {
                    "client_id": self.client,
                    "response_type": "code",
                    "scope": "openid profile",
                    "redirect_uri": self.callback,
                    "state": state,
                    "nonce": flow.nonce,
                    "code_challenge_method": "S256",
                    "code_challenge": challenge,
                }
            )
        )

    async def finish(
        self, state: str, browser: str, code: str
    ) -> tuple[Account, float]:
        flow = self.pending.get(state)
        if (
            not flow
            or flow.expires <= time.monotonic()
            or not secrets.compare_digest(flow.browser, browser)
            or not code
        ):
            raise ValueError("Invalid login transaction")
        del self.pending[state]
        async with self.http() as client:
            response = await client.post(
                flow.token_url,
                auth=(self.client, self.secret),
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.callback,
                    "code_verifier": flow.verifier,
                },
            )
            token = response.raise_for_status().json()["id_token"]
            keys = (await client.get(flow.jwks_url)).raise_for_status().json()["keys"]
        header = jwt.get_unverified_header(token)
        alg = header.get("alg")
        if alg not in ("RS256", "ES256"):
            raise ValueError("Unsupported signing algorithm")
        (key,) = [
            key
            for key in keys
            if key.get("kid") == header.get("kid")
            and key.get("use", "sig") == "sig"
            and key.get("alg", alg) == alg
            and key["kty"] == ("RSA" if alg == "RS256" else "EC")
        ]
        payload = jwt.decode(
            token,
            jwt.PyJWK.from_dict(key, algorithm=alg).key,
            algorithms=[alg],
            audience=self.client,
            issuer=self.issuer,
            options={"require": ["exp", "iat", "sub", "iss", "aud", "nonce"]},
        )
        if (
            payload["nonce"] != flow.nonce
            or not payload["sub"]
            or payload.get("azp", self.client) != self.client
        ):
            raise ValueError("Unexpected ID token")
        if (
            isinstance(payload["aud"], list)
            and len(payload["aud"]) > 1
            and "azp" not in payload
        ):
            raise ValueError("Missing authorized party")
        groups = payload.get(self.claim)
        if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
            raise PermissionError
        roles = {self.mapping.get(g) for g in groups}
        role = next((r for r in reversed(ROLES) if r in roles), None)
        if not role:
            raise PermissionError
        # Never key authorization on a mutable username, email or display name.
        operator = (
            "oidc:"
            + hashlib.sha256(
                json.dumps([self.issuer, payload["sub"]]).encode()
            ).hexdigest()[:32]
        )
        return Account(operator, role, method="oidc"), float(
            payload["exp"]
        ) - time.time()
