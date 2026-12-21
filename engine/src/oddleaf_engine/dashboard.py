"""Operator sign-in for the single-process dashboard."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import logging
import os
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx
import jwt
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from .operator_oidc import Provider
from .operators import Account, Operators, hash_password, username

log = logging.getLogger(__name__)
# Provider responses and library error messages may contain grants or claims.
# Only expose the failure category to logs and to the browser.
OIDC_ERRORS = (
    httpx.HTTPError,
    jwt.PyJWTError,
    TimeoutError,
    PermissionError,
    ValueError,
    TypeError,
    LookupError,
    OverflowError,
    AttributeError,
)


class Credentials(BaseModel):
    name: str = Field(default="", max_length=64)
    password: str = Field(min_length=1, max_length=256)
    setup_code: str = Field(default="", max_length=512)
    new_password: str = Field(default="", max_length=256)


async def credentials(request: Request) -> Credentials:
    # Do not reflect passwords in FastAPI's validation responses.
    try:
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 8192:
                raise HTTPException(413, "Sign-in request too large.")
            body.extend(chunk)
        return Credentials.model_validate_json(body)
    except ValidationError:
        raise HTTPException(
            400, "Check the required fields and their lengths."
        ) from None


@dataclass
class Session:
    account: Account
    last: float
    end: float


def fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Dashboard:
    def __init__(self, path: str, prefix: str, audit):
        self.accounts = Operators(path)
        self.audit = audit
        self.origin = os.getenv("ODDLEAF_PUBLIC_URL", "http://127.0.0.1:8000").rstrip(
            "/"
        )
        url = urlsplit(self.origin)
        self.secure = url.scheme == "https"
        if (
            not url.hostname
            or url.username is not None
            or url.path
            or url.query
            or url.fragment
            or not (
                self.secure
                or url.scheme == "http"
                and url.hostname in ("127.0.0.1", "localhost", "::1")
            )
        ):
            raise ValueError(
                "Set ODDLEAF_PUBLIC_URL to the external HTTPS origin or a loopback HTTP origin."
            )
        self.home = self.origin + prefix + "/"
        self.cookie = ("__Host-" if self.secure else "") + "oddleaf_operator"
        self.cookie_args = {
            "secure": self.secure,
            "httponly": True,
            "samesite": "lax",
            "path": "/",
        }
        self.idle = int(os.getenv("ODDLEAF_SESSION_IDLE_SECONDS", "1800"))
        self.ttl = int(os.getenv("ODDLEAF_SESSION_MAX_SECONDS", "28800"))
        if not 60 <= self.idle <= self.ttl <= 86400:
            raise ValueError(
                "Expected 60 <= idle timeout <= session maximum <= 86400 seconds."
            )
        self.passwords = os.getenv("ODDLEAF_PASSWORD_LOGIN", "true").lower()
        if self.passwords not in ("true", "false"):
            raise ValueError("ODDLEAF_PASSWORD_LOGIN must be true or false")
        self.basic = os.getenv("ODDLEAF_HTTP_BASIC", "false").lower() == "true"
        self.setup = os.getenv("ODDLEAF_SETUP_CODE", "").strip()
        if self.setup and not 32 <= len(self.setup) <= 512:
            raise ValueError(
                "Use a randomly generated setup code of 32–512 characters."
            )
        self.provider = (
            Provider(self.home + "auth/oidc/callback")
            if os.getenv("ODDLEAF_OIDC_ISSUER")
            else None
        )
        if self.passwords == "false" and (not self.provider or self.basic):
            raise ValueError(
                "Disabling passwords requires OIDC and disables HTTP Basic."
            )
        self.sessions: dict[str, Session] = {}
        self.attempts: dict[str, list[float]] = {}
        self.workers = asyncio.Semaphore(2)

    def guard(self, request: Request):
        # Require a non-simple request and the configured browser origin. Never infer it from Host.
        if (
            request.headers.get("origin") != self.origin
            or request.headers.get("x-oddleaf-request") != "console"
        ):
            raise HTTPException(403, "Use the configured Oddleaf console origin.")

    def limit(self, request: Request, key: str):
        now = time.monotonic()
        peer = request.client.host if request.client else "unknown"
        if len(self.attempts) > 2048:
            self.attempts = {
                k: v for k, v in self.attempts.items() if v and v[-1] > now - 60
            }
        for label, limit in (
            ("global", 120),
            ("peer:" + peer, 60),
            ("user:" + key.lower(), 8 if key else 120),
        ):
            attempts = [t for t in self.attempts.get(label, []) if t > now - 60]
            if len(attempts) >= limit:
                raise HTTPException(
                    429,
                    "Too many sign-in attempts. Try again in a minute.",
                    headers={"Retry-After": "60"},
                )
            self.attempts[label] = [*attempts, now]

    def key(self, request: Request) -> str:
        return fingerprint(request.cookies.get(self.cookie, ""))

    def active(self, request: Request) -> Session | None:
        key = self.key(request)
        session = self.sessions.get(key)
        now = time.monotonic()
        if session and (
            now >= session.end
            or now - session.last >= self.idle
            or not self.accounts.current(session.account)
        ):
            self.sessions.pop(key, None)
            return None
        return session

    def revoke(self, account: Account):
        self.sessions = {
            k: v for k, v in self.sessions.items() if v.account.name != account.name
        }

    def issue(
        self,
        request: Request,
        response: Response,
        account: Account,
        ttl: float | None = None,
    ):
        now = time.monotonic()
        lifetime = self.ttl if ttl is None else min(self.ttl, int(ttl))
        if lifetime <= 0 or not self.accounts.current(account):
            raise HTTPException(401, "Sign in again.")
        self.sessions.pop(self.key(request), None)
        self.sessions = {
            k: v
            for k, v in self.sessions.items()
            if v.end > now and now - v.last < self.idle
        }
        previous = [
            k for k, v in self.sessions.items() if v.account.name == account.name
        ]
        if len(previous) >= 10:
            self.sessions.pop(previous[0])
        if len(self.sessions) >= 4096:
            raise HTTPException(503, "Session capacity reached.")
        raw = secrets.token_urlsafe(32)
        self.sessions[fingerprint(raw)] = Session(account, now, now + lifetime)
        response.set_cookie(self.cookie, raw, max_age=lifetime, **self.cookie_args)
        self.audit(account, "sign_in")

    async def verify(self, request: Request, name: str, password: str) -> Account:
        self.limit(request, name)
        async with self.workers:
            row = self.accounts.lookup(name)
            account = await run_in_threadpool(self.accounts.verify, row, password)
        if not account or not self.accounts.current(account):
            self.audit(None, "password_rejected")
            raise HTTPException(401, "Incorrect username or passphrase.")
        self.attempts.pop("user:" + name.lower(), None)
        return account

    async def prepare(self, request: Request):
        header = request.headers.get("authorization", "")
        if header.lower().startswith("basic "):
            if not self.basic:
                raise HTTPException(401, "HTTP Basic is disabled.")
            if request.method not in ("GET", "HEAD", "OPTIONS") and (
                request.headers.get("x-oddleaf-request") != "api"
                or "origin" in request.headers
            ):
                raise HTTPException(
                    403, "Use an API client with X-Oddleaf-Request: api."
                )
            try:
                if len(header) > 2048:
                    raise ValueError
                name, pw = (
                    base64.b64decode(header[6:], validate=True).decode().split(":", 1)
                )
                if len(pw) > 256:
                    raise ValueError
                name = username(name)
            except (ValueError, binascii.Error):
                raise HTTPException(401, "Invalid Basic credentials.") from None
            request.state.basic = await self.verify(request, name, pw)
        elif (
            not header
            and self.cookie in request.cookies
            and request.method not in ("GET", "HEAD", "OPTIONS")
        ):
            self.guard(request)

    def mount(self, app: FastAPI):
        @app.get("/auth/options")
        async def options():
            local = self.passwords == "true"
            return {
                "password": local,
                "oidc": bool(self.provider),
                "setup": local and self.accounts.empty() and bool(self.setup),
                "unconfigured": local
                and self.accounts.empty()
                and not self.setup
                and not self.provider,
            }

        @app.post("/auth/{action}", include_in_schema=False)
        async def submit(action: str, request: Request, response: Response):
            self.guard(request)
            if action == "sso" and self.provider:
                self.limit(request, "")
                browser = secrets.token_urlsafe(32)
                try:
                    async with asyncio.timeout(12):
                        url = await self.provider.start(browser)
                except OIDC_ERRORS:
                    self.audit(None, "oidc_unavailable")
                    raise HTTPException(
                        503, "Could not reach or verify the identity provider."
                    ) from None
                response.set_cookie(
                    self.cookie + "_flow", browser, max_age=300, **self.cookie_args
                )
                return {"url": url}
            if action in ("setup", "login") and self.passwords == "true":
                form = await credentials(request)
                if action == "setup":
                    self.limit(request, "setup")
                    if not self.setup or not secrets.compare_digest(
                        self.setup.encode(), form.setup_code.encode()
                    ):
                        self.audit(None, "setup_rejected")
                        raise HTTPException(403, "Invalid or expired setup code.")
                    try:
                        name = username(form.name)
                        async with self.workers:
                            digest = await run_in_threadpool(
                                hash_password, form.password
                            )
                    except ValueError as exc:
                        raise HTTPException(400, str(exc)) from None
                    if not self.accounts.bootstrap(name, digest):
                        raise HTTPException(409, "Setup is complete. Sign in instead.")
                    account = Account(name, "admin", 1)
                    self.audit(account, "setup")
                else:
                    account = await self.verify(request, form.name, form.password)
                self.issue(request, response, account)
                return {"ok": True}

            session = self.active(request)
            if not session:
                raise HTTPException(401, "Sign in again.")
            account = session.account
            if action == "touch":
                session.last = time.monotonic()
                return {"ok": True}
            if action == "password" and account.method == "password":
                form = await credentials(request)
                current = await self.verify(request, account.name, form.password)
                if current != account or not self.active(request):
                    raise HTTPException(401, "Sign in again.")
                if form.password == form.new_password:
                    raise HTTPException(400, "Use a different passphrase.")
                try:
                    async with self.workers:
                        digest = await run_in_threadpool(
                            hash_password, form.new_password
                        )
                except ValueError as exc:
                    raise HTTPException(400, str(exc)) from None
                if not self.active(request) or not self.accounts.change(
                    account, digest
                ):
                    raise HTTPException(401, "Sign in again.")
            elif action not in ("logout", "logout-all"):
                raise HTTPException(404, "Unknown session action.")
            if action == "logout":
                self.sessions.pop(self.key(request), None)
            else:
                self.revoke(account)
            response.delete_cookie(self.cookie, **self.cookie_args)
            self.audit(account, action)
            return {"ok": True}

        @app.get("/auth/oidc/callback", include_in_schema=False)
        async def callback(request: Request):
            provider = self.provider
            if not provider:
                raise HTTPException(404, "Single sign-on is disabled.")
            q = request.query_params
            result = RedirectResponse(self.home, status_code=303)
            try:
                if q.get("iss", provider.issuer) != provider.issuer:
                    raise ValueError
                async with asyncio.timeout(18):
                    account, ttl = await provider.finish(
                        q.get("state", ""),
                        request.cookies.get(self.cookie + "_flow", ""),
                        q.get("code", ""),
                    )
                self.issue(request, result, account, ttl)
            except OIDC_ERRORS as exc:
                reason = "group" if isinstance(exc, PermissionError) else "oidc"
                self.audit(None, reason + "_rejected")
                log.warning("Operator OIDC login failed (%s)", type(exc).__name__)
                result = RedirectResponse(
                    self.home + "?signin=" + reason, status_code=303
                )
            result.delete_cookie(self.cookie + "_flow", **self.cookie_args)
            return result
