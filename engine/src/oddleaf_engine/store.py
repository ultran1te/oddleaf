"""Per-(service, logical_profile) and per-(service, client_ip) behavioral state store (v0.4.0).

Tracks:
- Decoupled logical profile continuity for rotating short-lived tokens/sessions (without merging shared NATs)
- Cross-identity anonymous registration/auth provenance & fresh-account probation priors (v0.4.0)
- Multi-modal clean operating regimes (K<=3) + robust per-dimension variance envelopes (anti-poisoning)
- Veteran trust status & Sybil-resistant cross-subnet veteran transition adoption (deploy-shift safe)
- Sliding-window (5m) and long-term baseline statistics + clean per-route byte & pagination (p50/p90) envelopes
- Distinct ID tracking per (route_template, slot), ID novelty rate, numeric sequentiality
- Cross-actor ID ownership table for IDOR detection (ignoring shared/public & pagination slots)
- Per-actor, per-cluster, and service-wide Laplace-smoothed Markov transition tables
- Step-0 doc/recon tracker with scraping kinematics (inter-doc cadence, machine spec dumps, dwell time)
- Classic Layer-1 context sets (IPs, /24 subnets, User-Agents, UA families, header/TLS fingerprints)
"""

from __future__ import annotations

import math
import re
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field

from typing import Any

import numpy as np

from oddleaf_engine.identity_trust import ResolvedIdentityDecision
from oddleaf_engine.inverted_pyramid import ip_subnet24
from oddleaf_engine.policy import OddleafPolicy
from oddleaf_engine.schemas import TelemetryEvent

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Pagination/sorting query parameters are not private owned object identifiers.
PAGINATION_QUERY_SLOTS = frozenset(
    {
        "query:page",
        "query:per_page",
        "query:perpage",
        "query:limit",
        "query:offset",
        "query:sort",
        "query:order",
        "query:cursor",
        "query:size",
        "query:count",
    }
)

RECON_PATH_MARKERS = (
    "/openapi",
    "/swagger",
    "/api-docs",
    "/redoc",
    "/.well-known/",
    "/robots.txt",
    "/sitemap.xml",
    "/docs",
)

MACHINE_SPEC_MARKERS = (
    "/swagger.v1.json",
    "/swagger.json",
    "/openapi.json",
    "/openapi.yaml",
    "/api-docs",
    "/.well-known/",
)

_UA_TOKEN_RE = re.compile(r"^([a-zA-Z0-9._-]+)")
_ROUTE_TOKEN_RE = re.compile(r"[^a-z0-9]+")

# Generic, environment-agnostic auth/signup provisioning tokens (NEVER app-specific paths!)
AUTH_HANDSHAKE_TOKENS = frozenset(
    {
        "auth",
        "login",
        "signin",
        "token",
        "tokens",
        "oauth",
        "session",
        "sessions",
    }
)
REGISTRATION_TOKENS = frozenset(
    {
        "signup",
        "register",
        "registration",
        "user",
        "users",
        "account",
        "accounts",
    }
)


def classify_anon_provision_event(event: TelemetryEvent) -> tuple[bool, bool]:
    """Return (is_registration_write, is_auth_mint) for an unauthenticated POST handshake.

    100% generic across REST/BaaS/web apps (e.g. POST /users, POST /signup, POST /auth-with-password,
    POST /login, POST /oauth/token). Never hardcodes app-specific routes.
    """
    if event.actor_type != "anonymous" or event.method != "POST":
        return False, False
    if not (200 <= event.status_code < 300):
        return False, False
    tokens = {t for t in _ROUTE_TOKEN_RE.split(event.route_template.lower()) if t}
    is_auth = bool(tokens & AUTH_HANDSHAKE_TOKENS)
    is_reg = bool(tokens & REGISTRATION_TOKENS) and not is_auth
    # Explicit signup/register always counts as registration even if combined with auth tokens
    if tokens & {"signup", "register", "registration"}:
        is_reg = True
    return is_reg, is_auth


def is_pagination_slot(slot: str) -> bool:
    return slot.lower() in PAGINATION_QUERY_SLOTS


def is_recon_event(event: TelemetryEvent) -> bool:
    if event.is_doc_or_recon_path:
        return True
    path = event.route_template.lower()
    return any(path == m or path.startswith(m) or f"{m}." in path for m in RECON_PATH_MARKERS)


def is_machine_spec_path(route_template: str) -> bool:
    path = route_template.lower()
    return any(m in path for m in MACHINE_SPEC_MARKERS)


def ua_family(user_agent: str) -> str:
    """Normalize User-Agent to a stable client family so minor browser version bumps
    (e.g. Chrome/130 -> Chrome/131) do not trigger false context shifts, while genuine
    client switches (Chrome -> python-requests / Go-http-client) stand out clearly.
    """
    ua = (user_agent or "").strip()
    if not ua:
        return "empty"
    low = ua.lower()
    if "python-requests" in low or "python-httpx" in low or "urllib" in low or "aiohttp" in low:
        return "script:python"
    if "go-http-client" in low:
        return "script:go-http"
    if low.startswith("curl/"):
        return "script:curl"
    if "sqlmap" in low or "nuclei" in low or "ffuf" in low or "nikto" in low or "gobuster" in low:
        return "scanner:offsec"
    if "postman" in low or "insomnia" in low or "httpie" in low:
        return "tool:api-client"
    if "mozilla/" in low:
        if "edg/" in low:
            return "browser:edge"
        if "firefox/" in low:
            return "browser:firefox"
        if "chrome/" in low or "crios/" in low:
            return "browser:chrome"
        if "safari/" in low:
            return "browser:safari"
        return "browser:other"
    # Custom app/CLI/agent UAs: strip version after '/'
    first = ua.split()[0]
    base = first.split("/")[0].lower()
    m = _UA_TOKEN_RE.match(base)
    return f"client:{m.group(1)}" if m else "client:other"


@dataclass
class OperatingRegime:
    """One clean behavioral mode for a multi-modal logical profile.

    INVARIANT: OperatingRegime MUST ONLY be created or updated from verified-clean
    non-anomalous windows (never from flagged/high-suspicion windows) to prevent baseline poisoning.
    """

    centroid: np.ndarray
    var: np.ndarray
    count: int = 1
    last_seen_ms: int = 0


@dataclass(slots=True)
class WindowEvent:
    """Compact representation of a telemetry event kept in an actor's sliding window."""

    timestamp_ms: int
    method: str
    route_template: str
    status_code: int
    req_bytes: int
    resp_bytes: int
    latency_ms: float
    client_ip: str
    user_agent: str
    header_fingerprint: str
    tls_fingerprint: str
    is_recon: bool
    # Tuple of (slot, value_hash, kind, numeric_value) for non-pagination IDs
    resource_ids: tuple[tuple[str, str, str, int | None], ...]
    novel_id_count: int
    total_id_count: int
    # Tuple of ((route_template, slot, value_hash), primary_owner_actor_id)
    cross_actor_hits: tuple[tuple[tuple[str, str, str], str], ...]
    # Optional generic pagination limit magnitude (v0.3.0 / INC-002)
    requested_page_size: int | None = None
    # True when this event is a 2xx zero-ID sensitive/bulk list-route read
    is_sensitive_list_route: bool = False
    # True when this event was a strong bulk list pull (v0.5.0)
    is_bulk_list_pull: bool = False
    # True when this 2xx response exceeds BOTH warm route p90/Log-MAD AND the actor's personal baseline (Stage 2C)
    is_actor_route_unusual_bulk: bool = False
    # Unified log-odds evidence bits & triggering channels for this event (v0.5.0)
    evidence_bits: float = 0.0
    evidence_channels: tuple[str, ...] = ()


@dataclass
class PendingOnboardingSession:
    """Tracks a newly provisioned account's first 60s before deferred clean commit (v0.5.0)."""

    actor_id: str
    subnet24: str
    ua_family: str
    header_fp: str
    started_ms: int
    event_count: int = 0
    mount_routes: list[str] = field(default_factory=list)
    all_routes: set[str] = field(default_factory=set)
    list_pulls_before_detail: int = 0
    saw_detail: bool = False
    route_page_sizes: dict[str, int] = field(default_factory=dict)
    route_resp_bytes: dict[str, int] = field(default_factory=dict)
    had_alert: bool = False
    had_foreign_idor: bool = False
    had_auth_err: bool = False
    finalized: bool = False


@dataclass
class OnboardingCohortModel:
    """Sybil-resistant learned prior of normal first-60s new-user onboarding behavior (v0.5.0).

    INVARIANT: Only commits sessions that complete cleanly (zero alerts, zero foreign IDOR,
    zero 401/403 auth errors), with per-/24 deduplication and a <=35% header-fingerprint diversity
    cap so coordinated Sybil botnets cannot poison the onboarding prior.
    """

    committed_sessions: int = 0
    committed_subnets: deque[str] = field(default_factory=lambda: deque(maxlen=256))
    recent_subnet_commits: dict[str, int] = field(default_factory=dict)
    committed_ua_families: Counter[str] = field(default_factory=Counter)
    committed_header_fps: Counter[str] = field(default_factory=Counter)
    recent_header_fps: deque[str] = field(default_factory=lambda: deque(maxlen=32))
    route_session_counts: Counter[str] = field(default_factory=Counter)
    mount_bundle_counts: Counter[frozenset[str]] = field(default_factory=Counter)
    list_pulls_before_detail: deque[int] = field(default_factory=lambda: deque(maxlen=128))
    route_page_sizes: dict[str, deque[int]] = field(default_factory=dict)
    route_resp_bytes: dict[str, deque[int]] = field(default_factory=dict)

    def is_warm(self) -> bool:
        if self.committed_sessions < 5:
            return False
        if len(set(self.committed_subnets)) < 5:
            return False
        if len(self.committed_ua_families) < 2:
            return False
        if self.recent_header_fps:
            top_cnt = Counter(self.recent_header_fps).most_common(1)[0][1]
            if (top_cnt / len(self.recent_header_fps)) > 0.45:
                return False
        return True

    def maybe_commit_session(
        self,
        sess: PendingOnboardingSession,
        now_ms: int,
        last_risk_score: float,
    ) -> bool:
        """Deferred clean commit once onboarding session reaches 60s or 8 clean events."""
        if sess.finalized:
            return False
        age_ms = now_ms - sess.started_ms
        if age_ms < 60_000 and sess.event_count < 8:
            return False
        sess.finalized = True

        # anti-poisoning: never learn from alerted, foreign-IDOR, or auth-error sessions
        if sess.had_alert or sess.had_foreign_idor or sess.had_auth_err or last_risk_score >= 28.0:
            return False

        # Subnet deduplication (at most 1 commit per /24 per 6h)
        prev_sub_ts = self.recent_subnet_commits.get(sess.subnet24)
        if prev_sub_ts is not None and (now_ms - prev_sub_ts) < 6 * 3600 * 1000:
            return False

        # Header-fingerprint diversity cap (stops cohesive Sybil botnets from poisoning)
        if sess.header_fp and len(self.recent_header_fps) >= 4:
            hdr_cnt = sum(1 for h in self.recent_header_fps if h == sess.header_fp)
            if (hdr_cnt / len(self.recent_header_fps)) > 0.35:
                return False

        self.committed_sessions += 1
        self.committed_subnets.append(sess.subnet24)
        self.recent_subnet_commits[sess.subnet24] = now_ms
        if len(self.recent_subnet_commits) > 2048:
            cutoff = now_ms - 6 * 3600 * 1000
            for k in [k for k, ts in self.recent_subnet_commits.items() if ts < cutoff]:
                del self.recent_subnet_commits[k]
        if sess.ua_family:
            self.committed_ua_families[sess.ua_family] += 1
        if sess.header_fp:
            self.committed_header_fps[sess.header_fp] += 1
            self.recent_header_fps.append(sess.header_fp)
        for rt in sess.all_routes:
            self.route_session_counts[rt] += 1
        if len(sess.mount_routes) >= 2:
            self.mount_bundle_counts[frozenset(sess.mount_routes)] += 1
        self.list_pulls_before_detail.append(sess.list_pulls_before_detail)
        for rt, psz in sess.route_page_sizes.items():
            dq = self.route_page_sizes.setdefault(rt, deque(maxlen=64))
            dq.append(psz)
        for rt, rb in sess.route_resp_bytes.items():
            dq = self.route_resp_bytes.setdefault(rt, deque(maxlen=64))
            dq.append(rb)
        return True

    def onboarding_route_prob(self, route_template: str) -> float:
        if self.committed_sessions <= 0:
            return 0.0
        cnt = self.route_session_counts.get(route_template, 0)
        return cnt / self.committed_sessions

    def is_normal_onboarding_route(
        self,
        route_template: str,
        page_size: int | None = None,
        resp_bytes: int = 0,
    ) -> bool:
        """True when route & payload fit the learned clean onboarding cohort."""
        if not self.is_warm():
            return False
        if self.onboarding_route_prob(route_template) < 0.20:
            return False
        if page_size is not None and page_size > 0:
            pdq = self.route_page_sizes.get(route_template)
            if pdq:
                ps = sorted(pdq)
                p90_p = float(ps[min(len(ps) - 1, int(0.9 * (len(ps) - 1)))])
                if page_size > max(20, int(1.5 * p90_p)):
                    return False
            elif page_size > 25:
                return False
        bdq = self.route_resp_bytes.get(route_template)
        if bdq and resp_bytes > 0:
            bs = sorted(bdq)
            p90_b = float(bs[min(len(bs) - 1, int(0.9 * (len(bs) - 1)))])
            if resp_bytes > max(8_192, int(1.8 * p90_b)):
                return False
        return True

    def is_known_onboarding_header(self, header_fp: str) -> bool:
        """True if this header fingerprint has been seen across >= 2 clean onboarding sessions."""
        return bool(header_fp and self.committed_header_fps.get(header_fp, 0) >= 2)

    def mount_list_p90(self) -> float:
        if not self.list_pulls_before_detail:
            return 0.0
        s = sorted(self.list_pulls_before_detail)
        return float(s[min(len(s) - 1, int(0.9 * (len(s) - 1)))])

    def snapshot(self) -> dict[str, object]:
        top_routes = [
            {"route": rt, "share": round(cnt / max(1, self.committed_sessions), 3)}
            for rt, cnt in self.route_session_counts.most_common(6)
        ]
        return {
            "is_warm": self.is_warm(),
            "committed_sessions": self.committed_sessions,
            "distinct_subnets": len(set(self.committed_subnets)),
            "distinct_ua_families": len(self.committed_ua_families),
            "mount_list_p90": round(self.mount_list_p90(), 2),
            "top_onboarding_routes": top_routes,
        }


@dataclass
class ReconRecord:
    """Recent Step-0 recon hits with doc-reading kinematics and post-recon API exploration."""

    hits: deque[tuple[int, str]] = field(default_factory=lambda: deque(maxlen=64))
    post_recon_routes: set[str] = field(default_factory=set)
    post_recon_api_reqs: int = 0
    post_recon_4xx: int = 0
    post_recon_404: int = 0
    post_recon_auth_err: int = 0
    last_recon_ms: int = 0
    first_post_api_ms: int = 0

    def prune(self, now_ms: int, ttl_ms: int) -> None:
        cutoff = now_ms - ttl_ms
        while self.hits and self.hits[0][0] < cutoff:
            self.hits.popleft()
        if not self.hits:
            self.post_recon_routes.clear()
            self.post_recon_api_reqs = 0
            self.post_recon_4xx = 0
            self.post_recon_404 = 0
            self.post_recon_auth_err = 0
            self.last_recon_ms = 0
            self.first_post_api_ms = 0

    def kinematics(self) -> tuple[bool, bool, float | None, int]:
        """Return (fast_scrape, has_machine_spec, median_doc_gap_s, unique_doc_paths)."""
        if not self.hits:
            return False, False, None, 0
        paths = {p for _, p in self.hits}
        has_spec = any(is_machine_spec_path(p) for p in paths)
        gaps: list[float] = []
        hits_list = list(self.hits)
        for i in range(1, len(hits_list)):
            dt = max(0.0, (hits_list[i][0] - hits_list[i - 1][0]) / 1000.0)
            gaps.append(dt)
        med_gap = float(np.median(gaps)) if gaps else None
        # Inhuman rapid multi-doc ingestion: >= 2 doc pages with <= 3.0s median gap
        # OR >= 3 doc hits within 20s
        span_s = (hits_list[-1][0] - hits_list[0][0]) / 1000.0 if len(hits_list) >= 2 else 999.0
        fast_scrape = (
            (len(self.hits) >= 2 and med_gap is not None and med_gap <= 3.0)
            or (len(self.hits) >= 3 and span_s <= 20.0)
        )
        return fast_scrape, has_spec, med_gap, len(paths)


@dataclass
class ActorState:
    """Persistent behavioral profile and sliding-window state for one logical profile."""

    service: str
    actor_id: str
    actor_type: str
    first_seen_ms: int
    last_seen_ms: int

    total_events: int = 0
    window: deque[WindowEvent] = field(default_factory=lambda: deque(maxlen=2000))

    # Decoupled identity: literal tokens/sessions linked into this logical profile
    linked_tokens: set[str] = field(default_factory=set)

    # Historical baseline (INVARIANT ONLY updated on clean non-anomalous traffic!)
    baseline_events: int = 0
    baseline_route_counts: Counter[str] = field(default_factory=Counter)
    baseline_write_count: int = 0
    baseline_4xx_count: int = 0
    baseline_5xx_count: int = 0
    baseline_iats_s: deque[float] = field(default_factory=lambda: deque(maxlen=500))
    baseline_resp_bytes: deque[int] = field(default_factory=lambda: deque(maxlen=500))
    baseline_resp_bytes_sum: int = 0
    baseline_resp_bytes_max: int = 0
    baseline_window_bytes_max: int = 0
    baseline_id_novel_count: int = 0
    baseline_id_total_count: int = 0
    baseline_distinct_id_events: int = 0
    # Per-route clean max bytes for this profile (avoids flagging recurring habitual bulk routes)
    baseline_route_resp_max: dict[str, int] = field(default_factory=dict)

    # Multi-modal clean operating regimes (up to K=3 modes: e.g. browsing, AI burst, peak tenant)
    regimes: list[OperatingRegime] = field(default_factory=list)
    last_regime_update_events: int = 0

    # Known IDs seen by this actor per (route_template, slot)
    seen_ids_by_slot: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    # Recent numeric IDs per (route_template, slot) for sequential/monotonic run detection
    recent_numeric_by_slot: dict[tuple[str, str], deque[tuple[int, int]]] = field(
        default_factory=dict
    )

    # Classic Layer-1 context counters (baseline = trusted history; all = everything seen)
    baseline_ips: Counter[str] = field(default_factory=Counter)
    baseline_subnets: Counter[str] = field(default_factory=Counter)
    baseline_uas: Counter[str] = field(default_factory=Counter)
    baseline_ua_families: Counter[str] = field(default_factory=Counter)
    baseline_headers: Counter[str] = field(default_factory=Counter)
    baseline_tls: Counter[str] = field(default_factory=Counter)

    seen_ips: set[str] = field(default_factory=set)
    seen_uas: set[str] = field(default_factory=set)
    seen_headers: set[str] = field(default_factory=set)
    seen_tls: set[str] = field(default_factory=set)
    # Recent (timestamp_ms, subnet24) over last 24h for slow multi-IP drip detection
    recent_subnets_24h: deque[tuple[int, str]] = field(default_factory=lambda: deque(maxlen=256))

    # Per-actor Markov transitions: prev_route -> Counter[next_route]
    markov_counts: dict[str, Counter[str]] = field(default_factory=dict)
    markov_totals: Counter[str] = field(default_factory=Counter)
    last_route: str | None = None
    last_event_ts_ms: int | None = None

    # Rolling metrics & risk tracking
    rolling_markov_surprisal: float = 0.0
    markov_obs: int = 0
    rolling_seq_surprisal: float = 0.0
    seq_obs: int = 0

    baseline_vector: np.ndarray | None = None
    window_vector: np.ndarray | None = None
    peer_cluster: str | None = None
    self_vector_distance: float = 0.0
    peer_vector_distance: float = 0.0

    # Cached baseline median IAT (recomputed periodically, not every single event)
    _cached_median_iat: float | None = None
    _cached_median_iat_n: int = 0

    # Two-track decaying suspicion & unified cross-channel evidence bits (v0.5.0)
    suspicion: float = 0.0
    window_bits: float = 0.0
    window_bits_by_channel: dict[str, float] = field(default_factory=dict)
    suspicion_updated_ms: int = 0
    last_risk_score: float = 0.0
    last_evidence_bits: float = 0.0
    alert_count: int = 0

    # Cooldown: category_key -> (last_alert_ms, last_severity_rank)
    cooldowns: dict[str, tuple[int, int]] = field(default_factory=dict)
    recent_routes: deque[str] = field(default_factory=lambda: deque(maxlen=12))

    # Fresh-account probation & cross-identity provisioning provenance (v0.4.0/v0.5.0)
    freshly_provisioned: bool = False
    provisioned_at_ms: int = 0
    provisioned_from_ip: str = ""
    provisioned_had_registration: bool = False
    provisioned_inherited_4xx: int = 0
    pending_onboarding: PendingOnboardingSession | None = None

    # Deprecated legacy JWT fields (permanently None; NEVER populated from unsigned jwt_* claims!)
    verified_sub_hash: str | None = None
    verified_role: str | None = None
    verified_org_hash: str | None = None
    jwt_iat_ms: int | None = None

    # Verified principal identity continuity (verified identity — NEVER caches roles/privileges!)
    verified_principal_id: str | None = None
    principal_kind: str = "unknown"
    principal_issuer: str | None = None
    credential_ids: set[str] = field(default_factory=set)
    session_ids: set[str] = field(default_factory=set)
    heuristic_linked_tokens: set[str] = field(default_factory=set)
    last_authority_ts_ms: int | None = None
    last_verified_identity_summary: dict[str, Any] | None = None
    quarantined_legacy_aliases: dict[str, Any] = field(default_factory=dict)

    # Learned clean cross-tenant triage rate & explicit analyst approval (STRICTLY informational —
    # NEVER grants staff exemptions without verified per-event identity evidence!)
    baseline_detail_id_reads: int = 0
    baseline_foreign_id_reads: int = 0
    analyst_approved_cross_tenant: bool = False

    def cross_tenant_read_rate(self) -> float:
        if self.baseline_detail_id_reads <= 0:
            return 0.0
        return self.baseline_foreign_id_reads / self.baseline_detail_id_reads

    def is_learned_cross_tenant_staff(self, now_ms: int) -> bool:
        """Strictly informational indicator of historical cross-tenant read patterns.

        INVARIANT: MUST NEVER grant staff exemptions or
        suppress alerts. Only verified per-event `ResolvedIdentityDecision.staff_eligible`
        may authorize a staff triage adjustment.
        """
        if self.analyst_approved_cross_tenant:
            return True
        return (
            self.is_veteran(now_ms)
            and self.baseline_foreign_id_reads >= 6
            and self.cross_tenant_read_rate() >= 0.15
        )

    def is_veteran(self, now_ms: int) -> bool:
        """Sybil-resistant veteran status: requires sustained clean history across time."""
        if self.actor_type == "anonymous":
            return False
        age_ms = now_ms - self.first_seen_ms
        if self.baseline_events < 60:
            return False
        if age_ms < 4 * 3600 * 1000:
            return False
        if self.alert_count > 0 and (self.alert_count / max(1, self.total_events)) > 0.02:
            return False
        return True

    def is_low_trust(self, now_ms: int) -> bool:
        """True for anonymous or freshly created / low-baseline identities."""
        if self.actor_type == "anonymous":
            return True
        if self.baseline_events < 25:
            return True
        if (now_ms - self.first_seen_ms) < 3600 * 1000 and self.baseline_events < 60:
            return True
        return False

    def probation_weight(self, now_ms: int) -> float:
        """Smooth [0.0, 1.0] probation weight that starts high for freshly provisioned /
        unproven accounts and decays cleanly toward 0.0 as the actor builds a consistent
        clean baseline toward veteran status (v0.4.0).
        """
        if self.is_veteran(now_ms):
            return 0.0
        if self.freshly_provisioned:
            if self.baseline_events <= 10:
                return 1.0
            if self.baseline_events >= 40:
                return 0.0
            return round(max(0.0, 1.0 - (self.baseline_events - 10) / 30.0), 3)
        if self.actor_type == "anonymous":
            return 0.75
        if self.baseline_events < 25:
            return round(max(0.0, 0.65 * (1.0 - self.baseline_events / 25.0)), 3)
        return 0.0

    def prune_window(self, now_ms: int, window_ms: int) -> None:
        cutoff = now_ms - window_ms
        while self.window and self.window[0].timestamp_ms < cutoff:
            self.window.popleft()
        for key in list(self.recent_numeric_by_slot.keys()):
            dq = self.recent_numeric_by_slot[key]
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                del self.recent_numeric_by_slot[key]
        subnet_cutoff = now_ms - 24 * 3600 * 1000
        while self.recent_subnets_24h and self.recent_subnets_24h[0][0] < subnet_cutoff:
            self.recent_subnets_24h.popleft()

    def distinct_recent_subnets(self) -> int:
        return len({s for _, s in self.recent_subnets_24h})

    def baseline_mean_resp_bytes(self) -> float:
        if self.baseline_events <= 0:
            return 0.0
        return self.baseline_resp_bytes_sum / self.baseline_events

    def baseline_p90_resp_bytes(self) -> float:
        n = len(self.baseline_resp_bytes)
        if n < 10:
            return 0.0
        vals = sorted(self.baseline_resp_bytes)
        return float(vals[min(n - 1, int(0.90 * (n - 1)))])

    def baseline_median_iat_s(self) -> float | None:
        n = len(self.baseline_iats_s)
        if n < 3:
            return None
        if self._cached_median_iat is None or abs(n - self._cached_median_iat_n) >= 10:
            self._cached_median_iat = float(
                np.median(np.fromiter(self.baseline_iats_s, dtype=np.float64, count=n))
            )
            self._cached_median_iat_n = n
        return self._cached_median_iat

    def to_priors_dict(self) -> dict[str, object]:
        """Serialize bounded, zero-PII actor maturity & baseline state for restart continuity (v2)."""
        top_routes = dict(self.baseline_route_counts.most_common(32))
        route_resp_max = {
            rt: int(self.baseline_route_resp_max[rt])
            for rt in list(top_routes.keys())[:32]
            if rt in self.baseline_route_resp_max
        }
        # Preserve top baseline context counters (bounded)
        b_ips = dict(self.baseline_ips.most_common(16))
        b_subs = dict(self.baseline_subnets.most_common(16))
        b_uas = dict(self.baseline_uas.most_common(8))
        b_uafs = dict(self.baseline_ua_families.most_common(8))
        b_hdrs = dict(self.baseline_headers.most_common(8))
        b_tls = dict(self.baseline_tls.most_common(8))

        # Bounded per-actor Markov transitions (top 24 prev routes x top 8 next routes)
        markov_out: dict[str, dict[str, int]] = {}
        for prev_rt, _ in self.markov_totals.most_common(24):
            nxt_c = self.markov_counts.get(prev_rt)
            if nxt_c:
                markov_out[prev_rt] = dict(nxt_c.most_common(8))

        regimes_out = [
            {
                "centroid": [round(float(x), 5) for x in reg.centroid.tolist()],
                "var": [round(float(x), 6) for x in reg.var.tolist()],
                "count": int(reg.count),
                "last_seen_ms": int(reg.last_seen_ms),
            }
            for reg in self.regimes[:3]
        ]

        return {
            "actor_id": self.actor_id,
            "actor_type": self.actor_type,
            "first_seen_ms": int(self.first_seen_ms),
            "last_seen_ms": int(self.last_seen_ms),
            "total_events": int(self.total_events),
            "baseline_events": int(self.baseline_events),
            "alert_count": int(self.alert_count),
            "baseline_write_count": int(self.baseline_write_count),
            "baseline_4xx_count": int(self.baseline_4xx_count),
            "baseline_5xx_count": int(self.baseline_5xx_count),
            "baseline_resp_bytes_sum": int(self.baseline_resp_bytes_sum),
            "baseline_resp_bytes_max": int(self.baseline_resp_bytes_max),
            "baseline_window_bytes_max": int(self.baseline_window_bytes_max),
            "baseline_id_novel_count": int(self.baseline_id_novel_count),
            "baseline_id_total_count": int(self.baseline_id_total_count),
            "baseline_distinct_id_events": int(self.baseline_distinct_id_events),
            "baseline_iat_samples": [round(float(x), 4) for x in list(self.baseline_iats_s)[-64:]],
            "baseline_resp_bytes_samples": [int(x) for x in list(self.baseline_resp_bytes)[-64:]],
            "baseline_route_counts": top_routes,
            "baseline_route_resp_max": route_resp_max,
            "baseline_ips": b_ips,
            "baseline_subnets": b_subs,
            "baseline_uas": b_uas,
            "baseline_ua_families": b_uafs,
            "baseline_headers": b_hdrs,
            "baseline_tls": b_tls,
            "seen_ips": sorted(b_ips.keys() | set(list(self.seen_ips)[:16]))[:16],
            "seen_subnets": sorted(b_subs.keys())[:16],
            "seen_uas": sorted(b_uas.keys() | set(list(self.seen_uas)[:8]))[:8],
            "seen_header_fps": sorted(b_hdrs.keys() | set(list(self.seen_headers)[:8]))[:8],
            "seen_tls_fps": sorted(b_tls.keys() | set(list(self.seen_tls)[:8]))[:8],
            "recent_subnets_24h": [
                [int(ts), str(sub)] for ts, sub in list(self.recent_subnets_24h)[-32:]
            ],
            "linked_tokens": sorted(self.linked_tokens)[:16],
            "identity_schema_version": "oddleaf.identity.v1",
            "verified_principal_id": self.verified_principal_id,
            "principal_kind": self.principal_kind,
            "principal_issuer": self.principal_issuer,
            "credential_ids": sorted(self.credential_ids)[:32],
            "session_ids": sorted(self.session_ids)[:32],
            "heuristic_linked_tokens": sorted(self.heuristic_linked_tokens)[:16],
            "last_authority_ts_ms": self.last_authority_ts_ms,
            "quarantined_legacy_aliases": dict(self.quarantined_legacy_aliases),
            # Never persist sticky roles or unverified JWT claims as active authority!
            "verified_sub_hash": None,
            "verified_role": None,
            "tenant_org_hash": None,
            "jwt_iat_ms": None,
            "freshly_provisioned": bool(self.freshly_provisioned),
            "provisioned_at_ms": int(self.provisioned_at_ms),
            "provisioned_had_registration": bool(self.provisioned_had_registration),
            "provisioned_inherited_4xx": int(self.provisioned_inherited_4xx),
            "baseline_detail_id_reads": int(self.baseline_detail_id_reads),
            "baseline_foreign_id_reads": int(self.baseline_foreign_id_reads),
            "analyst_approved_cross_tenant": bool(self.analyst_approved_cross_tenant),
            "last_route": self.last_route,
            "last_event_ts_ms": self.last_event_ts_ms,
            "rolling_markov_surprisal": round(float(self.rolling_markov_surprisal), 5),
            "markov_obs": int(self.markov_obs),
            "rolling_seq_surprisal": round(float(self.rolling_seq_surprisal), 5),
            "seq_obs": int(self.seq_obs),
            "peer_cluster": self.peer_cluster,
            "markov_counts": markov_out,
            "markov_totals": {k: int(self.markov_totals[k]) for k in markov_out},
            "baseline_vector": (
                [round(float(x), 5) for x in self.baseline_vector.tolist()]
                if self.baseline_vector is not None
                else None
            ),
            "regimes": regimes_out,
            "cooldowns": {
                str(k): [int(v[0]), int(v[1])] for k, v in list(self.cooldowns.items())[:16]
            },
        }

    @classmethod
    def from_priors_dict(cls, service: str, data: dict[str, object]) -> ActorState:
        """Rehydrate an ActorState from serialized oddleaf-priors-v2 actor state."""
        actor = cls(
            service=service,
            actor_id=str(data["actor_id"]),
            actor_type=str(data.get("actor_type", "api_token")),
            first_seen_ms=int(data.get("first_seen_ms", 0)),  # type: ignore[arg-type]
            last_seen_ms=int(data.get("last_seen_ms", 0)),  # type: ignore[arg-type]
            total_events=int(data.get("total_events", 0)),  # type: ignore[arg-type]
            baseline_events=int(data.get("baseline_events", 0)),  # type: ignore[arg-type]
            alert_count=int(data.get("alert_count", 0)),  # type: ignore[arg-type]
            baseline_write_count=int(data.get("baseline_write_count", 0)),  # type: ignore[arg-type]
            baseline_4xx_count=int(data.get("baseline_4xx_count", 0)),  # type: ignore[arg-type]
            baseline_5xx_count=int(data.get("baseline_5xx_count", 0)),  # type: ignore[arg-type]
            baseline_resp_bytes_sum=int(data.get("baseline_resp_bytes_sum", 0)),  # type: ignore[arg-type]
            baseline_resp_bytes_max=int(data.get("baseline_resp_bytes_max", 0)),  # type: ignore[arg-type]
            baseline_window_bytes_max=int(data.get("baseline_window_bytes_max", 0)),  # type: ignore[arg-type]
            baseline_id_novel_count=int(data.get("baseline_id_novel_count", 0)),  # type: ignore[arg-type]
            baseline_id_total_count=int(data.get("baseline_id_total_count", 0)),  # type: ignore[arg-type]
            baseline_distinct_id_events=int(data.get("baseline_distinct_id_events", 0)),  # type: ignore[arg-type]
        )

        for x in data.get("baseline_iat_samples") or []:  # type: ignore[union-attr]
            actor.baseline_iats_s.append(float(x))
        for x in data.get("baseline_resp_bytes_samples") or []:  # type: ignore[union-attr]
            actor.baseline_resp_bytes.append(int(x))

        for rt, cnt in dict(data.get("baseline_route_counts") or {}).items():  # type: ignore[arg-type]
            actor.baseline_route_counts[str(rt)] = int(cnt)
        for rt, mx in dict(data.get("baseline_route_resp_max") or {}).items():  # type: ignore[arg-type]
            actor.baseline_route_resp_max[str(rt)] = int(mx)

        for ip, cnt in dict(data.get("baseline_ips") or {}).items():  # type: ignore[arg-type]
            actor.baseline_ips[str(ip)] = int(cnt)
        for sub, cnt in dict(data.get("baseline_subnets") or {}).items():  # type: ignore[arg-type]
            actor.baseline_subnets[str(sub)] = int(cnt)
        for ua, cnt in dict(data.get("baseline_uas") or {}).items():  # type: ignore[arg-type]
            actor.baseline_uas[str(ua)] = int(cnt)
        for uaf, cnt in dict(data.get("baseline_ua_families") or {}).items():  # type: ignore[arg-type]
            actor.baseline_ua_families[str(uaf)] = int(cnt)
        for h, cnt in dict(data.get("baseline_headers") or {}).items():  # type: ignore[arg-type]
            actor.baseline_headers[str(h)] = int(cnt)
        for t, cnt in dict(data.get("baseline_tls") or {}).items():  # type: ignore[arg-type]
            actor.baseline_tls[str(t)] = int(cnt)

        actor.seen_ips = set(actor.baseline_ips.keys()) | {
            str(x) for x in (data.get("seen_ips") or [])  # type: ignore[union-attr]
        }
        actor.seen_uas = set(actor.baseline_uas.keys()) | {
            str(x) for x in (data.get("seen_uas") or [])  # type: ignore[union-attr]
        }
        actor.seen_headers = set(actor.baseline_headers.keys()) | {
            str(x) for x in (data.get("seen_header_fps") or [])  # type: ignore[union-attr]
        }
        actor.seen_tls = set(actor.baseline_tls.keys()) | {
            str(x) for x in (data.get("seen_tls_fps") or [])  # type: ignore[union-attr]
        }
        for item in data.get("recent_subnets_24h") or []:  # type: ignore[union-attr]
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                actor.recent_subnets_24h.append((int(item[0]), str(item[1])))

        linked = {str(x) for x in (data.get("linked_tokens") or [])}  # type: ignore[union-attr]
        linked.add(actor.actor_id)
        actor.linked_tokens = linked

        # Quarantine legacy unverified snapshot fields; NEVER restore sticky roles or bare sub joins!
        actor.verified_sub_hash = None
        actor.verified_role = None
        actor.verified_org_hash = None
        actor.jwt_iat_ms = None

        is_v1_identity = data.get("identity_schema_version") == "oddleaf.identity.v1"
        if is_v1_identity and data.get("verified_principal_id"):
            actor.verified_principal_id = str(data["verified_principal_id"])
            actor.principal_kind = str(data.get("principal_kind") or "unknown")
            actor.principal_issuer = (
                str(data["principal_issuer"]) if data.get("principal_issuer") else None
            )
            actor.credential_ids = {str(x) for x in (data.get("credential_ids") or [])}  # type: ignore[union-attr]
            actor.session_ids = {str(x) for x in (data.get("session_ids") or [])}  # type: ignore[union-attr]
            if data.get("last_authority_ts_ms") is not None:
                actor.last_authority_ts_ms = int(data["last_authority_ts_ms"])  # type: ignore[arg-type]
        else:
            legacy_q: dict[str, Any] = {}
            for k in ("verified_sub_hash", "verified_role", "tenant_org_hash", "jwt_iat_ms"):
                if data.get(k) is not None:
                    legacy_q[k] = data[k]
            if legacy_q:
                actor.quarantined_legacy_aliases = legacy_q
        if isinstance(data.get("quarantined_legacy_aliases"), dict):
            actor.quarantined_legacy_aliases.update(data["quarantined_legacy_aliases"])  # type: ignore[arg-type]
        actor.heuristic_linked_tokens = {
            str(x) for x in (data.get("heuristic_linked_tokens") or [])  # type: ignore[union-attr]
        }
        actor.freshly_provisioned = bool(data.get("freshly_provisioned", False))
        actor.provisioned_at_ms = int(data.get("provisioned_at_ms", 0))  # type: ignore[arg-type]
        actor.provisioned_had_registration = bool(data.get("provisioned_had_registration", False))
        actor.provisioned_inherited_4xx = int(data.get("provisioned_inherited_4xx", 0))  # type: ignore[arg-type]
        actor.baseline_detail_id_reads = int(data.get("baseline_detail_id_reads", 0))  # type: ignore[arg-type]
        actor.baseline_foreign_id_reads = int(data.get("baseline_foreign_id_reads", 0))  # type: ignore[arg-type]
        actor.analyst_approved_cross_tenant = bool(
            data.get("analyst_approved_cross_tenant", False)
        )

        actor.last_route = str(data["last_route"]) if data.get("last_route") else None
        actor.last_event_ts_ms = (
            int(data["last_event_ts_ms"]) if data.get("last_event_ts_ms") is not None else None  # type: ignore[arg-type]
        )
        actor.rolling_markov_surprisal = float(data.get("rolling_markov_surprisal", 0.0))  # type: ignore[arg-type]
        actor.markov_obs = int(data.get("markov_obs", 0))  # type: ignore[arg-type]
        actor.rolling_seq_surprisal = float(data.get("rolling_seq_surprisal", 0.0))  # type: ignore[arg-type]
        actor.seq_obs = int(data.get("seq_obs", 0))  # type: ignore[arg-type]
        actor.peer_cluster = str(data["peer_cluster"]) if data.get("peer_cluster") else None

        for prev_rt, nxt_map in dict(data.get("markov_counts") or {}).items():  # type: ignore[arg-type]
            if isinstance(nxt_map, dict):
                actor.markov_counts[str(prev_rt)] = Counter(
                    {str(k): int(v) for k, v in nxt_map.items()}
                )
        for prev_rt, tot in dict(data.get("markov_totals") or {}).items():  # type: ignore[arg-type]
            actor.markov_totals[str(prev_rt)] = int(tot)

        bv = data.get("baseline_vector")
        if isinstance(bv, list) and bv:
            actor.baseline_vector = np.array([float(x) for x in bv], dtype=np.float64)

        for rdata in data.get("regimes") or []:  # type: ignore[union-attr]
            if isinstance(rdata, dict) and isinstance(rdata.get("centroid"), list):
                c_arr = np.array([float(x) for x in rdata["centroid"]], dtype=np.float64)
                v_raw = rdata.get("var")
                v_arr = (
                    np.array([float(x) for x in v_raw], dtype=np.float64)
                    if isinstance(v_raw, list) and len(v_raw) == len(c_arr)
                    else np.full_like(c_arr, 0.05)
                )
                actor.regimes.append(
                    OperatingRegime(
                        centroid=c_arr,
                        var=v_arr,
                        count=int(rdata.get("count", 1)),
                        last_seen_ms=int(rdata.get("last_seen_ms", 0)),
                    )
                )

        for ck, cv in dict(data.get("cooldowns") or {}).items():  # type: ignore[arg-type]
            if isinstance(cv, (list, tuple)) and len(cv) >= 2:
                actor.cooldowns[str(ck)] = (int(cv[0]), int(cv[1]))

        return actor


@dataclass
class AnonProvisionRecord:
    """Recent anonymous account registration / auth handshake observed before token minting (v0.5.0)."""

    timestamp_ms: int
    client_ip: str
    ua_family: str
    header_fp: str = ""
    had_registration: bool = False
    had_auth_mint: bool = False
    anon_4xx_count: int = 0
    anon_actor_id: str = ""


@dataclass
class ServiceState:
    """Aggregated per-service state shared across logical profiles."""

    service: str
    actors: dict[str, ActorState] = field(default_factory=dict)
    ip_to_actors: dict[str, set[str]] = field(default_factory=dict)

    # Decoupled identity continuity maps
    token_to_profile: dict[str, str] = field(default_factory=dict)
    # Deprecated bare JWT sub map — kept empty (NEVER populated from unsigned jwt_sub_hash!)
    sub_to_profile: dict[str, str] = field(default_factory=dict)
    # Verified principal continuity map scoped by (deployment_id, service, principal_id) -> profile_id
    principal_to_profile: dict[tuple[str, str, str], str] = field(default_factory=dict)
    # Verified resource owner tenant table: (route_template, slot, value_hash) -> verified tenant_id
    id_owner_tenants: OrderedDict[tuple[str, str, str], str] = field(default_factory=OrderedDict)
    # (actor_type, client_ip, ua_family, header_fp) -> (profile_id, last_seen_ms, last_raw_token)
    continuity_slots: dict[tuple[str, str, str, str], tuple[str, int, str]] = field(
        default_factory=dict
    )
    # Header-resilient secondary continuity slot on non-shared static IP across SDK header rollouts:
    # (actor_type, client_ip, ua_family, tls_fp) -> (profile_id, last_seen_ms, last_raw_token)
    continuity_tls_slots: dict[tuple[str, str, str, str], tuple[str, int, str]] = field(
        default_factory=dict
    )
    # client_ip -> {raw_actor_id: last_seen_ms} to detect shared corporate NATs cleanly
    ip_active_raw_actors: dict[str, dict[str, int]] = field(default_factory=dict)
    linked_rotations_count: int = 0

    # Cross-actor ID ownership: (route_template, slot, value_hash) -> {profile_id: hit_count}
    id_owners: OrderedDict[tuple[str, str, str], dict[str, int]] = field(
        default_factory=OrderedDict
    )

    # Step-0 recon trackers
    recon_by_ip: dict[str, ReconRecord] = field(default_factory=dict)
    recon_by_actor: dict[str, ReconRecord] = field(default_factory=dict)

    # Cross-identity anonymous signup/auth provenance trackers (v0.5.0, shared-NAT safe)
    recent_anon_provision_by_exact: dict[tuple[str, str, str], AnonProvisionRecord] = field(
        default_factory=dict
    )
    recent_anon_provision_by_ctx: dict[tuple[str, str], AnonProvisionRecord] = field(
        default_factory=dict
    )
    recent_anon_provision_by_ip: dict[str, AnonProvisionRecord] = field(default_factory=dict)
    recent_anon_4xx_by_ip: dict[str, deque[int]] = field(default_factory=dict)

    # Learned clean onboarding cohort model (v0.5.0)
    onboarding: OnboardingCohortModel = field(default_factory=OnboardingCohortModel)

    # Per-cluster and service-wide Markov transitions
    cluster_markov_counts: dict[str, dict[str, Counter[str]]] = field(default_factory=dict)
    cluster_markov_totals: dict[str, Counter[str]] = field(default_factory=dict)
    service_markov_counts: dict[str, Counter[str]] = field(default_factory=dict)
    service_markov_totals: Counter[str] = field(default_factory=Counter)
    known_routes: set[str] = field(default_factory=set)

    # Sybil-resistant veteran adoption tables:
    # (prev_route, curr_route) -> set of distinct veteran /24 subnets
    veteran_transition_subnets: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    veteran_transition_profiles: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    veteran_route_subnets: dict[str, set[str]] = field(default_factory=dict)

    # Clean per-route response byte envelopes & (p50, p90, p99) quantiles
    clean_route_counts: Counter[str] = field(default_factory=Counter)
    clean_route_resp_max: dict[str, int] = field(default_factory=dict)
    clean_route_resp_ewma: dict[str, float] = field(default_factory=dict)
    clean_route_resp_samples: dict[str, deque[int]] = field(default_factory=dict)
    clean_route_resp_quantiles: dict[str, tuple[float, float, float]] = field(default_factory=dict)
    clean_route_resp_sample_counts: Counter[str] = field(default_factory=Counter)
    clean_route_page_sizes: dict[str, deque[int]] = field(default_factory=dict)
    clean_route_page_size_p50: dict[str, float] = field(default_factory=dict)
    clean_route_page_size_p90: dict[str, float] = field(default_factory=dict)
    clean_route_page_size_p99: dict[str, float] = field(default_factory=dict)
    clean_route_page_size_sample_counts: Counter[str] = field(default_factory=Counter)
    clean_total_events: int = 0

    total_events: int = 0

    def _record_clean_route_payload_key(
        self, key: str, resp_bytes: int, requested_page_size: int | None
    ) -> None:
        dq = self.clean_route_resp_samples.get(key)
        if dq is None:
            dq = deque(maxlen=128)
            self.clean_route_resp_samples[key] = dq
        dq.append(resp_bytes)
        self.clean_route_resp_sample_counts[key] += 1
        cnt = self.clean_route_resp_sample_counts[key]
        if cnt <= 4 or (cnt & 7) == 0:
            s = sorted(dq)
            n = len(s)
            p50 = float(s[n // 2]) if (n & 1) else 0.5 * (s[n // 2 - 1] + s[n // 2])
            p90 = float(s[min(n - 1, int(0.9 * (n - 1)))])
            p99 = float(s[min(n - 1, int(0.99 * (n - 1)))])
            self.clean_route_resp_quantiles[key] = (p50, p90, p99)

        if requested_page_size is not None and requested_page_size > 0:
            pdq = self.clean_route_page_sizes.get(key)
            if pdq is None:
                pdq = deque(maxlen=64)
                self.clean_route_page_sizes[key] = pdq
            pdq.append(requested_page_size)
            self.clean_route_page_size_sample_counts[key] += 1
            pcnt = self.clean_route_page_size_sample_counts[key]
            if pcnt <= 4 or (pcnt & 7) == 0:
                ps = sorted(pdq)
                pn = len(ps)
                pp50 = float(ps[pn // 2]) if (pn & 1) else 0.5 * (ps[pn // 2 - 1] + ps[pn // 2])
                pp90 = float(ps[min(pn - 1, int(0.9 * (pn - 1)))])
                pp99 = float(ps[min(pn - 1, int(0.99 * (pn - 1)))])
                self.clean_route_page_size_p50[key] = pp50
                self.clean_route_page_size_p90[key] = pp90
                self.clean_route_page_size_p99[key] = pp99

    def record_clean_route_payload(
        self,
        route_template: str,
        resp_bytes: int,
        requested_page_size: int | None,
        method: str = "GET",
    ) -> None:
        """Record clean non-anomalous payload bytes and pagination limit keyed by `(method, route)`
        so POST (317B) never contaminates GET (40KB) on the same path.
        """
        m = (method or "GET").upper()
        self._record_clean_route_payload_key(f"{m} {route_template}", resp_bytes, requested_page_size)
        if m == "GET":
            self._record_clean_route_payload_key(route_template, resp_bytes, requested_page_size)

    def route_clean_byte_quantiles(
        self, route_template: str, method: str = ""
    ) -> tuple[float, float, int]:
        """Return (p50_bytes, p90_bytes, clean_sample_count) for (method, route_template)."""
        p50, p90, _, cnt = self.route_clean_byte_quantiles_full(route_template, method=method)
        return p50, p90, cnt

    def route_clean_byte_quantiles_full(
        self, route_template: str, method: str = ""
    ) -> tuple[float, float, float, int]:
        """Return (p50_bytes, p90_bytes, p99_bytes, clean_sample_count) for (method, route_template)."""
        key = f"{method.upper()} {route_template}" if method else route_template
        cnt = self.clean_route_resp_sample_counts.get(key, 0)
        if cnt <= 0 and method:
            key = route_template
            cnt = self.clean_route_resp_sample_counts.get(key, 0)
        if cnt <= 0:
            return 0.0, 0.0, 0.0, 0
        q = self.clean_route_resp_quantiles.get(key)
        if q is None:
            dq = self.clean_route_resp_samples.get(key)
            if not dq:
                return 0.0, 0.0, 0.0, 0
            s = sorted(dq)
            n = len(s)
            p50 = float(s[n // 2]) if (n & 1) else 0.5 * (s[n // 2 - 1] + s[n // 2])
            p90 = float(s[min(n - 1, int(0.9 * (n - 1)))])
            p99 = float(s[min(n - 1, int(0.99 * (n - 1)))])
            self.clean_route_resp_quantiles[key] = (p50, p90, p99)
            return p50, p90, p99, cnt
        return q[0], q[1], q[2], cnt

    def route_clean_page_size_p50(
        self, route_template: str, method: str = ""
    ) -> tuple[float | None, int]:
        """Return (p50_page_size, clean_sample_count) for (method, route_template)."""
        p50, _, _, cnt = self.route_clean_page_size_quantiles_full(route_template, method=method)
        return p50, cnt

    def route_clean_page_size_quantiles(
        self, route_template: str, method: str = ""
    ) -> tuple[float | None, float | None, int]:
        """Return (p50_page_size, p90_page_size, clean_sample_count) for (method, route_template)."""
        p50, p90, _, cnt = self.route_clean_page_size_quantiles_full(route_template, method=method)
        return p50, p90, cnt

    def route_clean_page_size_quantiles_full(
        self, route_template: str, method: str = ""
    ) -> tuple[float | None, float | None, float | None, int]:
        """Return (p50_page_size, p90_page_size, p99_page_size, clean_sample_count)."""
        key = f"{method.upper()} {route_template}" if method else route_template
        cnt = self.clean_route_page_size_sample_counts.get(key, 0)
        if cnt <= 0 and method:
            key = route_template
            cnt = self.clean_route_page_size_sample_counts.get(key, 0)
        if cnt <= 0:
            return None, None, None, 0
        val50 = self.clean_route_page_size_p50.get(key)
        val90 = self.clean_route_page_size_p90.get(key)
        val99 = self.clean_route_page_size_p99.get(key)
        if val50 is None or val90 is None or val99 is None:
            pdq = self.clean_route_page_sizes.get(key)
            if not pdq:
                return None, None, None, 0
            ps = sorted(pdq)
            pn = len(ps)
            val50 = float(ps[pn // 2]) if (pn & 1) else 0.5 * (ps[pn // 2 - 1] + ps[pn // 2])
            val90 = float(ps[min(pn - 1, int(0.9 * (pn - 1)))])
            val99 = float(ps[min(pn - 1, int(0.99 * (pn - 1)))])
            self.clean_route_page_size_p50[route_template] = val50
            self.clean_route_page_size_p90[route_template] = val90
            self.clean_route_page_size_p99[route_template] = val99
        return val50, val90, val99, cnt

    def resolve_actor(self, actor_id: str) -> ActorState | None:
        """Resolve either a primary profile ID or a linked rotated token ID."""
        a = self.actors.get(actor_id)
        if a is not None:
            return a
        pid = self.token_to_profile.get(actor_id)
        return self.actors.get(pid) if pid is not None else None


def compute_monotonic_run(values: list[int]) -> int:
    """Compute the longest monotonic sequential run (step 1..5, ascending or descending)
    ignoring immediate duplicate values. Also detects tight consecutive ranges accessed
    in near-sequential order (e.g. slightly concurrent scrapers).
    """
    if len(values) < 2:
        return len(values)

    dedup: list[int] = [values[0]]
    for v in values[1:]:
        if v != dedup[-1]:
            dedup.append(v)

    if len(dedup) < 2:
        return len(dedup)

    best_run = 1
    asc_run = 1
    desc_run = 1

    for i in range(1, len(dedup)):
        diff = dedup[i] - dedup[i - 1]
        if 1 <= diff <= 5:
            asc_run += 1
            desc_run = 1
        elif -5 <= diff <= -1:
            desc_run += 1
            asc_run = 1
        else:
            asc_run = 1
            desc_run = 1
        best_run = max(best_run, asc_run, desc_run)

    tail = dedup[-16:]
    unique_tail = sorted(set(tail))
    if len(unique_tail) >= 6:
        chain = 1
        max_chain = 1
        for i in range(1, len(unique_tail)):
            if 1 <= unique_tail[i] - unique_tail[i - 1] <= 2:
                chain += 1
                max_chain = max(max_chain, chain)
            else:
                chain = 1
        best_run = max(best_run, max_chain)

    return best_run


class BehavioralStore:
    """Manages all per-service, per-logical-profile, and per-IP behavioral state."""

    def __init__(
        self,
        window_ms: int = 300_000,
        recon_ttl_ms: int = 900_000,
        max_id_owners_per_service: int = 100_000,
        max_seen_ids_per_slot: int = 5_000,
        token_continuity_ttl_ms: int = 8 * 3600 * 1000,
        policy: OddleafPolicy | None = None,
    ) -> None:
        self.window_ms = window_ms
        self.recon_ttl_ms = recon_ttl_ms
        self.max_id_owners_per_service = max_id_owners_per_service
        self.max_seen_ids_per_slot = max_seen_ids_per_slot
        self.token_continuity_ttl_ms = token_continuity_ttl_ms
        self.policy = policy or OddleafPolicy()
        self.services: dict[str, ServiceState] = {}

    def reset(self) -> None:
        self.services.clear()

    def get_service(self, service: str) -> ServiceState:
        svc = self.services.get(service)
        if svc is None:
            svc = ServiceState(service=service)
            self.services[service] = svc
        return svc

    def _is_shared_nat_ip(self, svc: ServiceState, client_ip: str, now_ms: int, raw_actor_id: str) -> bool:
        """Detect shared office NAT IPs (explicit policy `known_nat_ips` OR >= 2 concurrently active
        distinct raw tokens in 15 min) so decoupled token continuity and anonymous signup provenance
        NEVER bleed across distinct coworkers behind the same corporate NAT (v0.5.0).
        """
        active = svc.ip_active_raw_actors.setdefault(client_ip, {})
        cutoff = now_ms - 15 * 60 * 1000
        if len(active) > 4:
            for k in [k for k, ts in active.items() if ts < cutoff]:
                del active[k]
        other_recent = sum(1 for k, ts in active.items() if k != raw_actor_id and ts >= cutoff)
        active[raw_actor_id] = now_ms
        if self.policy.is_known_nat_ip(client_ip):
            return True
        return other_recent >= 2

    def get_or_create_actor(
        self,
        event: TelemetryEvent,
        *,
        identity_decision: ResolvedIdentityDecision | None = None,
    ) -> tuple[ServiceState, ActorState]:
        """Resolve event to its persistent logical profile.

        Trust boundary invariants:
        - NEVER promotes unsigned `jwt_role` / `jwt_org_hash` / `jwt_sub_hash` on 2xx/3xx!
        - NEVER joins profiles on bare `jwt_sub_hash`, email, IP, UA, or temporal coincidence
          for verified principals!
        - Verified principal continuity uses ONLY authenticated
          `identity_decision.principal_scope_key` = `(deployment, service, principal_id)`,
          keeping individual `credential_id`s and `session_id`s distinct under one account.
        - Unverified events NEVER update trusted aliases, ownership, or baselines of a
          verified profile (isolated as unverified attempt records when raw_id collides).
        """
        svc = self.get_service(event.service)
        now_ms = event.timestamp_ms
        raw_id = event.actor_id
        uaf = ua_family(event.user_agent)

        verified_scope_key = (
            identity_decision.principal_scope_key
            if (identity_decision is not None and identity_decision.principal_scope_key is not None)
            else None
        )
        verified_pid = (
            identity_decision.principal_id
            if (identity_decision is not None and verified_scope_key is not None)
            else None
        )
        has_legacy_jwt_claims = any(
            x is not None
            for x in (event.jwt_sub_hash, event.jwt_role, event.jwt_org_hash, event.jwt_iat_ms)
        )
        has_identity_evidence = event.identity_evidence is not None

        actor: ActorState | None = None

        # 1a. Verified principal continuity strictly scoped by (deployment, service, principal_id)
        if verified_scope_key is not None and verified_pid is not None:
            existing_pid = svc.principal_to_profile.get(verified_scope_key)
            if existing_pid is not None:
                cand_actor = svc.actors.get(existing_pid)
                if cand_actor is not None:
                    actor = cand_actor
                    svc.token_to_profile[raw_id] = existing_pid
                    if raw_id not in actor.linked_tokens:
                        actor.linked_tokens.add(raw_id)
                        svc.linked_rotations_count += 1
        else:
            # 1b. Direct hit on existing unverified profile or already-linked opaque credential
            profile_id = svc.token_to_profile.get(raw_id, raw_id)
            cand_actor = svc.actors.get(profile_id)
            if cand_actor is not None:
                if cand_actor.verified_principal_id is not None:
                    # NEVER let an unverified event attach to or mutate a verified profile!
                    # Isolate rejected/unverified attempts under a dedicated attempt actor ID.
                    attempt_id = f"unverified:{raw_id}"
                    actor = svc.actors.get(attempt_id)
                    if actor is None:
                        actor = ActorState(
                            service=event.service,
                            actor_id=attempt_id,
                            actor_type=event.actor_type,
                            first_seen_ms=now_ms,
                            last_seen_ms=now_ms,
                            suspicion_updated_ms=now_ms,
                        )
                        actor.linked_tokens.add(attempt_id)
                        svc.actors[attempt_id] = actor
                else:
                    actor = cand_actor

        is_shared_nat = self._is_shared_nat_ip(svc, event.client_ip, now_ms, raw_id)

        # 1c. Track anonymous signup / auth handshakes & 4xx errors for cross-identity provenance
        provision_ttl_ms = 10 * 60 * 1000
        if event.actor_type == "anonymous":
            if 400 <= event.status_code < 500:
                dq4 = svc.recent_anon_4xx_by_ip.setdefault(event.client_ip, deque(maxlen=32))
                dq4.append(now_ms)
            is_reg, is_auth = classify_anon_provision_event(event)
            if is_reg or is_auth:
                dq4 = svc.recent_anon_4xx_by_ip.get(event.client_ip)
                recent_4xx = 0
                if dq4 is not None:
                    while dq4 and (now_ms - dq4[0]) > provision_ttl_ms:
                        dq4.popleft()
                    recent_4xx = len(dq4)
                p_exact = (event.client_ip, uaf, event.header_fingerprint)
                p_ctx = (event.client_ip, uaf)
                existing = svc.recent_anon_provision_by_exact.get(p_exact)
                if existing is not None and (now_ms - existing.timestamp_ms) <= provision_ttl_ms:
                    existing.timestamp_ms = now_ms
                    existing.had_registration = existing.had_registration or is_reg
                    existing.had_auth_mint = existing.had_auth_mint or is_auth
                    existing.anon_4xx_count = max(existing.anon_4xx_count, recent_4xx)
                    existing.anon_actor_id = raw_id
                    rec = existing
                else:
                    if len(svc.recent_anon_provision_by_exact) > 4096:
                        stale_e = [
                            k
                            for k, v in svc.recent_anon_provision_by_exact.items()
                            if (now_ms - v.timestamp_ms) > provision_ttl_ms
                        ]
                        for k in stale_e:
                            del svc.recent_anon_provision_by_exact[k]
                    if len(svc.recent_anon_provision_by_ctx) > 4096:
                        stale_c = [
                            k
                            for k, v in svc.recent_anon_provision_by_ctx.items()
                            if (now_ms - v.timestamp_ms) > provision_ttl_ms
                        ]
                        for k in stale_c:
                            del svc.recent_anon_provision_by_ctx[k]
                    rec = AnonProvisionRecord(
                        timestamp_ms=now_ms,
                        client_ip=event.client_ip,
                        ua_family=uaf,
                        header_fp=event.header_fingerprint,
                        had_registration=is_reg,
                        had_auth_mint=is_auth,
                        anon_4xx_count=recent_4xx,
                        anon_actor_id=raw_id,
                    )
                    svc.recent_anon_provision_by_exact[p_exact] = rec
                if not is_shared_nat:
                    svc.recent_anon_provision_by_ctx[p_ctx] = rec
                    svc.recent_anon_provision_by_ip[event.client_ip] = rec

        # 2. Brand-new authenticated token: shared-NAT-safe anonymous provenance lookup (v0.5.0)
        prov_rec: AnonProvisionRecord | None = None
        if actor is None and event.actor_type != "anonymous":
            cand = svc.recent_anon_provision_by_exact.get(
                (event.client_ip, uaf, event.header_fingerprint)
            )
            if is_shared_nat:
                if cand is not None and (now_ms - cand.timestamp_ms) <= 30_000:
                    prov_rec = cand
            else:
                if cand is None:
                    cand = svc.recent_anon_provision_by_ctx.get((event.client_ip, uaf))
                if cand is None:
                    cand = svc.recent_anon_provision_by_ip.get(event.client_ip)
                if cand is not None and (now_ms - cand.timestamp_ms) <= provision_ttl_ms:
                    prov_rec = cand

        # 2b. Heuristic opaque-credential continuity ONLY when NEITHER verified identity NOR
        # legacy JWT claims are present (NEVER merges verified profiles or unsigned JWT claims!).
        if (
            actor is None
            and event.actor_type != "anonymous"
            and verified_scope_key is None
            and not has_identity_evidence
            and not has_legacy_jwt_claims
            and not is_shared_nat
            and (prov_rec is None or not prov_rec.had_registration)
        ):
            ckey = (event.actor_type, event.client_ip, uaf, event.header_fingerprint)
            slot = svc.continuity_slots.get(ckey)
            ttl_limit = self.token_continuity_ttl_ms
            if slot is None:
                tkey = (event.actor_type, event.client_ip, uaf, event.tls_fingerprint)
                slot = svc.continuity_tls_slots.get(tkey)
                ttl_limit = min(self.token_continuity_ttl_ms, 2 * 3600 * 1000)
            if slot is not None:
                prev_pid, prev_ts, prev_raw = slot
                prev_actor = svc.actors.get(prev_pid)
                if (
                    prev_actor is not None
                    and prev_actor.verified_principal_id is None
                    and prev_raw != raw_id
                    and (now_ms - prev_ts) <= ttl_limit
                    and prev_actor.suspicion < 25.0
                ):
                    actor = prev_actor
                    svc.token_to_profile[raw_id] = prev_pid
                    actor.linked_tokens.add(raw_id)
                    actor.heuristic_linked_tokens.add(raw_id)
                    svc.linked_rotations_count += 1

        if actor is None:
            actor = ActorState(
                service=event.service,
                actor_id=raw_id,
                actor_type=event.actor_type,
                first_seen_ms=now_ms,
                last_seen_ms=now_ms,
                suspicion_updated_ms=now_ms,
            )
            if prov_rec is not None and event.actor_type != "anonymous":
                actor.freshly_provisioned = True
                actor.provisioned_at_ms = now_ms
                actor.provisioned_from_ip = event.client_ip
                actor.provisioned_had_registration = bool(prov_rec.had_registration)
                actor.provisioned_inherited_4xx = prov_rec.anon_4xx_count
                base_prior = 18.0 if actor.provisioned_had_registration else 14.0
                err_carry = min(8.0, actor.provisioned_inherited_4xx * 4.0)
                actor.suspicion = min(26.0, base_prior + err_carry)
                actor.pending_onboarding = PendingOnboardingSession(
                    actor_id=raw_id,
                    subnet24=ip_subnet24(event.client_ip),
                    ua_family=uaf,
                    header_fp=event.header_fingerprint,
                    started_ms=now_ms,
                )
            actor.linked_tokens.add(raw_id)
            svc.actors[raw_id] = actor
            svc.token_to_profile[raw_id] = raw_id
        else:
            actor.actor_type = event.actor_type

        # Verified principal binding: ONLY from cryptographically verified identity_decision!
        # NEVER caches roles/privileges globally on ActorState!
        if verified_scope_key is not None and verified_pid is not None and identity_decision is not None:
            actor.verified_principal_id = verified_pid
            actor.principal_kind = identity_decision.principal_kind
            actor.principal_issuer = identity_decision.issuer_or_namespace
            svc.principal_to_profile[verified_scope_key] = actor.actor_id
            if identity_decision.credential_id:
                actor.credential_ids.add(identity_decision.credential_id)
            if identity_decision.session_id:
                actor.session_ids.add(identity_decision.session_id)

        if (
            event.actor_type != "anonymous"
            and verified_scope_key is None
            and actor.verified_principal_id is None
            and not has_identity_evidence
            and not has_legacy_jwt_claims
            and not is_shared_nat
        ):
            ckey = (event.actor_type, event.client_ip, uaf, event.header_fingerprint)
            svc.continuity_slots[ckey] = (actor.actor_id, now_ms, raw_id)
            tkey = (event.actor_type, event.client_ip, uaf, event.tls_fingerprint)
            svc.continuity_tls_slots[tkey] = (actor.actor_id, now_ms, raw_id)

        svc.ip_to_actors.setdefault(event.client_ip, set()).add(actor.actor_id)
        return svc, actor

    def record_recon_hit(
        self, svc: ServiceState, actor: ActorState, event: TelemetryEvent
    ) -> None:
        """Record a Step-0 documentation/recon path hit by both client_ip and logical profile."""
        now_ms = event.timestamp_ms
        for mapping, key in (
            (svc.recon_by_ip, event.client_ip),
            (svc.recon_by_actor, actor.actor_id),
        ):
            rec = mapping.get(key)
            if rec is None:
                rec = ReconRecord()
                mapping[key] = rec
            rec.prune(now_ms, self.recon_ttl_ms)
            rec.hits.append((now_ms, event.route_template))
            rec.last_recon_ms = now_ms

    def inspect_and_update_recon_link(
        self, svc: ServiceState, actor: ActorState, event: TelemetryEvent, is_recon: bool
    ) -> dict[str, object]:
        """Check whether this non-doc API request links back to a recent Step-0 recon hit
        and extract doc-reading kinematics (fast scraping vs normal human doc lookup).
        """
        now_ms = event.timestamp_ms
        if is_recon:
            self.record_recon_hit(svc, actor, event)
            rec = svc.recon_by_actor.get(actor.actor_id)
            fast_scrape, has_spec, med_gap, uniq_docs = (
                rec.kinematics() if rec is not None else (False, is_machine_spec_path(event.route_template), None, 1)
            )
            return {
                "linked": False,
                "is_recon_hit": True,
                "recon_paths": [event.route_template],
                "recon_hit_count": len(rec.hits) if rec else 1,
                "post_recon_api_reqs": 0,
                "post_recon_unique_routes": 0,
                "post_recon_4xx": 0,
                "post_recon_404": 0,
                "post_recon_auth_err": 0,
                "recon_age_s": 0.0,
                "fast_scrape": fast_scrape,
                "has_machine_spec": has_spec,
                "median_doc_gap_s": round(med_gap, 3) if med_gap is not None else None,
                "dwell_to_first_api_s": None,
                "unique_doc_paths": uniq_docs,
            }

        recon_paths: list[str] = []
        latest_recon_ms = 0
        total_recon_hits = 0
        max_post_reqs = 0
        max_post_unique = 0
        max_post_4xx = 0
        max_post_404 = 0
        max_post_auth_err = 0
        any_fast_scrape = False
        any_machine_spec = False
        min_dwell_s: float | None = None
        max_uniq_docs = 0

        is_4xx = 400 <= event.status_code < 500
        is_404 = event.status_code == 404
        is_auth_err = event.status_code in (401, 403)
        for mapping, key in (
            (svc.recon_by_ip, event.client_ip),
            (svc.recon_by_actor, actor.actor_id),
        ):
            rec = mapping.get(key)
            if rec is None:
                continue
            rec.prune(now_ms, self.recon_ttl_ms)
            if not rec.hits:
                continue
            if rec.first_post_api_ms == 0:
                rec.first_post_api_ms = now_ms
            dwell_s = max(0.0, (rec.first_post_api_ms - rec.last_recon_ms) / 1000.0)
            if min_dwell_s is None or dwell_s < min_dwell_s:
                min_dwell_s = dwell_s
            rec.post_recon_api_reqs += 1
            if is_4xx:
                rec.post_recon_4xx += 1
                if is_404:
                    rec.post_recon_404 += 1
                elif is_auth_err:
                    rec.post_recon_auth_err += 1
            rec.post_recon_routes.add(event.route_template)

            fast_scrape, has_spec, _, uniq_docs = rec.kinematics()
            any_fast_scrape = any_fast_scrape or fast_scrape
            any_machine_spec = any_machine_spec or has_spec
            max_uniq_docs = max(max_uniq_docs, uniq_docs)
            total_recon_hits = max(total_recon_hits, len(rec.hits))
            max_post_reqs = max(max_post_reqs, rec.post_recon_api_reqs)
            max_post_unique = max(max_post_unique, len(rec.post_recon_routes))
            max_post_4xx = max(max_post_4xx, rec.post_recon_4xx)
            max_post_404 = max(max_post_404, rec.post_recon_404)
            max_post_auth_err = max(max_post_auth_err, rec.post_recon_auth_err)
            if rec.last_recon_ms > latest_recon_ms:
                latest_recon_ms = rec.last_recon_ms
            for _, p in rec.hits:
                if p not in recon_paths:
                    recon_paths.append(p)

        linked = latest_recon_ms > 0
        age_s = max(0.0, (now_ms - latest_recon_ms) / 1000.0) if linked else None
        return {
            "linked": linked,
            "is_recon_hit": False,
            "recon_paths": recon_paths[:8],
            "recon_hit_count": total_recon_hits,
            "post_recon_api_reqs": max_post_reqs,
            "post_recon_unique_routes": max_post_unique,
            "post_recon_4xx": max_post_4xx,
            "post_recon_404": max_post_404,
            "post_recon_auth_err": max_post_auth_err,
            "recon_age_s": round(age_s, 2) if age_s is not None else None,
            "fast_scrape": any_fast_scrape,
            "has_machine_spec": any_machine_spec,
            "dwell_to_first_api_s": round(min_dwell_s, 2) if min_dwell_s is not None else None,
            "unique_doc_paths": max_uniq_docs,
        }

    def evaluate_extracted_ids(
        self,
        svc: ServiceState,
        actor: ActorState,
        event: TelemetryEvent,
        *,
        identity_decision: ResolvedIdentityDecision | None = None,
    ) -> tuple[
        tuple[tuple[str, str, str, int | None], ...],
        int,
        int,
        tuple[tuple[tuple[str, str, str], str], ...],
    ]:
        """Inspect extracted IDs against logical profile history and cross-actor ownership table
        BEFORE committing ownership updates.

        NEVER uses raw unsigned `jwt_org_hash` or cached `actor.verified_org_hash` for same-org
        IDOR exclusion; same-tenant collaborative read exclusion requires per-event verified
        `identity_decision` with `authentication_confirmed == True` and non-conflicting tenant match.
        """
        resource_ids: list[tuple[str, str, str, int | None]] = []
        novel_count = 0
        cross_hits: list[tuple[tuple[str, str, str], str]] = []
        pid = actor.actor_id

        verified_active_tenant: str | None = None
        verified_resource_owner_tenant: str | None = None
        if (
            identity_decision is not None
            and identity_decision.authentication_confirmed
            and identity_decision.tenant_status == "present"
            and not identity_decision.has_tenant_conflict
            and not identity_decision.is_source_disabled
        ):
            verified_active_tenant = identity_decision.active_tenant
            verified_resource_owner_tenant = identity_decision.resource_owner_tenant

        for eid in event.extracted_ids:
            if is_pagination_slot(eid.slot):
                continue
            resource_ids.append((eid.slot, eid.value_hash, eid.kind, eid.numeric_value))

            slot_key = (event.route_template, eid.slot)
            seen_set = actor.seen_ids_by_slot.get(slot_key)
            if seen_set is None or eid.value_hash not in seen_set:
                novel_count += 1

            owner_key = (event.route_template, eid.slot, eid.value_hash)
            owners = svc.id_owners.get(owner_key)
            if owners is not None and pid not in owners:
                # Exclusively touched by 1..2 other logical profiles -> IDOR signal
                if 1 <= len(owners) <= 2:
                    primary_owner = max(owners.items(), key=lambda kv: kv[1])[0]
                    # Verified same-tenant exclusion ONLY (zero fallback to unsigned jwt_org_hash!):
                    if verified_active_tenant:
                        if verified_resource_owner_tenant is not None:
                            if verified_resource_owner_tenant == verified_active_tenant:
                                continue
                        else:
                            recorded_owner_tenant = svc.id_owner_tenants.get(owner_key)
                            if recorded_owner_tenant and recorded_owner_tenant == verified_active_tenant:
                                continue
                    cross_hits.append((owner_key, primary_owner))

        return (
            tuple(resource_ids),
            novel_count,
            len(resource_ids),
            tuple(cross_hits),
        )

    def route_surprisal_bits(self, svc: ServiceState, route_template: str) -> float:
        """Global information-theoretic rarity I(r) = -log2 P_clean(r) in bits."""
        vocab = max(16, len(svc.clean_route_counts) + 1)
        cnt = svc.clean_route_counts.get(route_template, 0)
        p = (cnt + 1.0) / (svc.clean_total_events + vocab)
        return max(0.0, -math.log2(max(1e-9, p)))

    def is_veteran_adopted_transition(
        self, svc: ServiceState, prev_route: str | None, curr_route: str
    ) -> bool:
        """Sybil-resistant deploy-shift check:
        A transition is recognized as a legitimate service-wide/deploy workflow ONLY when
        adopted cleanly by >= 5 distinct veteran profiles across >= 4 distinct /24 subnets.
        Throwaway Sybil accounts/IPs cannot spoof veteran trust scores.
        """
        if prev_route is None:
            return False
        tkey = (prev_route, curr_route)
        v_subnets = svc.veteran_transition_subnets.get(tkey)
        v_profs = svc.veteran_transition_profiles.get(tkey)
        if v_subnets is not None and v_profs is not None:
            if len(v_subnets) >= 4 and len(v_profs) >= 5:
                return True
        return False

    def markov_surprisal(
        self,
        svc: ServiceState,
        actor: ActorState,
        prev_route: str | None,
        curr_route: str,
        alpha: float = 0.25,
    ) -> tuple[float, float]:
        """Compute blended Laplace-smoothed Markov transition surprisal -ln P(curr | prev)
        combining actor history and peer-cluster/service-wide transition tables.
        Never completely zeroes out the clean service/peer prior (max w_actor=0.72) so
        globally common transitions do not explode into false alarms on normal multitasking.
        """
        if prev_route is None:
            return 0.0, 1.0

        vocab = max(len(svc.known_routes), 12)

        actor_total = actor.markov_totals.get(prev_route, 0)
        actor_count = (
            actor.markov_counts.get(prev_route, {}).get(curr_route, 0) if actor_total > 0 else 0
        )
        p_actor = (actor_count + alpha) / (actor_total + alpha * (vocab + 1))

        # Service-wide clean prior
        s_total = svc.service_markov_totals.get(prev_route, 0)
        s_count = svc.service_markov_counts.get(prev_route, {}).get(curr_route, 0)
        p_service = (s_count + alpha) / (s_total + alpha * (vocab + 1))

        # Peer-cluster prior blended with service prior
        p_peer = p_service
        cluster_id = actor.peer_cluster
        if (
            cluster_id is not None
            and cluster_id in svc.cluster_markov_totals
            and svc.cluster_markov_totals[cluster_id].get(prev_route, 0) >= 5
        ):
            c_total = svc.cluster_markov_totals[cluster_id][prev_route]
            c_count = svc.cluster_markov_counts[cluster_id].get(prev_route, {}).get(curr_route, 0)
            p_cluster = (c_count + alpha) / (c_total + alpha * (vocab + 1))
            p_peer = 0.65 * p_cluster + 0.35 * p_service

        # Cap w_actor at 0.72 so globally frequent transitions stay cushioned
        w_actor = min(0.72, actor_total / 25.0)
        p_blend = max(1e-6, min(1.0, w_actor * p_actor + (1.0 - w_actor) * p_peer))
        return -math.log(p_blend), p_blend

    def window_id_metrics(self, actor: ActorState) -> dict[str, object]:
        """Aggregate distinct IDs per (route_template, slot), novelty rate, sequentiality,
        and cross-actor IDOR hits over the actor's current sliding window.
        """
        distinct_by_slot: dict[tuple[str, str], set[str]] = {}
        novel_total = 0
        id_total = 0
        cross_ids: set[tuple[str, str, str]] = set()
        cross_owners: set[str] = set()

        for we in actor.window:
            novel_total += we.novel_id_count
            id_total += we.total_id_count
            for slot, val_hash, _, _ in we.resource_ids:
                distinct_by_slot.setdefault((we.route_template, slot), set()).add(val_hash)
            if we.cross_actor_hits:
                # Deduplicate multi-segment REST paths (e.g. /repos/{owner}/{repo}/issues/{id})
                # to the most specific (leaf/rightmost) foreign resource ID per request so a single
                # collaborative read is counted as 1 foreign resource, not 2-3x path-segment inflation.
                leaf_owner_key, leaf_owner_id = we.cross_actor_hits[-1]
                cross_ids.add(leaf_owner_key)
                cross_owners.add(leaf_owner_id)

        max_slot_distinct = 0
        max_slot_key: tuple[str, str] | None = None
        total_distinct_ids = 0
        for sk, vals in distinct_by_slot.items():
            cnt = len(vals)
            total_distinct_ids += cnt
            if cnt > max_slot_distinct:
                max_slot_distinct = cnt
                max_slot_key = sk

        max_monotonic_run = 0
        monotonic_slot_key: tuple[str, str] | None = None
        for sk, dq in actor.recent_numeric_by_slot.items():
            if len(dq) >= 2:
                run = compute_monotonic_run([v for _, v in dq])
                if run > max_monotonic_run:
                    max_monotonic_run = run
                    monotonic_slot_key = sk

        novelty_rate = (novel_total / id_total) if id_total > 0 else 0.0
        return {
            "max_slot_distinct_ids": max_slot_distinct,
            "max_slot_key": f"{max_slot_key[0]}[{max_slot_key[1]}]" if max_slot_key else None,
            "total_distinct_ids": total_distinct_ids,
            "id_total_window": id_total,
            "id_novel_window": novel_total,
            "id_novelty_rate": novelty_rate,
            "max_monotonic_run": max_monotonic_run,
            "monotonic_slot_key": (
                f"{monotonic_slot_key[0]}[{monotonic_slot_key[1]}]" if monotonic_slot_key else None
            ),
            "cross_actor_id_hits": len(cross_ids),
            "cross_actor_distinct_owners": len(cross_owners),
        }

    def commit_window_event(
        self,
        svc: ServiceState,
        actor: ActorState,
        event: TelemetryEvent,
        window_event: WindowEvent,
        update_baseline: bool,
    ) -> None:
        """Append event to sliding window and conditionally update trusted baseline & ID ownership.

        INVARIANT: Baseline counters, clean route envelopes, veteran adoption tables,
        and ID ownership MUST NEVER be updated when update_baseline is False (prevents baseline poisoning).
        """
        now_ms = event.timestamp_ms
        prev_ts = actor.last_event_ts_ms
        prev_route = actor.last_route

        actor.prune_window(now_ms, self.window_ms)
        actor.window.append(window_event)
        actor.total_events += 1
        svc.total_events += 1
        actor.last_seen_ms = max(actor.last_seen_ms, now_ms)
        actor.recent_routes.append(event.route_template)

        subnet = ip_subnet24(event.client_ip)
        actor.recent_subnets_24h.append((now_ms, subnet))

        # Always record all seen contexts & recent numeric sequence for detection
        actor.seen_ips.add(event.client_ip)
        if event.user_agent:
            actor.seen_uas.add(event.user_agent)
        if event.header_fingerprint:
            actor.seen_headers.add(event.header_fingerprint)
        if event.tls_fingerprint:
            actor.seen_tls.add(event.tls_fingerprint)

        for slot, val_hash, kind, num_val in window_event.resource_ids:
            slot_key = (event.route_template, slot)
            seen_set = actor.seen_ids_by_slot.setdefault(slot_key, set())
            if len(seen_set) < self.max_seen_ids_per_slot:
                seen_set.add(val_hash)
            if kind == "int" and num_val is not None:
                dq = actor.recent_numeric_by_slot.setdefault(slot_key, deque(maxlen=32))
                dq.append((now_ms, num_val))

        actor.last_route = event.route_template
        actor.last_event_ts_ms = now_ms

        if not update_baseline:
            return
        self.commit_trusted_baseline(
            svc, actor, event, window_event, prev_route=prev_route, prev_ts=prev_ts, subnet=subnet, uaf=ua_family(event.user_agent)
        )

    def commit_trusted_baseline(
        self,
        svc: ServiceState,
        actor: ActorState,
        event: TelemetryEvent,
        window_event: WindowEvent,
        *,
        prev_route: str | None,
        prev_ts: int | None,
        subnet: str,
        uaf: str,
        is_staff_triage: bool = False,
        identity_decision: ResolvedIdentityDecision | None = None,
    ) -> None:
        """Apply trusted baseline updates STRICTLY for verified clean events."""
        now_ms = event.timestamp_ms
        actor.baseline_events += 1
        actor.baseline_route_counts[event.route_template] += 1
        svc.known_routes.add(event.route_template)

        svc.clean_route_counts[event.route_template] += 1
        svc.clean_total_events += 1
        prev_rmax = svc.clean_route_resp_max.get(event.route_template, 0)
        if event.resp_bytes > prev_rmax:
            svc.clean_route_resp_max[event.route_template] = event.resp_bytes
        prev_rewma = svc.clean_route_resp_ewma.get(event.route_template)
        svc.clean_route_resp_ewma[event.route_template] = (
            float(event.resp_bytes)
            if prev_rewma is None
            else (0.10 * event.resp_bytes + 0.90 * prev_rewma)
        )
        svc.record_clean_route_payload(
            event.route_template, event.resp_bytes, event.requested_page_size, method=event.method
        )

        if event.method in WRITE_METHODS:
            actor.baseline_write_count += 1
        if 400 <= event.status_code < 500:
            actor.baseline_4xx_count += 1
        elif event.status_code >= 500:
            actor.baseline_5xx_count += 1

        if prev_ts is not None and now_ms >= prev_ts:
            iat_s = (now_ms - prev_ts) / 1000.0
            if iat_s <= 3600.0:
                actor.baseline_iats_s.append(iat_s)

        actor.baseline_resp_bytes.append(event.resp_bytes)
        actor.baseline_resp_bytes_sum += event.resp_bytes
        if event.resp_bytes > actor.baseline_resp_bytes_max:
            actor.baseline_resp_bytes_max = event.resp_bytes
        prev_armax = actor.baseline_route_resp_max.get(event.route_template, 0)
        if event.resp_bytes > prev_armax:
            actor.baseline_route_resp_max[event.route_template] = event.resp_bytes

        actor.baseline_id_novel_count += window_event.novel_id_count
        actor.baseline_id_total_count += window_event.total_id_count
        if window_event.total_id_count > 0:
            actor.baseline_distinct_id_events += 1
            if 200 <= event.status_code < 300:
                actor.baseline_detail_id_reads += 1
                if window_event.cross_actor_hits:
                    actor.baseline_foreign_id_reads += 1

        actor.baseline_ips[event.client_ip] += 1
        actor.baseline_subnets[subnet] += 1
        if event.user_agent:
            actor.baseline_uas[event.user_agent] += 1
            actor.baseline_ua_families[uaf] += 1
        if event.header_fingerprint:
            actor.baseline_headers[event.header_fingerprint] += 1
        if event.tls_fingerprint:
            actor.baseline_tls[event.tls_fingerprint] += 1

        # Update Markov tables (actor, cluster, service)
        if prev_route is not None:
            actor.markov_counts.setdefault(prev_route, Counter())[event.route_template] += 1
            actor.markov_totals[prev_route] += 1

            svc.service_markov_counts.setdefault(prev_route, Counter())[event.route_template] += 1
            svc.service_markov_totals[prev_route] += 1

            if actor.peer_cluster is not None:
                c_map = svc.cluster_markov_counts.setdefault(actor.peer_cluster, {})
                c_map.setdefault(prev_route, Counter())[event.route_template] += 1
                svc.cluster_markov_totals.setdefault(actor.peer_cluster, Counter())[prev_route] += 1

            # Update Sybil-resistant veteran adoption tables ONLY for veteran trusted profiles on 2xx/3xx
            if 200 <= event.status_code < 400 and actor.is_veteran(now_ms):
                tkey = (prev_route, event.route_template)
                s_set = svc.veteran_transition_subnets.setdefault(tkey, set())
                if len(s_set) < 64:
                    s_set.add(subnet)
                p_set = svc.veteran_transition_profiles.setdefault(tkey, set())
                if len(p_set) < 64:
                    p_set.add(actor.actor_id)
                r_set = svc.veteran_route_subnets.setdefault(event.route_template, set())
                if len(r_set) < 64:
                    r_set.add(subnet)

        # Update cross-actor ID ownership table for authenticated profiles on benign 2xx/3xx requests.
        # Clean staff/support triage viewing an existing customer record MUST NOT dilute its exclusive
        # customer ownership (otherwise 2 support views would mask a subsequent attacker IDOR!).
        verified_owner_tenant: str | None = None
        if (
            identity_decision is not None
            and identity_decision.authentication_confirmed
            and identity_decision.tenant_status == "present"
            and not identity_decision.has_tenant_conflict
            and not identity_decision.is_source_disabled
        ):
            verified_owner_tenant = (
                identity_decision.resource_owner_tenant or identity_decision.active_tenant
            )
        if event.actor_type != "anonymous" and 200 <= event.status_code < 400:
            pid = actor.actor_id
            for slot, val_hash, _, _ in window_event.resource_ids:
                owner_key = (event.route_template, slot, val_hash)
                owners = svc.id_owners.get(owner_key)
                if owners is None:
                    if len(svc.id_owners) >= self.max_id_owners_per_service:
                        svc.id_owners.popitem(last=False)
                    owners = {}
                    svc.id_owners[owner_key] = owners
                else:
                    if is_staff_triage and pid not in owners:
                        continue
                    svc.id_owners.move_to_end(owner_key)
                if pid in owners or len(owners) < 4:
                    owners[pid] = owners.get(pid, 0) + 1
                if verified_owner_tenant and not is_staff_triage and owner_key not in svc.id_owner_tenants:
                    if len(svc.id_owner_tenants) >= self.max_id_owners_per_service:
                        svc.id_owner_tenants.popitem(last=False)
                    svc.id_owner_tenants[owner_key] = verified_owner_tenant
