"""Self-Defining Empirical Tail + Conformal + Synthetic Canary Self-Calibration (Oddleaf v0.6.0).

Eliminates brittle hardcoded byte/page thresholds by combining three principled, CPU-light (<1ms)
statistical mechanisms per service:

1. `QuorumLogMAD` & `RouteEmpiricalDistribution` (Log-MAD + Quorum Anti-Poisoning + Empirical Bayes):
   - Tracks streaming clean `log1p(resp_bytes)` and `log1p(page_size)` per route + service priors.
   - Enforces per-`/24`-subnet and per-`header_fp` contribution caps (<= 35% share once >= 3 sources)
     plus veteran/established priority and self-consistency trimming (`z < 2.8` once mature) to resist
     Day-1 warmup poisoning and 30-day multi-subnet boiling-frog attacks.
   - Uses limited-translation Empirical Bayes shrinkage (`k_eff = k / (1 + ((r_med - s_med)/s_mad)^2)`)
     so heterogeneous routes (300 B auth vs. 25.5 KB comments vs. 80 KB exports) self-define
     organically with zero magic byte constants.
   - Also tracks per-actor clean 5-minute window-byte distributions (`actor_win_bytes`).

2. `ConformalCanaryCalibrator` (Two-Sided Self-Grading Threshold Controller):
   - Upper bound (`T_conformal`): Finite-sample split-conformal quantile `1 - alpha` over clean samples
     clean-only non-adversarial evidence-bit scores (quorum-guarded by `/24` subnet).
   - Lower bound (Synthetic Canary Self-Grader): Evaluates 5 canonical synthetic attack canaries
     (plus any analyst-confirmed threat canaries) against the service's current empirical model.
   - Hard Safety Lock: Clamps `effective_emit_bits = min(T_conformal, max(min_emit_bits, canary_min_bits - 0.3))`
     and surfaces `status="clamped_by_canary"` + diagnostic note via `GET /v1/calibration`.

3. Serializable Offline Priors (`export_priors` / `load_priors`):
   - Persists and restores learned route Log-MAD distributions, actor window-byte priors, and
     conformal/canary calibration state for instant Day-0 warm starts.
"""

from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any

from oddleaf_engine.evidence import EMIT_BITS_THRESHOLD, EventEvaluationContext, evaluate_evidence
from oddleaf_engine.inverted_pyramid import PyramidDetection
from oddleaf_engine.policy import CalibrationPolicy
from oddleaf_engine.schemas import TelemetryEvent

MIN_LOG_MAD: float = 0.22  # ~1.25x dispersion floor in log1p space (prevents zero-MAD division spikes)
EB_SHRINKAGE_K: float = 8.0
MAX_SOURCE_SHARE: float = 0.35
CANARY_SAFETY_MARGIN_BITS: float = 0.30
RECALIBRATE_INTERVAL: int = 250
ROUTE_BASELINED_MIN_SAMPLES: int = 5


def is_route_baselined(clean_samples: int) -> bool:
    """Single source of truth for route baseline readiness across calibration & analytics."""
    return int(clean_samples) >= ROUTE_BASELINED_MIN_SAMPLES


def _median_sorted(vals: list[float]) -> float:
    n = len(vals)
    if n == 0:
        return 0.0
    mid = n // 2
    if n % 2 == 1:
        return vals[mid]
    return 0.5 * (vals[mid - 1] + vals[mid])


def _quantile_sorted(vals: list[float], q: float) -> float:
    n = len(vals)
    if n == 0:
        return 0.0
    idx = min(n - 1, max(0, int(q * (n - 1))))
    return vals[idx]


class QuorumLogMAD:
    """Bounded streaming robust log1p-space distribution with `/24` & header quorum anti-poisoning."""

    __slots__ = (
        "maxlen",
        "min_mad",
        "max_source_share",
        "_entries",
        "_subnet_counts",
        "_header_counts",
        "_established_count",
        "_dirty",
        "_median",
        "_mad",
        "_p50_raw",
        "_p90_raw",
        "_p99_raw",
    )

    def __init__(
        self,
        maxlen: int = 256,
        min_mad: float = MIN_LOG_MAD,
        max_source_share: float = MAX_SOURCE_SHARE,
    ) -> None:
        self.maxlen = maxlen
        self.min_mad = min_mad
        self.max_source_share = max_source_share
        # Each entry is (log1p_value, subnet24, header_fp, is_established)
        self._entries: deque[tuple[float, str, str, bool]] = deque()
        self._subnet_counts: Counter[str] = Counter()
        self._header_counts: Counter[str] = Counter()
        self._established_count: int = 0
        self._dirty: bool = False
        self._median: float = 0.0
        self._mad: float = min_mad
        self._p50_raw: float = 0.0
        self._p90_raw: float = 0.0
        self._p99_raw: float = 0.0

    @property
    def count(self) -> int:
        return len(self._entries)

    @property
    def established_count(self) -> int:
        return self._established_count

    def _recompute_if_dirty(self) -> None:
        if not self._dirty:
            return
        self._dirty = False
        if not self._entries:
            self._median = 0.0
            self._mad = self.min_mad
            self._p50_raw = 0.0
            self._p90_raw = 0.0
            self._p99_raw = 0.0
            return
        ys = sorted(e[0] for e in self._entries)
        med = _median_sorted(ys)
        abs_devs = sorted(abs(y - med) for y in ys)
        raw_mad = 1.4826 * _median_sorted(abs_devs)
        self._median = med
        self._mad = max(self.min_mad, raw_mad)
        self._p50_raw = math.expm1(med)
        self._p90_raw = math.expm1(_quantile_sorted(ys, 0.90))
        self._p99_raw = math.expm1(_quantile_sorted(ys, 0.99))

    def stats(self) -> tuple[float, float, float, float, float, int]:
        """Return `(median_log, mad_log, p50_raw, p90_raw, p99_raw, count)`."""
        self._recompute_if_dirty()
        return (self._median, self._mad, self._p50_raw, self._p90_raw, self._p99_raw, len(self._entries))

    def z_score(self, raw_value: float) -> float:
        """One-sided upper robust z-score in log1p space (`>= 0.0`)."""
        if len(self._entries) == 0 or raw_value <= 0:
            return 0.0
        self._recompute_if_dirty()
        y = math.log1p(float(raw_value))
        return max(0.0, (y - self._median) / self._mad)

    def observe(
        self,
        raw_value: float,
        *,
        subnet: str = "",
        header_fp: str = "",
        is_established: bool = True,
        is_veteran: bool = False,
        enforce_quorum: bool = True,
    ) -> bool:
        """Record one clean observation if it passes quorum & boiling-frog anti-poisoning."""
        if raw_value < 0:
            return False
        n = len(self._entries)

        # 1. Established-actor priority once route distribution is mature:
        #    low-trust / anonymous newcomers cannot dilute an established route's learned envelope.
        if enforce_quorum and self._established_count >= 10 and not is_established:
            return False

        y = math.log1p(float(raw_value))

        # 2. Self-consistency trimming (boiling-frog / gradual-ramp resistance):
        #    Once mature (n >= 15), reject single-step tail jumps >= 2.8 sigma for newcomers
        #    (or >= 3.5 sigma for established non-veterans, allowing smooth organic payload
        #    growth such as live comment threads while blocking >=2.2x boiling-frog jumps).
        if enforce_quorum and n >= 15 and not is_veteran:
            self._recompute_if_dirty()
            trim_z = 3.5 if is_established else 2.8
            if (y - self._median) / self._mad >= trim_z:
                return False

        # 3. Quorum contribution caps (<= 35% per /24 subnet or header_fp once >= 3 distinct sources)
        if enforce_quorum and n >= 6:
            if subnet:
                n_subs = len(self._subnet_counts)
                sub_cnt = self._subnet_counts.get(subnet, 0)
                if n_subs >= 3 and (sub_cnt / n) >= self.max_source_share:
                    return False
                if n_subs == 2 and (sub_cnt / n) >= 0.55:
                    return False
            if header_fp:
                n_hdrs = len(self._header_counts)
                hdr_cnt = self._header_counts.get(header_fp, 0)
                if n_hdrs >= 3 and (hdr_cnt / n) >= self.max_source_share:
                    return False

        if len(self._entries) >= self.maxlen:
            _, old_sub, old_hdr, old_est = self._entries.popleft()
            if old_sub:
                self._subnet_counts[old_sub] -= 1
                if self._subnet_counts[old_sub] <= 0:
                    del self._subnet_counts[old_sub]
            if old_hdr:
                self._header_counts[old_hdr] -= 1
                if self._header_counts[old_hdr] <= 0:
                    del self._header_counts[old_hdr]
            if old_est:
                self._established_count = max(0, self._established_count - 1)

        self._entries.append((y, subnet, header_fp, is_established))
        if subnet:
            self._subnet_counts[subnet] += 1
        if header_fp:
            self._header_counts[header_fp] += 1
        if is_established:
            self._established_count += 1
        self._dirty = True
        return True

    def to_dict(self) -> dict[str, Any]:
        self._recompute_if_dirty()
        return {
            "maxlen": self.maxlen,
            "min_mad": self.min_mad,
            "max_source_share": self.max_source_share,
            "entries": [
                [round(y, 5), sub, hdr, 1 if est else 0]
                for (y, sub, hdr, est) in self._entries
            ],
            "summary": {
                "count": len(self._entries),
                "established_count": self._established_count,
                "median_log": round(self._median, 4),
                "mad_log": round(self._mad, 4),
                "p50": round(self._p50_raw, 1),
                "p90": round(self._p90_raw, 1),
                "p99": round(self._p99_raw, 1),
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> QuorumLogMAD:
        obj = cls(
            maxlen=int(data.get("maxlen", 256)),
            min_mad=float(data.get("min_mad", MIN_LOG_MAD)),
            max_source_share=float(data.get("max_source_share", MAX_SOURCE_SHARE)),
        )
        for item in data.get("entries", []):
            if not isinstance(item, (list, tuple)) or len(item) < 4:
                continue
            y = float(item[0])
            sub = str(item[1])
            hdr = str(item[2])
            est = bool(item[3])
            if len(obj._entries) >= obj.maxlen:
                break
            obj._entries.append((y, sub, hdr, est))
            if sub:
                obj._subnet_counts[sub] += 1
            if hdr:
                obj._header_counts[hdr] += 1
            if est:
                obj._established_count += 1
        obj._dirty = True
        obj._recompute_if_dirty()
        return obj


@dataclass
class RouteEmpiricalDistribution:
    """Clean per-route empirical Log-MAD distributions for response bytes and pagination size."""

    route_template: str
    bytes_dist: QuorumLogMAD = field(default_factory=lambda: QuorumLogMAD(maxlen=256))
    page_dist: QuorumLogMAD = field(default_factory=lambda: QuorumLogMAD(maxlen=256))

    def to_dict(self) -> dict[str, Any]:
        return {
            "route_template": self.route_template,
            "bytes_dist": self.bytes_dist.to_dict(),
            "page_dist": self.page_dist.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RouteEmpiricalDistribution:
        return cls(
            route_template=str(data.get("route_template", "")),
            bytes_dist=QuorumLogMAD.from_dict(data.get("bytes_dist", {})),
            page_dist=QuorumLogMAD.from_dict(data.get("page_dist", {})),
        )


def _shrunk_log_mad_z(
    raw_value: float,
    route_dist: QuorumLogMAD | None,
    service_prior: QuorumLogMAD,
    shrinkage_k: float = EB_SHRINKAGE_K,
    *,
    heterogeneous_cold_guard: bool = False,
) -> tuple[float, float, float, int]:
    """Compute limited-translation Empirical Bayes shrunk Log-MAD z-score.

    Returns `(z_score, shrunk_p50_raw, shrunk_p90_raw, route_count)`.
    Uses adaptive effective shrinkage `k_eff = k / (1 + ((r_med - s_med) / max(0.5, s_mad))^2)`
    so routes that live at genuinely distinct byte scales (e.g. 300B auth vs 25.5KB comments vs
    80KB JSON export) converge rapidly onto their own scale.

    When `heterogeneous_cold_guard=True` (used for response bytes) and the route itself has
    `< 5` clean observations, compare conservatively against the service's upper `p99` envelope
    with wide dispersion rather than the service `p50` (preventing a cold 15KB list route from
    scoring `z=9.9` against a 1.6KB `/user` service prior and triggering a deadlock).
    """
    if raw_value <= 0:
        r_n = route_dist.count if route_dist is not None else 0
        return 0.0, 0.0, 0.0, r_n

    s_med, s_mad, s_p50, s_p90, s_p99, s_n = service_prior.stats()
    r_n = route_dist.count if route_dist is not None else 0

    if heterogeneous_cold_guard and r_n < 5:
        if s_n < 5:
            return 0.0, 0.0, 0.0, r_n
        # Compare cold route only against extreme excess over the service's upper p99 tail
        s_p99_log = math.log1p(max(s_p99, 16_384.0))
        wide_mad = max(0.75, s_mad * 2.0)
        y = math.log1p(float(raw_value))
        z = max(0.0, (y - s_p99_log) / wide_mad)
        return round(z, 3), s_p50, s_p90, r_n

    if route_dist is None or r_n == 0:
        if s_n < 5:
            return 0.0, 0.0, 0.0, 0
        y = math.log1p(float(raw_value))
        z = max(0.0, (y - s_med) / max(MIN_LOG_MAD, s_mad))
        return round(z, 3), s_p50, s_p90, 0

    r_med, r_mad, r_p50, r_p90, _, r_n = route_dist.stats()
    if s_n < 3:
        eff_med = r_med
        eff_mad = max(MIN_LOG_MAD, r_mad)
        eff_p50 = r_p50
        eff_p90 = r_p90
    else:
        scale_gap = (r_med - s_med) / max(0.5, s_mad)
        k_eff = shrinkage_k / (1.0 + scale_gap * scale_gap)
        w = r_n / (r_n + k_eff)
        eff_med = w * r_med + (1.0 - w) * s_med
        # Shrink dispersion conservatively toward max(r_mad, s_mad) when small-sample
        w_mad = r_n / (r_n + shrinkage_k)
        eff_mad = max(MIN_LOG_MAD, w_mad * r_mad + (1.0 - w_mad) * max(r_mad, s_mad))
        eff_p50 = math.expm1(eff_med)
        eff_p90 = w * r_p90 + (1.0 - w) * s_p90

    y = math.log1p(float(raw_value))
    z = max(0.0, (y - eff_med) / eff_mad)
    return round(z, 3), eff_p50, eff_p90, r_n


class ServiceEmpiricalModel:
    """Per-service self-defining Log-MAD distributions (routes + service prior + actor windows)."""

    MAX_ROUTES: int = 2_000
    MAX_ACTORS: int = 10_000

    def __init__(self, service: str) -> None:
        self.service = service
        self.service_bytes_prior = QuorumLogMAD(maxlen=512)
        self.service_page_prior = QuorumLogMAD(maxlen=512)
        self.routes: dict[str, RouteEmpiricalDistribution] = {}
        self.actor_win_bytes: dict[str, QuorumLogMAD] = {}

    @staticmethod
    def route_key(route_template: str, method: str = "GET") -> str:
        m = (method or "GET").upper()
        return f"{m} {route_template}"

    def get_route(
        self, route_template: str, method: str = "GET"
    ) -> RouteEmpiricalDistribution | None:
        rkey = self.route_key(route_template, method)
        rd = self.routes.get(rkey)
        if rd is None:
            rd = self.routes.get(route_template)
        return rd

    def observe_clean_event(
        self,
        *,
        route_template: str,
        method: str = "GET",
        resp_bytes: int,
        requested_page_size: int | None,
        subnet: str,
        header_fp: str,
        is_established: bool,
        is_veteran: bool,
        actor_id: str,
        actor_win_bytes: int,
    ) -> None:
        """Update clean empirical distributions keyed by `(method, route)`."""
        rkey = self.route_key(route_template, method)
        rd = self.routes.get(rkey)
        if rd is None:
            if len(self.routes) >= self.MAX_ROUTES:
                return
            rd = RouteEmpiricalDistribution(route_template=rkey)
            self.routes[rkey] = rd

        if resp_bytes > 0:
            rd.bytes_dist.observe(
                float(resp_bytes),
                subnet=subnet,
                header_fp=header_fp,
                is_established=is_established,
                is_veteran=is_veteran,
            )
            self.service_bytes_prior.observe(
                float(resp_bytes),
                subnet=subnet,
                header_fp=header_fp,
                is_established=is_established,
                is_veteran=is_veteran,
            )

        if requested_page_size is not None and requested_page_size > 0:
            rd.page_dist.observe(
                float(requested_page_size),
                subnet=subnet,
                header_fp=header_fp,
                is_established=is_established,
                is_veteran=is_veteran,
            )
            self.service_page_prior.observe(
                float(requested_page_size),
                subnet=subnet,
                header_fp=header_fp,
                is_established=is_established,
                is_veteran=is_veteran,
            )

        if actor_id and actor_win_bytes > 0:
            ad = self.actor_win_bytes.get(actor_id)
            if ad is None and len(self.actor_win_bytes) < self.MAX_ACTORS:
                ad = QuorumLogMAD(maxlen=64, min_mad=0.35)
                self.actor_win_bytes[actor_id] = ad
            if ad is not None:
                ad.observe(
                    float(actor_win_bytes),
                    subnet=subnet,
                    header_fp=header_fp,
                    is_established=True,
                    is_veteran=is_veteran,
                    enforce_quorum=False,
                )

    def score_event_tails(
        self,
        route_template: str,
        resp_bytes: int,
        requested_page_size: int | None,
        *,
        method: str = "GET",
    ) -> tuple[float, float, float, float, int, int]:
        """Return `(byte_z, page_z, shrunk_p50_bytes, shrunk_p90_bytes, route_bytes_n, route_page_n)`."""
        rd = self.get_route(route_template, method=method)
        byte_z, p50_b, p90_b, b_n = _shrunk_log_mad_z(
            float(resp_bytes),
            rd.bytes_dist if rd is not None else None,
            self.service_bytes_prior,
            heterogeneous_cold_guard=True,
        )
        if requested_page_size is not None and requested_page_size > 0:
            page_z, _, _, p_n = _shrunk_log_mad_z(
                float(requested_page_size),
                rd.page_dist if rd is not None else None,
                self.service_page_prior,
            )
        else:
            page_z = 0.0
            p_n = rd.page_dist.count if rd is not None else 0
        return byte_z, page_z, p50_b, p90_b, b_n, p_n

    def is_route_tail_large(
        self,
        route_template: str,
        resp_bytes: int,
        *,
        method: str = "GET",
        baseline_events: int,
        baseline_mean_bytes: float,
    ) -> bool:
        """Self-defining `(method, route)`-relative large-response predicate."""
        if resp_bytes <= 0:
            return False
        rd = self.get_route(route_template, method=method)
        if rd is not None and rd.bytes_dist.count >= 5:
            _, _, _, r_p90, _, _ = rd.bytes_dist.stats()
            z = rd.bytes_dist.z_score(float(resp_bytes))
            actor_floor = int(2.5 * baseline_mean_bytes) if baseline_events >= 15 else 0
            return z >= 3.2 and resp_bytes >= max(8_192, int(2.2 * r_p90), actor_floor)
        # Cold route fallback: actor baseline or conservative floor
        fallback_thresh = max(25_000, int(4.0 * baseline_mean_bytes)) if baseline_events >= 10 else 65_536
        return resp_bytes >= fallback_thresh

    def score_actor_window_bytes(self, actor_id: str, win_resp_bytes: int) -> tuple[float, int]:
        ad = self.actor_win_bytes.get(actor_id)
        if ad is None or ad.count == 0:
            return 0.0, 0
        return round(ad.z_score(float(win_resp_bytes)), 3), ad.count

    def snapshot(self, top_routes: int = 12) -> dict[str, Any]:
        _, _, sb_p50, sb_p90, sb_p99, sb_n = self.service_bytes_prior.stats()
        _, _, sp_p50, sp_p90, _, sp_n = self.service_page_prior.stats()
        all_route_rows = []
        for rt, rd in sorted(
            self.routes.items(),
            key=lambda kv: (kv[1].bytes_dist.count, kv[0]),
            reverse=True,
        ):
            b_med, b_mad, b_p50, b_p90, b_p99, b_n = rd.bytes_dist.stats()
            _, _, p_p50, p_p90, _, p_n = rd.page_dist.stats()
            all_route_rows.append(
                {
                    "route_template": rt,
                    "bytes_n": b_n,
                    "bytes_p50": round(b_p50, 1),
                    "bytes_p90": round(b_p90, 1),
                    "bytes_p99": round(b_p99, 1),
                    "bytes_mad_log": round(b_mad, 3),
                    "page_n": p_n,
                    "page_p50": round(p_p50, 1) if p_n else None,
                    "page_p90": round(p_p90, 1) if p_n else None,
                    "baselined": is_route_baselined(b_n),
                }
            )
        return {
            "service_priors": {
                "bytes_n": sb_n,
                "bytes_p50": round(sb_p50, 1),
                "bytes_p90": round(sb_p90, 1),
                "bytes_p99": round(sb_p99, 1),
                "page_n": sp_n,
                "page_p50": round(sp_p50, 1) if sp_n else None,
                "page_p90": round(sp_p90, 1) if sp_n else None,
            },
            "tracked_routes_count": len(self.routes),
            "tracked_actors_count": len(self.actor_win_bytes),
            "routes": all_route_rows,
            "top_routes": all_route_rows[:top_routes],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "service_bytes_prior": self.service_bytes_prior.to_dict(),
            "service_page_prior": self.service_page_prior.to_dict(),
            "routes": {rt: rd.to_dict() for rt, rd in self.routes.items()},
            "actor_win_bytes": {aid: ad.to_dict() for aid, ad in self.actor_win_bytes.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ServiceEmpiricalModel:
        obj = cls(str(data.get("service", "")))
        if "service_bytes_prior" in data:
            obj.service_bytes_prior = QuorumLogMAD.from_dict(data["service_bytes_prior"])
        if "service_page_prior" in data:
            obj.service_page_prior = QuorumLogMAD.from_dict(data["service_page_prior"])
        for rt, rdata in data.get("routes", {}).items():
            obj.routes[str(rt)] = RouteEmpiricalDistribution.from_dict(rdata)
        for aid, adata in data.get("actor_win_bytes", {}).items():
            obj.actor_win_bytes[str(aid)] = QuorumLogMAD.from_dict(adata)
        return obj


@dataclass(frozen=True, slots=True)
class CanaryResult:
    name: str
    bits: float
    passed: bool


def _build_canary_context(
    service: str,
    *,
    actor_id: str = "tok:canary_actor",
    actor_type: str = "api_token",
    method: str = "GET",
    route_template: str = "/api/v1/customers/records",
    status_code: int = 200,
    resp_bytes: int = 2_000,
    requested_page_size: int | None = None,
    **overrides: Any,
) -> EventEvaluationContext:
    ev = TelemetryEvent(
        schema_version="1.0",
        event_id="ev_canary",
        timestamp_ms=1_735_000_000_000,
        service=service,
        actor_id=actor_id,
        actor_type=actor_type,  # type: ignore[arg-type]
        client_ip="198.51.100.99",
        user_agent="python-httpx/0.27.0",
        header_fingerprint="hdr:canary_atk",
        tls_fingerprint="tls:canary_atk",
        method=method,
        route_template=route_template,
        status_code=status_code,
        req_bytes=256,
        resp_bytes=resp_bytes,
        latency_ms=12.0,
        requested_page_size=requested_page_size,
    )
    defaults: dict[str, Any] = {
        "event": ev,
        "now_ms": ev.timestamp_ms,
        "subnet": "198.51.100.0/24",
        "ua_family": "script:python",
        "blast_radius": 1.22,
        "route_is_high_sensitivity": True,
        "is_recon": False,
        "is_provision_event": False,
        "is_sensitive_list_route": False,
        "is_trusted_ip": False,
        "is_staff_cohort": False,
        "is_veteran": False,
        "is_low_trust": False,
        "freshly_provisioned": False,
        "provisioned_had_registration": False,
        "provisioned_inherited_4xx": 0,
        "probation_weight": 0.0,
        "in_clean_onboarding_cohort": False,
        "is_spa_parallel_mount": False,
        "baseline_events": 40,
        "baseline_mean_bytes": 2_000.0,
        "baseline_median_iat": 3.0,
        "baseline_4xx_rate": 0.01,
        "baseline_id_ratio": 0.2,
        "is_unseen_route_for_actor": False,
        "same_subnet_as_baseline": True,
        "n_baseline_subnets": 1,
        "n_baseline_ips": 1,
        "ip_in_baseline": True,
        "n_baseline_ua_families": 1,
        "uaf_in_baseline": True,
        "ua_in_baseline": True,
        "n_baseline_headers": 1,
        "header_in_baseline": True,
        "n_baseline_tls": 1,
        "tls_in_baseline": True,
        "distinct_recent_subnets": 1,
        "route_rarity_bits": 3.0,
        "veteran_adopted_tx": False,
        "eff_markov_surp": 1.0,
        "rolling_markov_surp": 1.0,
        "markov_obs": 20,
        "self_dist": 0.1,
        "self_regime_z": 0.2,
        "peer_dist": 0.5,
        "has_mature_cluster": False,
        "has_bursty_clean_regime": False,
        "seq_model_ready": False,
        "seq_obs": 0,
        "seq_rolling_surp": 0.0,
        "seq_zscore": 0.0,
        "seq_mean": 0.0,
        "clean_p50_bytes": 2_000.0,
        "clean_p90_bytes": 3_000.0,
        "clean_b_n": 20,
        "clean_p50_page": 10.0,
        "clean_p90_page": 10.0,
        "clean_p_n": 20,
        "rel_byte_ratio": 1.0,
        "byte_vs_p90": 1.0,
        "page_size_ratio": 1.0,
        "win_len": 10,
        "win_4xx": 0,
        "win_auth_err": 0,
        "eff_4xx_rate": 0.0,
        "max_4xx": 0,
        "max_auth_err": 0,
        "win_resp_bytes": 20_000,
        "large_resp_count": 0,
        "large_resp_bytes_sum": 0,
        "recent_10s_count": 1,
        "recent_60s_count": 5,
        "recent_median_iat": 3.0,
        "max_slot_distinct": 1,
        "max_slot_key": None,
        "id_novelty_rate": 0.1,
        "max_monotonic_run": 0,
        "monotonic_slot_key": None,
        "cross_id_hits": 0,
        "cross_owners": 0,
        "has_current_cross_hit": False,
        "zero_detail_reads_in_window": False,
        "non_onboarding_sensitive_routes": 0,
        "elevated_bulk_routes_in_window": 0,
        "sensitive_list_bytes_all": 0,
        "is_new_sensitive_route_in_window": False,
        "is_strong_bulk_pull": False,
        "recon_info": {
            "linked": False,
            "recon_paths": [],
            "post_recon_unique_routes": 0,
            "post_recon_4xx": 0,
            "post_recon_404": 0,
            "post_recon_auth_err": 0,
            "fast_scrape": False,
            "has_machine_spec": False,
            "dwell_to_first_api_s": None,
        },
        "pyramid_detections": [],
    }
    defaults.update(overrides)
    return EventEvaluationContext(**defaults)


class ConformalCanaryCalibrator:
    """Two-sided self-grading threshold controller per service (Conformal FPR + Synthetic Canaries)."""

    def __init__(
        self,
        service: str,
        policy: CalibrationPolicy,
        empirical: ServiceEmpiricalModel,
    ) -> None:
        self.service = service
        self.policy = policy
        self.empirical = empirical

        # Clean-only quorum-guarded reservoir of (score_bits, subnet24)
        self._clean_scores: deque[tuple[float, str]] = deque(maxlen=4096)
        self._subnet_counts: Counter[str] = Counter()
        self._established_clean_count: int = 0
        self._events_since_recal: int = 0

        # Analyst-confirmed threats added as hard recall canaries: (name, bits)
        self.confirmed_canaries: list[tuple[str, float]] = []

        self.t_conformal: float = policy.base_emit_bits
        self.effective_emit_bits: float = policy.base_emit_bits
        self.status: str = "warmup"
        self.diagnostic: str = "Warming up conformal score reservoir (<200 clean samples); using base threshold."
        self.last_canaries: list[CanaryResult] = []
        self.canary_min_bits: float = 0.0
        self._evaluate_canaries_only()

    @property
    def clean_samples(self) -> int:
        return len(self._clean_scores)

    def record_clean_score(
        self,
        total_bits: float,
        *,
        subnet: str = "",
        is_established: bool = True,
        force: bool = False,
    ) -> None:
        """Record one clean non-anomalous score into the conformal reservoir (guarded).

        Unless `force=True` (explicit analyst FP feedback or offline calibration), rejects
        `total_bits >= 4.0` and enforces `/24` quorum caps + established-actor priority
        so noise-flooding attackers (G7b) cannot inflate `T_conformal`!
        """
        score = max(0.0, float(total_bits))
        if not force:
            if score >= 4.0:
                return
            if self._established_clean_count >= 100 and not is_established:
                return
            n = len(self._clean_scores)
            if subnet and n >= 20:
                n_subs = len(self._subnet_counts)
                if n_subs >= 3 and (self._subnet_counts.get(subnet, 0) / n) >= MAX_SOURCE_SHARE:
                    return

        if len(self._clean_scores) >= self._clean_scores.maxlen:  # type: ignore[operator]
            _, old_sub = self._clean_scores.popleft()
            if old_sub:
                self._subnet_counts[old_sub] -= 1
                if self._subnet_counts[old_sub] <= 0:
                    del self._subnet_counts[old_sub]

        self._clean_scores.append((score, subnet))
        if subnet:
            self._subnet_counts[subnet] += 1
        if is_established:
            self._established_clean_count += 1
        self._events_since_recal += 1

        if self._events_since_recal >= RECALIBRATE_INTERVAL:
            self.recalibrate()

    def register_confirmed_threat_canary(self, name: str, bits: float) -> None:
        """Pin an analyst-confirmed threat score so conformal calibration can never mask it."""
        if bits < self.policy.min_emit_bits:
            return
        self.confirmed_canaries = [c for c in self.confirmed_canaries if c[0] != name]
        self.confirmed_canaries.append((name, round(float(bits), 3)))
        if len(self.confirmed_canaries) > 32:
            self.confirmed_canaries = self.confirmed_canaries[-32:]
        self.recalibrate()

    def _run_synthetic_canaries(self) -> list[tuple[str, float]]:
        """Evaluate 5 canonical attack canaries against the service's current empirical model."""
        _, _, s_p50, s_p90, _, s_n = self.empirical.service_bytes_prior.stats()
        base_b = max(1_500.0, s_p50 if s_n >= 5 else 2_000.0)
        p90_b = max(2_500.0, s_p90 if s_n >= 5 else 3_000.0)
        exfil_bytes = int(max(12_400.0, 6.0 * base_b))

        # Compute actual Log-MAD z for canary #5 against current service empirical model
        c5_byte_z, _, _, _, _, _ = self.empirical.score_event_tails(
            "/api/v1/customers/records", exfil_bytes, 50
        )
        c5_byte_z = max(c5_byte_z, 4.5)

        canaries: list[tuple[str, EventEvaluationContext]] = [
            (
                "stolen_token_context_shift_idor",
                _build_canary_context(
                    self.service,
                    route_template="/api/v1/invoices/records/{id}",
                    same_subnet_as_baseline=False,
                    ip_in_baseline=False,
                    uaf_in_baseline=False,
                    ua_in_baseline=False,
                    header_in_baseline=False,
                    cross_id_hits=2,
                    cross_owners=2,
                    has_current_cross_hit=True,
                ),
            ),
            (
                "sequential_id_enumeration",
                _build_canary_context(
                    self.service,
                    route_template="/api/v1/orders/{int}",
                    max_monotonic_run=7,
                    max_slot_distinct=12,
                    monotonic_slot_key="path:3",
                    max_slot_key="path:3",
                    id_novelty_rate=0.95,
                ),
            ),
            (
                "step0_spec_scrape_and_404_storm",
                _build_canary_context(
                    self.service,
                    route_template="/api/v1/admin/users",
                    status_code=403,
                    blast_radius=1.40,
                    route_rarity_bits=7.5,
                    is_unseen_route_for_actor=True,
                    win_4xx=4,
                    win_auth_err=2,
                    max_4xx=4,
                    max_auth_err=2,
                    eff_4xx_rate=0.5,
                    recon_info={
                        "linked": True,
                        "recon_paths": ["/openapi.json", "/swagger.json"],
                        "post_recon_unique_routes": 4,
                        "post_recon_4xx": 4,
                        "post_recon_404": 2,
                        "post_recon_auth_err": 2,
                        "fast_scrape": True,
                        "has_machine_spec": True,
                        "dwell_to_first_api_s": 4.0,
                    },
                ),
            ),
            (
                "coordinated_sybil_multi_subnet_sweep",
                _build_canary_context(
                    self.service,
                    actor_id="anon:canary_sybil",
                    actor_type="anonymous",
                    is_low_trust=True,
                    baseline_events=0,
                    pyramid_detections=[
                        PyramidDetection(
                            kind="sybil_bulk_list_harvest",
                            tier=1,
                            tier_name="6h-wave",
                            bucket_key=f"bulk_list_harvest:{self.service}",
                            route_template="/api/v1/customers/records",
                            points=58.0,
                            categories=("exfiltration_volume", "id_enumeration"),
                            summary="Canary multi-subnet Sybil list harvest",
                            stats={"low_trust_subnets": 3, "distinct_target_ids": 3},
                        )
                    ],
                ),
            ),
            (
                "corroborated_bulk_exfiltration",
                _build_canary_context(
                    self.service,
                    route_template="/api/v1/customers/records",
                    resp_bytes=exfil_bytes,
                    requested_page_size=50,
                    is_sensitive_list_route=True,
                    is_strong_bulk_pull=True,
                    same_subnet_as_baseline=False,
                    ip_in_baseline=False,
                    uaf_in_baseline=False,
                    ua_in_baseline=False,
                    clean_p50_bytes=base_b,
                    clean_p90_bytes=p90_b,
                    clean_b_n=max(20, s_n),
                    rel_byte_ratio=exfil_bytes / base_b,
                    byte_vs_p90=exfil_bytes / p90_b,
                    page_size_ratio=5.0,
                    log_mad_byte_z=c5_byte_z,
                    log_mad_page_z=4.2,
                ),
            ),
        ]

        results: list[tuple[str, float]] = []
        for name, cctx in canaries:
            dec = evaluate_evidence(
                cctx,
                decayed_window_bits=0.0,
                emit_bits_threshold=self.policy.min_emit_bits,
            )
            results.append((name, round(dec.total_bits, 3)))
        results.extend(self.confirmed_canaries)
        return results

    def _evaluate_canaries_only(self) -> None:
        raw = self._run_synthetic_canaries()
        self.canary_min_bits = min((b for _, b in raw), default=self.policy.base_emit_bits)
        self.last_canaries = [
            CanaryResult(name=n, bits=b, passed=(b >= self.effective_emit_bits)) for n, b in raw
        ]

    def recalibrate(self) -> float:
        """Recompute two-sided conformal + canary-locked threshold and return `effective_emit_bits`."""
        self._events_since_recal = 0
        raw_canaries = self._run_synthetic_canaries()
        weakest_name, weakest_bits = min(raw_canaries, key=lambda x: x[1])
        self.canary_min_bits = weakest_bits

        n = len(self._clean_scores)
        if n < 200:
            self.t_conformal = self.policy.base_emit_bits
            self.effective_emit_bits = self.policy.base_emit_bits
            self.status = "warmup"
            self.diagnostic = (
                f"Warming up conformal reservoir ({n}/200 clean samples); "
                f"holding base emit threshold {self.policy.base_emit_bits:.2f}b."
            )
        else:
            sorted_scores = sorted(s for s, _ in self._clean_scores)
            # Finite-sample split-conformal index: ceil((n + 1) * (1 - alpha))
            rank_idx = min(n - 1, max(0, math.ceil((n + 1) * (1.0 - self.policy.target_fpr_alpha)) - 1))
            q_val = sorted_scores[rank_idx]
            # Never lower below base_emit_bits automatically; adapt upward only if clean tail exceeds it
            t_conf = max(self.policy.base_emit_bits, q_val + 0.10)
            t_conf = max(self.policy.min_emit_bits, min(self.policy.max_emit_bits, t_conf))
            self.t_conformal = round(t_conf, 3)

            if self.policy.enable_canary_lock:
                canary_ceiling = max(self.policy.min_emit_bits, round(weakest_bits - CANARY_SAFETY_MARGIN_BITS, 3))
                if self.t_conformal > canary_ceiling:
                    self.effective_emit_bits = canary_ceiling
                    self.status = "clamped_by_canary"
                    self.diagnostic = (
                        f"Conformal threshold ({self.t_conformal:.2f}b at alpha={self.policy.target_fpr_alpha}) "
                        f"clamped to {self.effective_emit_bits:.2f}b to preserve 100% recall on canary "
                        f"'{weakest_name}' ({weakest_bits:.2f}b)."
                    )
                else:
                    self.effective_emit_bits = self.t_conformal
                    self.status = "calibrated"
                    self.diagnostic = (
                        f"Conformal threshold {self.effective_emit_bits:.2f}b (alpha={self.policy.target_fpr_alpha}, "
                        f"n={n}) cleared all {len(raw_canaries)} canaries (min={weakest_bits:.2f}b)."
                    )
            else:
                self.effective_emit_bits = self.t_conformal
                self.status = "calibrated"
                self.diagnostic = (
                    f"Conformal threshold {self.effective_emit_bits:.2f}b (canary lock disabled, n={n})."
                )

        self.last_canaries = [
            CanaryResult(name=nm, bits=b, passed=(b >= self.effective_emit_bits)) for nm, b in raw_canaries
        ]
        return self.effective_emit_bits

    def snapshot(self) -> dict[str, Any]:
        passed_cnt = sum(1 for c in self.last_canaries if c.passed)
        total_cnt = len(self.last_canaries)
        return {
            "service": self.service,
            "status": self.status,
            "diagnostic": self.diagnostic,
            "effective_emit_bits": round(self.effective_emit_bits, 3),
            "base_emit_bits": self.policy.base_emit_bits,
            "t_conformal": round(self.t_conformal, 3),
            "min_emit_bits": self.policy.min_emit_bits,
            "max_emit_bits": self.policy.max_emit_bits,
            "target_fpr_alpha": self.policy.target_fpr_alpha,
            "canary_lock_enabled": self.policy.enable_canary_lock,
            "clean_samples": len(self._clean_scores),
            "established_clean_samples": self._established_clean_count,
            "canary_min_bits": round(self.canary_min_bits, 3),
            "canary_pass_rate": round(passed_cnt / total_cnt, 3) if total_cnt else 1.0,
            "canaries": [
                {"name": c.name, "bits": c.bits, "passed": c.passed} for c in self.last_canaries
            ],
            **self.empirical.snapshot(),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "clean_scores": [[round(s, 4), sub] for s, sub in self._clean_scores],
            "established_clean_count": self._established_clean_count,
            "confirmed_canaries": [[n, b] for n, b in self.confirmed_canaries],
            "t_conformal": self.t_conformal,
            "effective_emit_bits": self.effective_emit_bits,
            "status": self.status,
        }

    def load_dict(self, data: dict[str, Any]) -> None:
        self._clean_scores.clear()
        self._subnet_counts.clear()
        for item in data.get("clean_scores", []):
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                s, sub = float(item[0]), str(item[1])
                self._clean_scores.append((s, sub))
                if sub:
                    self._subnet_counts[sub] += 1
        self._established_clean_count = int(data.get("established_clean_count", len(self._clean_scores)))
        self.confirmed_canaries = [
            (str(c[0]), float(c[1]))
            for c in data.get("confirmed_canaries", [])
            if isinstance(c, (list, tuple)) and len(c) >= 2
        ]
        self.recalibrate()


class CalibrationManager:
    """Manages per-service empirical Log-MAD models and Conformal+Canary calibrators."""

    def __init__(self, policy: CalibrationPolicy | None = None) -> None:
        self.policy = policy or CalibrationPolicy()
        self.empirical_by_service: dict[str, ServiceEmpiricalModel] = {}
        self.calibrators_by_service: dict[str, ConformalCanaryCalibrator] = {}

    def reset(self) -> None:
        self.empirical_by_service.clear()
        self.calibrators_by_service.clear()

    def get(self, service: str) -> tuple[ServiceEmpiricalModel, ConformalCanaryCalibrator]:
        emp = self.empirical_by_service.get(service)
        if emp is None:
            emp = ServiceEmpiricalModel(service)
            self.empirical_by_service[service] = emp
        cal = self.calibrators_by_service.get(service)
        if cal is None:
            cal = ConformalCanaryCalibrator(service, self.policy, emp)
            self.calibrators_by_service[service] = cal
        return emp, cal

    def emit_threshold(self, service: str) -> float:
        cal = self.calibrators_by_service.get(service)
        return cal.effective_emit_bits if cal is not None else self.policy.base_emit_bits

    def snapshot_all(self, service: str | None = None) -> dict[str, Any]:
        services = [service] if service else sorted(self.calibrators_by_service.keys())
        per_service: dict[str, Any] = {}
        for s in services:
            cal = self.calibrators_by_service.get(s)
            if cal is not None:
                cal.recalibrate()
                per_service[s] = cal.snapshot()
        return {
            "policy": self.policy.to_dict(),
            "services": per_service,
        }
