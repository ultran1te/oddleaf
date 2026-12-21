"""Unified Calibrated Log-Odds / Evidence-Bits Combiner for Oddleaf v0.5.0.

Replaces overlapping binary rule thresholds and bespoke soft-evidence patches with one
additive information-theoretic framework in bits: `bits = log2(P(E | attack) / P(E | benign))`.

Core calibrated constants (8 total):
  - EMIT_BITS_THRESHOLD      = 6.5  (>= 6.5 bits emits an alert; ~90:1 odds ratio)
  - BASELINE_COMMIT_BITS_CAP = 4.0  (never commit to clean baseline/regimes at >= 4.0b)
  - WINDOW_BITS_CAP          = 6.0  (decaying soft window memory cap)
  - RISK_SCALE_BITS          = 7.5  (monotonic mapping risk = 100 * (1 - 2^(-bits / 7.5)))
  - SEVERITY_BANDS           = (6.5 low, 8.5 medium, 11.0 high, 14.0 critical)
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from oddleaf_engine.inverted_pyramid import PyramidDetection
from oddleaf_engine.schemas import AlertCategory, AlertSeverity, RecommendedHookAction, TelemetryEvent

EMIT_BITS_THRESHOLD: float = 6.5
BASELINE_COMMIT_BITS_CAP: float = 4.0
WINDOW_BITS_CAP: float = 6.0
RISK_SCALE_BITS: float = 7.5

SEVERITY_RANK: dict[AlertSeverity, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True, slots=True)
class EvidenceTerm:
    """One calibrated additive log-odds contribution from a single detection channel."""

    channel: str
    category: AlertCategory
    bits: float
    note: str


@dataclass(slots=True)
class EventEvaluationContext:
    """Pure read-only feature snapshot passed into the v0.5.0 evidence-bits evaluator."""

    event: TelemetryEvent
    now_ms: int
    subnet: str
    ua_family: str
    blast_radius: float
    route_is_high_sensitivity: bool
    is_recon: bool
    is_provision_event: bool
    is_sensitive_list_route: bool
    is_trusted_ip: bool
    is_staff_cohort: bool
    is_veteran: bool
    is_low_trust: bool
    freshly_provisioned: bool
    provisioned_had_registration: bool
    provisioned_inherited_4xx: int
    probation_weight: float
    in_clean_onboarding_cohort: bool
    is_spa_parallel_mount: bool
    baseline_events: int
    baseline_mean_bytes: float
    baseline_median_iat: float | None
    baseline_4xx_rate: float
    baseline_id_ratio: float
    is_unseen_route_for_actor: bool
    same_subnet_as_baseline: bool
    n_baseline_subnets: int
    n_baseline_ips: int
    ip_in_baseline: bool
    n_baseline_ua_families: int
    uaf_in_baseline: bool
    ua_in_baseline: bool
    n_baseline_headers: int
    header_in_baseline: bool
    n_baseline_tls: int
    tls_in_baseline: bool
    distinct_recent_subnets: int
    route_rarity_bits: float
    veteran_adopted_tx: bool
    eff_markov_surp: float
    rolling_markov_surp: float
    markov_obs: int
    self_dist: float
    self_regime_z: float
    peer_dist: float
    has_mature_cluster: bool
    has_bursty_clean_regime: bool
    seq_model_ready: bool
    seq_obs: int
    seq_rolling_surp: float
    seq_zscore: float
    seq_mean: float
    clean_p50_bytes: float
    clean_p90_bytes: float
    clean_b_n: int
    clean_p50_page: float | None
    clean_p90_page: float | None
    clean_p_n: int
    rel_byte_ratio: float
    byte_vs_p90: float
    page_size_ratio: float
    win_len: int
    win_4xx: int
    win_auth_err: int
    eff_4xx_rate: float
    max_4xx: int
    max_auth_err: int
    win_resp_bytes: int
    large_resp_count: int
    large_resp_bytes_sum: int
    recent_10s_count: int
    recent_60s_count: int
    recent_median_iat: float | None
    max_slot_distinct: int
    max_slot_key: str | None
    id_novelty_rate: float
    max_monotonic_run: int
    monotonic_slot_key: str | None
    cross_id_hits: int
    cross_owners: int
    has_current_cross_hit: bool
    zero_detail_reads_in_window: bool
    non_onboarding_sensitive_routes: int
    elevated_bulk_routes_in_window: int
    sensitive_list_bytes_all: int
    is_new_sensitive_route_in_window: bool
    is_strong_bulk_pull: bool
    recon_info: dict[str, object]
    pyramid_detections: list[PyramidDetection] = field(default_factory=list)
    win_5xx: int = 0
    max_5xx: int = 0
    eff_5xx_rate: float = 0.0
    max_err: int = 0
    eff_err_rate: float = 0.0
    log_mad_byte_z: float = 0.0
    log_mad_page_z: float = 0.0
    actor_win_bytes_z: float = 0.0
    actor_win_bytes_n: int = 0
    tenant_org_hash: str = ""
    unusual_bulk_pulls_in_window: int = 0
    unusual_bulk_bytes_in_window: int = 0
    is_current_unusual_bulk: bool = False


@dataclass(slots=True)
class EvidenceDecision:
    """Unified scoring result returned by `evaluate_evidence`."""

    prior_bits: float
    instant_bits: float
    window_bits_after: float
    total_bits: float
    risk_score: float
    severity: AlertSeverity
    emit: bool
    is_benign_for_baseline: bool
    seq_standalone_only: bool
    categories: list[AlertCategory]
    terms: list[EvidenceTerm]
    channel_bits: dict[str, float]
    context_flags: list[str]
    iat_speedup: float


def bits_to_risk_score(total_bits: float) -> float:
    if total_bits <= 0.0:
        return 0.0
    return round(min(100.0, 100.0 * (1.0 - 2.0 ** (-total_bits / RISK_SCALE_BITS))), 2)


def bits_to_severity(total_bits: float) -> AlertSeverity:
    if total_bits >= 14.0:
        return "critical"
    if total_bits >= 11.0:
        return "high"
    if total_bits >= 8.5:
        return "medium"
    return "low"


def recommend_action(
    severity: AlertSeverity, categories: list[AlertCategory], risk_score: float
) -> RecommendedHookAction:
    cats = set(categories)
    if severity == "critical":
        if cats & {"context_shift", "idor_cross_actor", "exfiltration_volume"} or risk_score >= 90.0:
            return "revoke_token"
        return "shadow_sandbox"
    if severity == "high":
        if "context_shift" in cats and not (cats & {"id_enumeration", "idor_cross_actor"}):
            return "step_up_auth"
        if cats & {"idor_cross_actor", "step0_recon_to_api", "exfiltration_volume"}:
            return "shadow_sandbox"
        return "throttle"
    if severity == "medium":
        if cats & {"id_enumeration", "cadence_anomaly", "error_probing"}:
            return "throttle"
        return "step_up_auth"
    return "observe"


def _compute_prior_bits(ctx: EventEvaluationContext) -> float:
    if ctx.is_veteran:
        return -1.0
    if ctx.freshly_provisioned and ctx.probation_weight > 0.0:
        if ctx.baseline_events <= 1:
            base = 2.0 if ctx.provisioned_had_registration else 1.55
        else:
            # Post-onboarding clean activity (baseline_events >= 2): soften probation prior
            # so a single accidental 403 stays below 6.5b while immediate baseline==0..1
            # cold-start probing (Round-1 Zero-Cred) retains the full +2.0b prior.
            base = 1.4 if ctx.provisioned_had_registration else 1.15
        err_carry = min(0.8, ctx.provisioned_inherited_4xx * 0.4)
        return round((base + err_carry) * ctx.probation_weight, 3)
    return 0.0


def _eval_context_channel(ctx: EventEvaluationContext) -> tuple[EvidenceTerm | None, list[str]]:
    ev = ctx.event
    flags: list[str] = []
    if ev.actor_type == "anonymous" or ctx.baseline_events < 10:
        return None, flags

    only_subnet_changed = (
        not ctx.same_subnet_as_baseline
        and (not ev.user_agent or ctx.uaf_in_baseline)
        and (not ev.header_fingerprint or ctx.n_baseline_headers == 0 or ctx.header_in_baseline)
        and (not ev.tls_fingerprint or ctx.n_baseline_tls == 0 or ctx.tls_in_baseline)
    )
    # Same-device VPN / mobile CGNAT roam (same UA family, header, TLS) -> 0 bits unless trusted checks fail
    if only_subnet_changed and (ctx.distinct_recent_subnets <= 8 or ctx.is_trusted_ip):
        return None, flags

    bits = 0.0
    if not ctx.same_subnet_as_baseline and ctx.n_baseline_subnets > 0:
        if ctx.n_baseline_subnets <= 2:
            flags.extend(["new_subnet", "new_ip"])
            bits += 3.3 if ctx.n_baseline_subnets == 1 else 2.4
        elif ctx.n_baseline_subnets <= 4 and ev.actor_type == "api_token":
            flags.extend(["new_subnet", "new_ip"])
            bits += 1.8

    if ev.user_agent and ctx.n_baseline_ua_families > 0 and not ctx.uaf_in_baseline:
        if ctx.n_baseline_ua_families <= 2:
            if ctx.same_subnet_as_baseline:
                flags.append("new_ua_family_same_subnet")
                bits += 1.6
            else:
                flags.append("new_user_agent")
                bits += 3.5 if ctx.n_baseline_ua_families == 1 else 2.8

    if (
        ev.header_fingerprint
        and ctx.n_baseline_headers > 0
        and not ctx.header_in_baseline
        and ctx.n_baseline_headers <= 2
        and not ctx.same_subnet_as_baseline
    ):
        flags.append("new_header_fingerprint")
        bits += 1.4

    if (
        ev.tls_fingerprint
        and ctx.n_baseline_tls > 0
        and not ctx.tls_in_baseline
        and ctx.n_baseline_tls <= 2
        and not ctx.same_subnet_as_baseline
    ):
        flags.append("new_tls_fingerprint")
        bits += 1.4

    bits = min(7.0, bits)
    if bits < 1.5:
        return None, flags
    return (
        EvidenceTerm(
            channel="context",
            category="context_shift",
            bits=round(bits, 3),
            note=f"context shift ({', '.join(flags)})",
        ),
        flags,
    )


def _eval_enum_channel(ctx: EventEvaluationContext) -> EvidenceTerm | None:
    if ctx.max_monotonic_run >= 6:
        bits = min(8.5, 6.8 + (ctx.max_monotonic_run - 6) * 0.65)
        return EvidenceTerm(
            channel="enum",
            category="id_enumeration",
            bits=round(bits, 3),
            note=f"sequential ID run of {ctx.max_monotonic_run} on {ctx.monotonic_slot_key}",
        )
    if (
        ctx.max_slot_distinct >= 15
        and ctx.id_novelty_rate >= 0.70
        and (
            not ctx.is_veteran
            or ctx.cross_id_hits >= 2
            or ctx.win_4xx >= 3
            or ctx.is_unseen_route_for_actor
        )
    ):
        bits = min(8.5, 6.8 + (ctx.max_slot_distinct - 15) * 0.25 + ctx.id_novelty_rate)
        return EvidenceTerm(
            channel="enum",
            category="id_enumeration",
            bits=round(bits, 3),
            note=f"{ctx.max_slot_distinct} distinct IDs ({ctx.id_novelty_rate:.0%} novel) on {ctx.max_slot_key}",
        )
    if (
        ctx.baseline_events >= 15
        and not ctx.is_veteran
        and ctx.max_slot_distinct >= 10
        and ctx.id_novelty_rate >= 0.65
        and (ctx.max_slot_distinct / max(1, ctx.win_len)) >= max(0.55, 2.2 * ctx.baseline_id_ratio)
    ):
        bits = min(7.6, 6.6 + (ctx.max_slot_distinct - 10) * 0.3)
        return EvidenceTerm(
            channel="enum",
            category="id_enumeration",
            bits=round(bits, 3),
            note=f"baseline-anomalous {ctx.max_slot_distinct} novel IDs on {ctx.max_slot_key}",
        )
    if ctx.max_monotonic_run >= 4:
        return EvidenceTerm(
            channel="enum",
            category="id_enumeration",
            bits=2.4,
            note=f"emerging sequential ID run ({ctx.max_monotonic_run}) on {ctx.monotonic_slot_key}",
        )
    return None


def _eval_idor_channel(ctx: EventEvaluationContext, ctx_bits: float) -> EvidenceTerm | None:
    if ctx.cross_id_hits <= 0:
        return None
    # Staff / learned cross-tenant support cohort on clean human-cadence triage -> 0 bits!
    human_cadence = (
        (ctx.recent_median_iat is None or ctx.recent_median_iat >= 5.0)
        and ctx.recent_10s_count < 4
    )
    if (
        ctx.is_staff_cohort
        and ctx_bits == 0.0
        and ctx.win_4xx == 0
        and not (400 <= ctx.event.status_code < 500)
        and ctx.max_monotonic_run < 4
        and human_cadence
        and not ctx.ua_family.startswith(("script:", "scanner:"))
        and not ctx.is_strong_bulk_pull
    ):
        return None

    # 1 accidental foreign ID click -> soft 0.6b (never alerts standalone)
    if ctx.cross_id_hits == 1:
        return EvidenceTerm(
            channel="idor",
            category="idor_cross_actor",
            bits=0.6,
            note="1 private foreign ID access",
        )

    # Freshly provisioned non-staff account hitting >=2 private foreign IDs -> correlates with prior
    if (
        ctx.freshly_provisioned
        and ctx.baseline_events < 25
        and ctx.has_current_cross_hit
        and ctx.cross_id_hits >= 2
        and ctx.cross_owners >= 1
    ):
        bits = min(8.2, 5.2 + (ctx.cross_id_hits - 2) * 1.1 + max(0, ctx.cross_owners - 1) * 0.7)
        return EvidenceTerm(
            channel="idor",
            category="idor_cross_actor",
            bits=round(bits, 3),
            note=(
                f"freshly provisioned account accessed {ctx.cross_id_hits} private IDs "
                f"owned by {ctx.cross_owners} other actor(s)"
            ),
        )

    # Standalone multi-owner IDOR (>=4 across >=2 owners, or >=6 total)
    if (ctx.cross_id_hits >= 4 and ctx.cross_owners >= 2) or ctx.cross_id_hits >= 6:
        bits = min(8.5, 6.9 + max(0, ctx.cross_id_hits - 4) * 0.7 + max(0, ctx.cross_owners - 2) * 0.6)
        return EvidenceTerm(
            channel="idor",
            category="idor_cross_actor",
            bits=round(bits, 3),
            note=f"accessed {ctx.cross_id_hits} IDs owned exclusively by {ctx.cross_owners} other actor(s)",
        )

    # Sub-threshold collaborative 2..3 foreign IDs: quiet standalone, fires when corroborated by L1/recon/enum
    if ctx.cross_id_hits >= 2:
        bits = min(4.2, 2.2 + (ctx.cross_id_hits - 2) * 1.0)
        return EvidenceTerm(
            channel="idor",
            category="idor_cross_actor",
            bits=round(bits, 3),
            note=f"accessed {ctx.cross_id_hits} foreign IDs across {ctx.cross_owners} owner(s)",
        )
    return None


def _eval_payload_channel(ctx: EventEvaluationContext, ctx_bits: float) -> list[EvidenceTerm]:
    ev = ctx.event
    terms: list[EvidenceTerm] = []

    is_programmatic = ev.actor_type == "api_token" and not ctx.ua_family.startswith("browser:")
    clean_prog_bulk = (
        is_programmatic
        and ctx.baseline_events >= 10
        and ctx.same_subnet_as_baseline
        and ctx_bits == 0.0
        and ctx.win_4xx == 0
        and ctx.cross_id_hits <= 1
        and ctx.max_slot_distinct < 10
        and ctx.max_monotonic_run < 6
        and not bool(ctx.recon_info["linked"])
        and (ev.requested_page_size is None or ev.requested_page_size < 35)
        and not (ctx.is_unseen_route_for_actor and ctx.route_is_high_sensitivity)
    )

    # 1. Actor + route Log-MAD window volume exfiltration (no flat 25KB/400KB magic cliffs)
    if ctx.baseline_events >= 10:
        expected_win = max(30_000.0, ctx.baseline_mean_bytes * max(ctx.win_len, 10))
        actor_win_elevated = ctx.actor_win_bytes_n < 6 or ctx.actor_win_bytes_z >= 2.5
        raw_exfil = (
            (
                actor_win_elevated
                and ctx.win_resp_bytes >= max(400_000, 8.0 * expected_win)
                and (ctx.large_resp_count >= 2 or ctx.large_resp_bytes_sum >= 300_000)
            )
            or (ev.resp_bytes >= max(100_000, 10.0 * ctx.baseline_mean_bytes) and ctx.large_resp_count >= 2)
            or (
                ctx.large_resp_count >= 4
                and ctx.large_resp_bytes_sum >= max(150_000, int(12.0 * ctx.baseline_mean_bytes))
                and ev.resp_bytes >= 8_192
                and (ctx.clean_b_n < 5 or ctx.byte_vs_p90 >= 1.9)
            )
        )
        exfil_hit = raw_exfil and not (
            clean_prog_bulk and ev.method == "GET" and ev.resp_bytes < 10_000_000 and ctx.win_resp_bytes < 50_000_000
        )
    else:
        exfil_hit = ctx.win_resp_bytes >= 5_000_000 and ctx.large_resp_count >= 5

    if exfil_hit:
        bits = min(8.0, 6.8 + math.log1p(ctx.win_resp_bytes / 50_000.0) * 0.55)
        terms.append(
            EvidenceTerm(
                channel="payload",
                category="exfiltration_volume",
                bits=round(bits, 3),
                note=f"exfiltration volume {ctx.win_resp_bytes:,}B in window ({ctx.large_resp_count} large responses)",
            )
        )
        return terms

    # 1b. Persistent actor+route-unusual bulk volume (Stage 2C):
    #     NEVER alerts on a single isolated large response (`unusual_bulk_pulls_in_window < 2`),
    #     and excludes clean programmatic batch workers (`clean_prog_bulk`) and actors whose
    #     personal/route baseline already matches large responses.
    if (
        not clean_prog_bulk
        and not ctx.in_clean_onboarding_cohort
        and ctx.is_current_unusual_bulk
        and ctx.unusual_bulk_pulls_in_window >= 2
    ):
        unusual_bytes = max(ev.resp_bytes, ctx.unusual_bulk_bytes_in_window)
        pulls = ctx.unusual_bulk_pulls_in_window
        bits = min(8.0, 7.0 + math.log1p(unusual_bytes / 60_000.0) * 0.55)
        terms.append(
            EvidenceTerm(
                channel="payload",
                category="exfiltration_volume",
                bits=round(bits, 3),
                note=(
                    f"repeated actor+route unusual bulk volume: {pulls} pulls "
                    f"({unusual_bytes:,}B cumulative vs {ctx.baseline_mean_bytes:.0f}B personal mean, "
                    f"{ctx.byte_vs_p90:.1f}x route p90)"
                ),
            )
        )
        sustained_bytes_floor = max(60_000, int(6.0 * ctx.baseline_mean_bytes))
        if unusual_bytes >= sustained_bytes_floor:
            pers_bits = min(
                5.4,
                4.4
                + (pulls - 2) * 0.45
                + min(0.6, math.log1p(unusual_bytes / 100_000.0) * 0.4),
            )
            terms.append(
                EvidenceTerm(
                    channel="volume_persistence",
                    category="exfiltration_volume",
                    bits=round(pers_bits, 3),
                    note=(
                        f"persistent bulk exfiltration across {pulls} unusual responses "
                        f"({unusual_bytes:,}B in window)"
                    ),
                )
            )
        return terms

    # 2. Self-defining continuous Log-MAD empirical tail scoring on sensitive list routes (v0.6.0)
    if not ctx.is_sensitive_list_route or clean_prog_bulk or ctx.in_clean_onboarding_cohort:
        return terms

    psz = ev.requested_page_size or 0
    byte_z = ctx.log_mad_byte_z
    page_z = ctx.log_mad_page_z
    tail_z = max(byte_z, page_z)
    page_excess = math.log2(psz / max(ctx.clean_p90_page or 10.0, 10.0)) if psz > 0 else 0.0
    byte_excess = math.log2(max(1.0, ctx.byte_vs_p90)) if ctx.clean_b_n >= 3 else 0.0

    # (a) Unauthenticated anonymous extreme empirical tail OR corroborated extreme tail:
    #     Established authenticated users with 0 corroboration NEVER enter this branch (capped <=4.2b below!).
    extreme_page_and_byte = (
        (
            (page_z >= 3.2 or (ctx.clean_p_n < 3 and psz >= 50))
            and (byte_z >= 3.0 or (ctx.clean_b_n < 3 and ev.resp_bytes >= 8_192))
            and ev.resp_bytes >= 6_144
        )
        or (
            psz >= 40
            and ((ctx.clean_p_n >= 3 and ctx.page_size_ratio >= 2.5) or (ctx.clean_p_n < 3 and psz >= 50))
            and ((ctx.clean_b_n >= 3 and ctx.rel_byte_ratio >= 3.0) or (ctx.clean_b_n < 3 and ev.resp_bytes >= 8_192))
        )
    )
    low_trust_extreme_warm_route = (
        ctx.baseline_events < 15
        and ctx.clean_b_n >= 5
        and ctx.clean_p_n >= 5
        and psz >= 50
        and (page_z >= 3.5 or ctx.page_size_ratio >= 3.0)
        and (byte_z >= 3.5 or ctx.rel_byte_ratio >= 3.5)
        and ev.resp_bytes >= 12_000
    )
    if extreme_page_and_byte and (
        ev.actor_type == "anonymous" or ctx_bits >= 2.5 or low_trust_extreme_warm_route
    ):
        bits = min(8.0, 6.8 + max(0.0, tail_z - 3.0) * 0.25 + max(0.0, byte_excess) * 0.35)
        terms.append(
            EvidenceTerm(
                channel="payload",
                category="exfiltration_volume",
                bits=round(bits, 3),
                note=(
                    f"bulk-limit list harvest on {ev.route_template} "
                    f"(page={ev.requested_page_size}, {ev.resp_bytes:,}B, "
                    f"z_b={byte_z:.1f}, z_p={page_z:.1f})"
                ),
            )
        )
        if ctx.elevated_bulk_routes_in_window >= 2:
            terms.append(
                EvidenceTerm(
                    channel="payload_breadth",
                    category="id_enumeration",
                    bits=3.2,
                    note=f"horizontal bulk list sweep across {ctx.elevated_bulk_routes_in_window} collections",
                )
            )
        return terms

    # (b) Strong multi-collection horizontal bulk sweep (>=2 sensitive collections, low-trust or shifted)
    if (
        ctx.is_strong_bulk_pull
        and ctx.elevated_bulk_routes_in_window >= 2
        and (ctx.is_low_trust or ctx_bits >= 2.5)
    ):
        bits = min(7.6, 6.6 + max(0.0, max(byte_excess, tail_z - 3.0)) * 0.35)
        terms.append(
            EvidenceTerm(
                channel="payload",
                category="exfiltration_volume",
                bits=round(bits, 3),
                note=(
                    f"horizontal zero-ID list harvest across {ctx.elevated_bulk_routes_in_window} "
                    f"collections ({ctx.sensitive_list_bytes_all:,}B, z_b={byte_z:.1f})"
                ),
            )
        )
        terms.append(
            EvidenceTerm(
                channel="payload_breadth",
                category="id_enumeration",
                bits=3.0,
                note=f"multi-collection bulk sweep ({ctx.elevated_bulk_routes_in_window} routes)",
            )
        )
        return terms

    # (c) Continuous Log-MAD standalone pagination / byte tail (STRICTLY capped <= 4.2b standalone!):
    #     Established benign users clicking perPage=50 (or power users at perPage=25) from their
    #     normal device/IP stay safely below emit_bits (0 FP), while immediately crossing threshold
    #     when corroborated by context shift, foreign IDOR, 403 error probing, or Step-0 recon!
    moderate_log_mad_tail = (
        (
            ctx.clean_b_n >= 5
            and (byte_z >= 2.4 or (ctx.clean_b_n >= 8 and ctx.byte_vs_p90 >= 1.9))
            and ev.resp_bytes >= 6_144
            and (
                psz == 0
                or page_z >= 2.0
                or (ctx.clean_p_n >= 8 and psz >= max(20, int(1.8 * (ctx.clean_p90_page or 10.0))))
            )
        )
        or (extreme_page_and_byte and not (ev.actor_type == "anonymous" or ctx_bits >= 2.5))
    )
    if moderate_log_mad_tail:
        # Power-user / moderate expansion capped <= 3.0b; large single-request perPage=50 capped <= 4.2b
        cap = 4.2 if (extreme_page_and_byte or tail_z >= 3.8) else 3.0
        bits = min(
            cap,
            1.8
            + max(0.0, tail_z - 2.2) * 0.55
            + max(0.0, byte_excess) * 0.45
            + max(0.0, page_excess) * 0.30,
        )
        if not ctx.is_low_trust and ctx_bits == 0.0 and bits > 4.2:
            bits = 4.2
        terms.append(
            EvidenceTerm(
                channel="payload",
                category="exfiltration_volume",
                bits=round(bits, 3),
                note=(
                    f"list payload tail on {ev.route_template} "
                    f"(page={ev.requested_page_size}, {ev.resp_bytes:,}B, "
                    f"z_b={byte_z:.1f}, z_p={page_z:.1f})"
                ),
            )
        )
        return terms

    # (d) Sequential fresh-signup horizontal crawl across >=3 non-onboarding collections with 0 detail reads
    #     (excludes <1.5s parallel SPA browser dashboard mounts so S1 stays 0% FP!)
    if (
        ctx.freshly_provisioned
        and ctx.baseline_events < 25
        and ctx.zero_detail_reads_in_window
        and ctx.is_new_sensitive_route_in_window
        and not ctx.is_spa_parallel_mount
        and ctx.non_onboarding_sensitive_routes >= 3
    ):
        terms.append(
            EvidenceTerm(
                channel="payload",
                category="exfiltration_volume",
                bits=3.0,
                note=(
                    f"freshly provisioned sequential list-only sweep across "
                    f"{ctx.non_onboarding_sensitive_routes} sensitive collections ({ctx.sensitive_list_bytes_all:,}B)"
                ),
            )
        )
        terms.append(
            EvidenceTerm(
                channel="payload_breadth",
                category="id_enumeration",
                bits=2.2,
                note=f"0-detail horizontal list crawl across {ctx.non_onboarding_sensitive_routes} routes",
            )
        )
    return terms


def _eval_error_channel(ctx: EventEvaluationContext) -> EvidenceTerm | None:
    ev = ctx.event
    sustained_5xx = ctx.max_5xx >= 3 and ctx.eff_5xx_rate >= 0.20
    sustained_combined = ctx.max_err >= 8 and ctx.eff_err_rate >= 0.45
    sustained_err = (
        (ctx.max_auth_err >= 5 and ctx.eff_4xx_rate >= 0.35)
        or (ctx.max_4xx >= 8 and ctx.eff_4xx_rate >= 0.45)
        or sustained_5xx
        or sustained_combined
        or (
            ctx.baseline_events >= 15
            and ctx.baseline_4xx_rate < 0.08
            and ctx.max_4xx >= 6
            and ctx.eff_4xx_rate >= 0.40
        )
    )
    if sustained_err:
        bits = min(7.5, 6.6 + ctx.win_4xx * 0.12 + ctx.win_auth_err * 0.18 + ctx.win_5xx * 0.25)
        if ctx.win_5xx > 0:
            note = (
                f"{ctx.win_4xx} 4xx / {ctx.win_5xx} 5xx errors "
                f"({max(ctx.eff_4xx_rate, ctx.eff_err_rate):.0%} recent rate, {ctx.win_auth_err} auth errors)"
            )
        else:
            note = f"{ctx.win_4xx} 4xx errors ({ctx.eff_4xx_rate:.0%} recent rate, {ctx.win_auth_err} auth errors)"
        return EvidenceTerm(
            channel="error",
            category="error_probing",
            bits=round(bits, 3),
            note=note,
        )

    # Single rare 401/403 authz rejection (capped <= 4.3b standalone so established users
    # AND cleanly onboarded new users hitting 1 accidental 403 stay below 6.5b, while immediate
    # baseline==0 cold-start 403 probing + 2nd 403 fires immediately!)
    is_rare_auth = ev.status_code in (401, 403) and (
        (ctx.route_rarity_bits >= 4.5 and ctx.clean_b_n == 0)
        or ctx.is_unseen_route_for_actor
    )
    if is_rare_auth:
        bits = min(4.3, 2.6 + max(0.0, ctx.route_rarity_bits - 4.0) * 0.40)
        if ctx.win_auth_err >= 2:
            bits = min(7.0, bits + 2.4)
        return EvidenceTerm(
            channel="error",
            category="error_probing",
            bits=round(bits, 3),
            note=f"rare {ev.status_code} authz rejection on {ev.route_template} (rarity {ctx.route_rarity_bits:.1f}b)",
        )

    if ev.status_code == 404 and ctx.route_rarity_bits >= 5.0:
        return EvidenceTerm(
            channel="error",
            category="error_probing",
            bits=0.5,
            note=f"single 404 on {ev.route_template}",
        )
    return None


def _eval_recon_channel(ctx: EventEvaluationContext, ctx_bits: float) -> EvidenceTerm | None:
    ri = ctx.recon_info
    if not bool(ri["linked"]) or ctx.is_recon:
        return None
    post_unique = int(ri["post_recon_unique_routes"])  # type: ignore[arg-type]
    post_4xx = int(ri["post_recon_4xx"])  # type: ignore[arg-type]
    post_404 = int(ri.get("post_recon_404", 0))  # type: ignore[arg-type]
    post_auth_err = int(ri.get("post_recon_auth_err", 0))  # type: ignore[arg-type]
    fast_scrape = bool(ri["fast_scrape"])
    has_spec = bool(ri["has_machine_spec"])
    dwell_s = ri.get("dwell_to_first_api_s")
    immediate = dwell_s is not None and float(dwell_s) <= 12.0  # type: ignore[arg-type]

    adversarial = (
        post_auth_err >= 1
        or ctx.event.status_code in (401, 403)
        or post_404 >= 3
        or post_4xx >= 4
        or ctx.cross_id_hits >= 2
        or ctx.max_slot_distinct >= 6
        or ctx.max_monotonic_run >= 4
        or (ctx.blast_radius >= 1.75 and (ctx.is_unseen_route_for_actor or ctx.is_low_trust))
        or (
            ctx.blast_radius >= 1.40
            and (
                ctx.event.status_code in (401, 403, 404)
                or fast_scrape
                or (has_spec and immediate and (ctx.is_low_trust or ctx.is_unseen_route_for_actor))
            )
        )
        or (
            fast_scrape
            and post_unique >= 2
            and (
                ctx.event.status_code >= 400
                or ctx.route_rarity_bits >= 5.5
                or ctx.cross_id_hits >= 1
                or ctx.blast_radius >= 1.25
                or ctx_bits >= 2.5
            )
        )
        or (has_spec and immediate and ctx_bits >= 2.5 and post_unique >= 1)
    )
    if not adversarial:
        return None
    bits = min(
        7.8,
        6.6 + (0.6 if fast_scrape else 0.0) + min(0.8, post_unique * 0.2) + min(0.8, post_4xx * 0.2),
    )
    paths_str = ", ".join(ri["recon_paths"][:3])  # type: ignore[index]
    kin = "fast-scrape " if fast_scrape else ""
    return EvidenceTerm(
        channel="recon",
        category="step0_recon_to_api",
        bits=round(bits, 3),
        note=f"adversarial API probing ({post_unique} routes, {post_4xx} 4xx) linked to {kin}Step-0 recon ({paths_str})",
    )


def _eval_workflow_and_drift_channels(ctx: EventEvaluationContext) -> list[EvidenceTerm]:
    terms: list[EvidenceTerm] = []

    # 1. Markov transition surprisal (onboarding-conditioned & veteran-deploy-discounted)
    if not ctx.veteran_adopted_tx and not ctx.in_clean_onboarding_cohort and not ctx.is_recon:
        if ctx.baseline_events >= 15 and ctx.markov_obs >= 3:
            high_rarity = ctx.route_rarity_bits >= 5.2 or ctx.is_unseen_route_for_actor
            catastrophic = (
                ctx.blast_radius >= 1.75
                and ctx.eff_markov_surp >= 3.6
                and ctx.is_unseen_route_for_actor
                and (ctx.route_rarity_bits >= 5.0 or ctx.blast_radius >= 1.80)
            )
            standalone_markov = (
                ctx.rolling_markov_surp >= 4.9
                and high_rarity
                and (ctx.blast_radius >= 1.22 or ctx.route_rarity_bits >= 6.5)
            )
            if catastrophic or standalone_markov:
                bits = min(7.4, 6.6 + max(0.0, max(ctx.eff_markov_surp, ctx.rolling_markov_surp) - 3.6) * 0.5)
                terms.append(
                    EvidenceTerm(
                        channel="workflow",
                        category="workflow_transition_anomaly",
                        bits=round(bits, 3),
                        note=(
                            f"unusual workflow transition to {ctx.event.route_template} "
                            f"(Markov {ctx.eff_markov_surp:.2f}, rarity {ctx.route_rarity_bits:.1f}b)"
                        ),
                    )
                )
            elif (
                ctx.event.status_code not in (401, 403)
                and (ctx.rolling_markov_surp >= 3.8 or (ctx.eff_markov_surp >= 3.8 and ctx.is_unseen_route_for_actor))
            ):
                bits = min(3.8, 1.8 + max(0.0, ctx.eff_markov_surp - 3.5) * 0.6)
                terms.append(
                    EvidenceTerm(
                        channel="workflow",
                        category="workflow_transition_anomaly",
                        bits=round(bits, 3),
                        note=f"surprising transition to {ctx.event.route_template} (Markov {ctx.eff_markov_surp:.2f})",
                    )
                )
        elif (
            ctx.baseline_events == 0
            and ctx.event.status_code in (401, 403)
            and ctx.route_rarity_bits >= 5.5
        ):
            # Immediate cold-start authz probe before ANY legitimate workspace activity (Round-1 Zero-Cred)
            terms.append(
                EvidenceTerm(
                    channel="workflow",
                    category="workflow_transition_anomaly",
                    bits=1.8,
                    note=f"immediate cold-start authz probe on rare route {ctx.event.route_template} (rarity {ctx.route_rarity_bits:.1f}b)",
                )
            )

    # 2. Multi-modal clean regime vector drift (strictly suppressed standalone for staff triage!)
    if ctx.baseline_events >= 25 and ctx.win_len >= 8 and ctx.self_dist >= 0.88 and ctx.self_regime_z >= 2.75:
        if not ctx.has_mature_cluster or ctx.peer_dist >= 1.55:
            bits = min(7.4, 6.6 + max(0.0, ctx.self_regime_z - 2.75) * 0.5)
            terms.append(
                EvidenceTerm(
                    channel="drift",
                    category="vector_drift",
                    bits=round(bits, 3),
                    note=f"behavioral drift (regime_d={ctx.self_dist:.2f}, z={ctx.self_regime_z:.2f}, peer={ctx.peer_dist:.2f})",
                )
            )
    elif ctx.baseline_events >= 20 and ctx.win_len >= 6 and ctx.self_dist >= 0.65 and ctx.self_regime_z >= 1.95:
        bits = min(3.4, 1.8 + max(0.0, ctx.self_regime_z - 1.95) * 0.8)
        terms.append(
            EvidenceTerm(
                channel="drift",
                category="vector_drift",
                bits=round(bits, 3),
                note=f"moderate regime drift (regime_d={ctx.self_dist:.2f}, z={ctx.self_regime_z:.2f})",
            )
        )
    return terms


def _eval_cadence_channel(ctx: EventEvaluationContext, has_other_signal: bool) -> tuple[EvidenceTerm | None, float]:
    iat_speedup = 1.0
    if (
        ctx.baseline_events < 15
        or ctx.win_len < 8
        or ctx.baseline_median_iat is None
        or ctx.recent_median_iat is None
    ):
        return None, iat_speedup
    if ctx.has_bursty_clean_regime and not has_other_signal:
        return None, iat_speedup
    iat_speedup = ctx.baseline_median_iat / max(ctx.recent_median_iat, 0.01)
    hit = (
        ctx.baseline_median_iat >= 1.5
        and iat_speedup >= 6.0
        and ctx.recent_median_iat < 0.35
        and ctx.recent_10s_count >= 8
    ) or (ctx.recent_60s_count >= 120 and ctx.baseline_median_iat >= 2.0)
    if not hit:
        return None, iat_speedup
    bits = min(7.5, 6.6 + min(0.9, math.log1p(iat_speedup) * 0.25))
    return (
        EvidenceTerm(
            channel="cadence",
            category="cadence_anomaly",
            bits=round(bits, 3),
            note=(
                f"cadence surge ({ctx.recent_median_iat:.2f}s vs {ctx.baseline_median_iat:.2f}s baseline, "
                f"{ctx.recent_10s_count} reqs/10s)"
            ),
        ),
        iat_speedup,
    )


def _eval_sequence_channel(
    ctx: EventEvaluationContext, has_corroboration: bool
) -> tuple[EvidenceTerm | None, bool]:
    if not ctx.seq_model_ready or ctx.veteran_adopted_tx:
        return None, False
    if (
        has_corroboration
        and ctx.win_len >= 4
        and ctx.seq_obs >= 4
        and ctx.seq_zscore >= 3.0
        and ctx.seq_rolling_surp >= ctx.seq_mean + 2.8
    ):
        bits = min(4.5, 2.2 + (ctx.seq_zscore - 3.0) * 0.65)
        return (
            EvidenceTerm(
                channel="sequence",
                category="sequence_surprisal",
                bits=round(bits, 3),
                note=f"Layer-3 sequence surprisal {ctx.seq_rolling_surp:.2f} (z={ctx.seq_zscore:.1f})",
            ),
            False,
        )
    # Standalone Layer-3: high z-bar (>= 5.6) and strictly capped at `low` severity!
    if (
        not has_corroboration
        and ctx.baseline_events >= 20
        and ctx.win_len >= 5
        and ctx.seq_obs >= 5
        and ctx.seq_zscore >= 5.6
        and ctx.seq_rolling_surp >= ctx.seq_mean + 5.2
    ):
        return (
            EvidenceTerm(
                channel="sequence",
                category="sequence_surprisal",
                bits=6.6,
                note=f"sustained Layer-3 sequence surprisal {ctx.seq_rolling_surp:.2f} (z={ctx.seq_zscore:.1f})",
            ),
            True,
        )
    return None, False


def _eval_pyramid_channel(ctx: EventEvaluationContext) -> list[EvidenceTerm]:
    """Score Inverted Pyramid campaign detections with strict single-count deduplication.

    Each PyramidDetection contributes ONE evidence score (`channel="pyramid"`) into
    `evidence_bits`. Any secondary categories are emitted strictly as 0.0-bit annotations
    (`channel="pyramid_secondary"`) so one campaign never double-counts its own bits.
    """
    terms: list[EvidenceTerm] = []
    for pdet in ctx.pyramid_detections:
        bits = min(8.5, 6.8 + max(0.0, (pdet.points - 45.0) / 18.0))
        primary_cat: AlertCategory = pdet.categories[0]  # type: ignore[assignment]
        terms.append(
            EvidenceTerm(
                channel="pyramid",
                category=primary_cat,
                bits=round(bits, 3),
                note=pdet.summary,
            )
        )
        for extra_cat in pdet.categories[1:]:
            extra_typed: AlertCategory = extra_cat  # type: ignore[assignment]
            terms.append(
                EvidenceTerm(
                    channel="pyramid_secondary",
                    category=extra_typed,
                    bits=0.0,
                    note=pdet.summary,
                )
            )
    return terms


def evaluate_evidence(
    ctx: EventEvaluationContext,
    *,
    decayed_window_bits: float,
    decayed_channel_bits: dict[str, float] | None = None,
    emit_bits_threshold: float = EMIT_BITS_THRESHOLD,
) -> EvidenceDecision:
    """Combine all 9 independent evidence channels + prior into one calibrated decision."""
    prior_bits = _compute_prior_bits(ctx)
    terms: list[EvidenceTerm] = []

    ctx_term, context_flags = _eval_context_channel(ctx)
    ctx_bits = ctx_term.bits if ctx_term is not None else 0.0
    if ctx_term is not None:
        terms.append(ctx_term)

    enum_term = _eval_enum_channel(ctx)
    if enum_term is not None:
        terms.append(enum_term)

    idor_term = _eval_idor_channel(ctx, ctx_bits)
    if idor_term is not None:
        terms.append(idor_term)

    terms.extend(_eval_payload_channel(ctx, ctx_bits))

    err_term = _eval_error_channel(ctx)
    if err_term is not None:
        terms.append(err_term)

    recon_term = _eval_recon_channel(ctx, ctx_bits)
    if recon_term is not None:
        terms.append(recon_term)

    terms.extend(_eval_workflow_and_drift_channels(ctx))

    cadence_term, iat_speedup = _eval_cadence_channel(ctx, has_other_signal=bool(terms))
    if cadence_term is not None:
        terms.append(cadence_term)

    terms.extend(_eval_pyramid_channel(ctx))

    # Avoid double-counting a single accidental 401/403 OR a single established standalone
    # pagination/payload tail as corroboration for Layer-3 `sequence_surprisal`
    non_single_self_terms = [
        t
        for t in terms
        if not (
            (
                t.channel == "error"
                and ctx.event.status_code in (401, 403)
                and ctx.win_4xx <= 1
                and ctx.win_5xx == 0
            )
            or (
                t.channel == "payload"
                and t.bits <= 4.2
                and ctx_bits == 0.0
                and ctx.cross_id_hits == 0
                and ctx.win_4xx == 0
                and not ctx.pyramid_detections
            )
        )
    ]
    has_corrob = bool(non_single_self_terms) or ctx.win_4xx >= 3 or ctx.win_5xx >= 2
    seq_term, seq_standalone = _eval_sequence_channel(ctx, has_corroboration=has_corrob)
    if seq_term is not None:
        terms.append(seq_term)

    # Deduplicate per channel (keep strongest term per channel to prevent double-counting)
    by_channel: dict[str, EvidenceTerm] = {}
    for t in terms:
        prev = by_channel.get(t.channel)
        if prev is None or t.bits > prev.bits:
            by_channel[t.channel] = t

    instant_bits = sum(t.bits for t in by_channel.values())

    # Cross-channel window memory (v0.5.0): only carry decayed bits from *OTHER* channels
    # so a single sub-threshold channel (e.g. power user repeating perPage=25 or 2-ID read)
    # NEVER self-amplifies over emit_bits_threshold just by repeating itself!
    ch_mem = dict(decayed_channel_bits) if decayed_channel_bits else {}
    other_channels_win = sum(
        v for ch, v in ch_mem.items() if ch not in by_channel and v >= 0.25
    )
    other_channels_win = min(WINDOW_BITS_CAP, other_channels_win)

    if seq_standalone:
        window_bits_after = min(WINDOW_BITS_CAP, decayed_window_bits + 0.15 * instant_bits)
    elif instant_bits >= 1.5:
        for ch, term in by_channel.items():
            if term.bits >= 1.5:
                ch_mem[ch] = min(3.5, max(ch_mem.get(ch, 0.0), 0.65 * term.bits))
        window_bits_after = min(WINDOW_BITS_CAP, sum(ch_mem.values()))
    else:
        window_bits_after = decayed_window_bits

    blast_scale = 0.85 + 0.15 * ctx.blast_radius
    if seq_standalone:
        total_bits = min(7.0, instant_bits)
    else:
        active_win = other_channels_win if instant_bits >= 1.5 else 0.0
        raw_total = max(0.0, prior_bits + instant_bits + active_win)
        total_bits = raw_total * blast_scale if instant_bits > 0.0 else max(0.0, prior_bits)

    risk_score = bits_to_risk_score(total_bits)
    if seq_standalone:
        risk_score = min(45.0, risk_score)
        severity: AlertSeverity = "low"
    else:
        severity = bits_to_severity(total_bits)

    cat_bits: dict[AlertCategory, float] = {}
    for t in by_channel.values():
        if t.bits >= 1.5:
            cat_bits[t.category] = max(cat_bits.get(t.category, 0.0), t.bits)

    emit = bool(cat_bits) and total_bits >= emit_bits_threshold and instant_bits >= 1.5
    categories = [
        cat for cat, _ in sorted(cat_bits.items(), key=lambda kv: kv[1], reverse=True)
    ]
    # Preserve secondary categories from emitted pyramid detections as 0-bit annotations
    if emit and ctx.pyramid_detections:
        seen_cats = set(categories)
        for pdet in ctx.pyramid_detections:
            for extra_cat in pdet.categories[1:]:
                extra_typed: AlertCategory = extra_cat  # type: ignore[assignment]
                if extra_typed not in seen_cats:
                    categories.append(extra_typed)
                    seen_cats.add(extra_typed)

    # Anti-Poisoning Invariant: never commit flagged or >=4.0-bit events to clean baselines!
    is_benign_for_baseline = (not emit) and (total_bits < BASELINE_COMMIT_BITS_CAP)

    channel_bits = {ch: round(t.bits, 3) for ch, t in sorted(by_channel.items()) if t.bits > 0.0}
    if decayed_channel_bits is not None:
        decayed_channel_bits.clear()
        decayed_channel_bits.update({k: round(v, 3) for k, v in ch_mem.items() if v >= 0.05})
    return EvidenceDecision(
        prior_bits=round(prior_bits, 3),
        instant_bits=round(instant_bits, 3),
        window_bits_after=round(window_bits_after, 3),
        total_bits=round(total_bits, 3),
        risk_score=risk_score,
        severity=severity,
        emit=emit,
        is_benign_for_baseline=is_benign_for_baseline,
        seq_standalone_only=seq_standalone,
        categories=categories,
        terms=list(by_channel.values()),
        channel_bits=channel_bits,
        context_flags=context_flags,
        iat_speedup=iat_speedup,
    )
