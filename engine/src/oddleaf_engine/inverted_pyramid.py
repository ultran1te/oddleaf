"""Inverted Behavior Map & Multi-Resolution Cascading CUSUM Pyramid (v0.4.0).

Flips traditional identity-first monitoring (identity -> behaviors) into a behavior-centric
inverted index (rare_behavior / target_collection -> {identities, subnets, target_ids, fingerprints})
operating across cascading time horizons with strict bounded-memory Top-K pruning:

- Tier 0 (Minutes, 5m): High-resolution intake; captures mild anomalies, fast eviction.
- Tier 1 (Hours, 6h): Verification / probation buffer; holds borderline patterns with extended TTL.
- Tier 2 (Days, 7d): Campaign memory; strictly pruned to highest-surprisal rare behaviors & sweeps.
- Tier 3 (Long-Term Structural Prior): Global information-theoretic rarity I(b) = -log2 P(b).

Catches coordinated Sybil / multi-IP botnets (e.g. 60 IPs each taking 2-3 foreign records) and
multi-day rotating-IP slow drips that stay completely invisible to per-actor 5-minute windows.
"""

from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field


def ip_subnet24(ip: str) -> str:
    """Return /24 IPv4 prefix (or /48-like IPv6 prefix) for Sybil-resistant subnet counting."""
    if not ip:
        return "unknown"
    if "." in ip:
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:3]) + "::/48"
    return ip


@dataclass
class PyramidHit:
    """One compact behavioral observation stored inside a cascading pyramid bucket."""

    timestamp_ms: int
    actor_id: str
    subnet: str
    target_id: str
    target_owner: str
    header_fp: str
    ua_family: str
    surprisal_bits: float
    is_low_trust: bool
    is_adversarial: bool = False


@dataclass
class InvertedBucket:
    """Aggregated state for one inverted behavior key inside a specific time tier."""

    key: str
    kind: str  # "foreign_sweep" | "rare_route" | "distributed_drip" | "bulk_list_harvest" | "fresh_signup_sweep"
    service: str
    route_template: str
    tier: int  # 0=5m, 1=6h, 2=7d
    hits: deque[PyramidHit] = field(default_factory=lambda: deque(maxlen=512))
    cusum: float = 0.0
    last_updated_ms: int = 0
    promoted: bool = False
    last_alert_ms: int = 0

    def prune(self, now_ms: int, ttl_ms: int) -> None:
        cutoff = now_ms - ttl_ms
        while self.hits and self.hits[0].timestamp_ms < cutoff:
            self.hits.popleft()
        # Gently decay CUSUM proportional to elapsed time since last hit
        if self.last_updated_ms > 0 and now_ms > self.last_updated_ms:
            elapsed_s = (now_ms - self.last_updated_ms) / 1000.0
            half_life_s = max(60.0, (ttl_ms / 1000.0) * 0.35)
            self.cusum *= 0.5 ** (elapsed_s / half_life_s)
        if not self.hits:
            self.cusum = 0.0
            self.promoted = False

    def summary_stats(self, now_ms: int | None = None) -> dict[str, object]:
        actors: set[str] = set()
        low_trust_actors: set[str] = set()
        subnets: set[str] = set()
        low_trust_subnets: set[str] = set()
        recent_6h_lt_subnets: set[str] = set()
        target_ids: set[str] = set()
        target_owners: set[str] = set()
        header_counts: Counter[str] = Counter()
        ua_counts: Counter[str] = Counter()
        adversarial_hits = 0
        recent_cutoff = (now_ms - 6 * 3600 * 1000) if now_ms is not None else 0

        for h in self.hits:
            actors.add(h.actor_id)
            subnets.add(h.subnet)
            if h.is_low_trust:
                low_trust_actors.add(h.actor_id)
                low_trust_subnets.add(h.subnet)
                if now_ms is None or h.timestamp_ms >= recent_cutoff:
                    recent_6h_lt_subnets.add(h.subnet)
            if h.is_adversarial:
                adversarial_hits += 1
            if h.target_id:
                target_ids.add(h.target_id)
            if h.target_owner:
                target_owners.add(h.target_owner)
            if h.header_fp:
                header_counts[h.header_fp] += 1
            if h.ua_family:
                ua_counts[h.ua_family] += 1

        total_hits = len(self.hits)
        top_header_fp, top_header_cnt = header_counts.most_common(1)[0] if header_counts else ("", 0)
        top_ua_fam, top_ua_cnt = ua_counts.most_common(1)[0] if ua_counts else ("", 0)
        top_header_share = top_header_cnt / total_hits if total_hits > 0 else 0.0
        top_ua_share = top_ua_cnt / total_hits if total_hits > 0 else 0.0
        cohesion = max(top_header_share, top_ua_share)
        unique_target_ratio = len(target_ids) / total_hits if total_hits > 0 else 0.0
        return {
            "total_hits": total_hits,
            "distinct_actors": len(actors),
            "low_trust_actors": len(low_trust_actors),
            "distinct_subnets": len(subnets),
            "low_trust_subnets": len(low_trust_subnets),
            "recent_6h_low_trust_subnets": len(recent_6h_lt_subnets),
            "distinct_target_ids": len(target_ids),
            "distinct_target_owners": len(target_owners),
            "unique_target_ratio": round(unique_target_ratio, 3),
            "fingerprint_cohesion": round(cohesion, 3),
            "dominant_header_share": round(top_header_share, 3),
            "dominant_header_fp": top_header_fp,
            "dominant_ua_share": round(top_ua_share, 3),
            "dominant_ua_family": top_ua_fam,
            "adversarial_hits": adversarial_hits,
            "cusum": round(self.cusum, 2),
        }


@dataclass(slots=True)
class PyramidDetection:
    """Structured signal returned when an inverted pyramid tier fires."""

    kind: str  # "sybil_foreign_sweep" | "distributed_actor_drip" | "rare_route_campaign" | "sybil_bulk_list_harvest" | "sybil_fresh_signup_sweep"
    tier: int
    tier_name: str
    bucket_key: str
    route_template: str
    points: float
    categories: tuple[str, ...]
    summary: str
    stats: dict[str, object]


TIER_NAMES: tuple[str, ...] = ("5m-realtime", "6h-probation", "7d-campaign")
TIER_TTLS_MS: tuple[int, ...] = (
    5 * 60 * 1000,         # Tier 0: 5 minutes
    6 * 3600 * 1000,       # Tier 1: 6 hours (verification / probation)
    7 * 86400 * 1000,      # Tier 2: 7 days (multi-day campaign)
)
TIER_MAX_BUCKETS: tuple[int, ...] = (512, 256, 128)


class ServiceInvertedPyramid:
    """Per-service Inverted Behavior Map with 3 cascading time tiers + long-term rarity prior."""

    def __init__(self, service: str) -> None:
        self.service = service
        # 3 tiers: 0=5m, 1=6h probation, 2=7d campaign
        self.tiers: tuple[dict[str, InvertedBucket], dict[str, InvertedBucket], dict[str, InvertedBucket]] = (
            {},
            {},
            {},
        )
        # Tier 3 (Long-Term Structural Prior): clean historical volume per route
        self.route_clean_counts: Counter[str] = Counter()
        self.total_clean_events: int = 0
        self._prune_counter: int = 0
        self.promotions_to_t1: int = 0
        self.promotions_to_t2: int = 0
        self.campaigns_detected: int = 0

    def route_surprisal_bits(self, route_template: str) -> float:
        """Information-theoretic self-information I(r) = -log2 P_clean(r) in bits."""
        vocab = max(16, len(self.route_clean_counts) + 1)
        count = self.route_clean_counts.get(route_template, 0)
        p = (count + 1.0) / (self.total_clean_events + vocab)
        return max(0.0, -math.log2(max(1e-9, p)))

    def record_clean_prior(self, route_template: str) -> None:
        """Update long-term structural rarity prior strictly on clean non-anomalous traffic."""
        self.route_clean_counts[route_template] += 1
        self.total_clean_events += 1

    def _get_or_create_bucket(
        self, tier: int, key: str, kind: str, route_template: str, now_ms: int
    ) -> InvertedBucket:
        tmap = self.tiers[tier]
        bucket = tmap.get(key)
        if bucket is None:
            if len(tmap) >= TIER_MAX_BUCKETS[tier]:
                self._evict_weakest(tier, now_ms)
            bucket = InvertedBucket(
                key=key,
                kind=kind,
                service=self.service,
                route_template=route_template,
                tier=tier,
                last_updated_ms=now_ms,
            )
            tmap[key] = bucket
        return bucket

    def _evict_weakest(self, tier: int, now_ms: int) -> None:
        """Space-saving bounded-memory pruning: expire stale buckets, then drop lowest CUSUM."""
        tmap = self.tiers[tier]
        ttl = TIER_TTLS_MS[tier]
        stale = [k for k, b in tmap.items() if (now_ms - b.last_updated_ms) > ttl]
        for k in stale:
            del tmap[k]
        if len(tmap) < TIER_MAX_BUCKETS[tier]:
            return
        # Drop lowest priority bucket (lowest cusum, then oldest)
        weakest_key = min(tmap.keys(), key=lambda k: (tmap[k].cusum, tmap[k].last_updated_ms))
        del tmap[weakest_key]

    def _append_hit(
        self,
        tier: int,
        key: str,
        kind: str,
        route_template: str,
        hit: PyramidHit,
        cusum_inc: float,
    ) -> InvertedBucket:
        b = self._get_or_create_bucket(tier, key, kind, route_template, hit.timestamp_ms)
        b.prune(hit.timestamp_ms, TIER_TTLS_MS[tier])
        b.hits.append(hit)
        b.cusum = min(200.0, b.cusum + cusum_inc)
        b.last_updated_ms = hit.timestamp_ms
        return b

    def observe(
        self,
        *,
        now_ms: int,
        actor_id: str,
        actor_type: str,
        client_ip: str,
        header_fp: str,
        ua_family: str,
        route_template: str,
        cross_hits: tuple[tuple[tuple[str, str, str], str], ...],
        is_low_trust: bool,
        is_unseen_route_for_actor: bool,
        has_context_shift: bool,
        blast_radius: float,
        is_4xx: bool,
        distinct_actor_subnets_recent: int,
        is_elevated_list_pull: bool = False,
        requested_page_size: int | None = None,
        rel_byte_ratio: float = 0.0,
        is_freshly_provisioned: bool = False,
        is_sensitive_list_route: bool = False,
        zero_detail_reads_in_window: bool = False,
        is_provision_event: bool = False,
        in_clean_onboarding_cohort: bool = False,
        is_known_onboarding_header: bool = False,
        has_adversarial_corroboration: bool = False,
        same_subnet_as_baseline: bool = True,
        is_clean_staff_triage: bool = False,
    ) -> list[PyramidDetection]:
        """Observe one event in the inverted pyramid and return any triggered campaign detections."""
        detections: list[PyramidDetection] = []
        subnet = ip_subnet24(client_ip)
        surp_bits = self.route_surprisal_bits(route_template)

        # Periodic housekeeping every 2048 calls to keep memory tight
        self._prune_counter += 1
        if self._prune_counter >= 2048:
            self._prune_counter = 0
            for t in (0, 1, 2):
                tmap = self.tiers[t]
                ttl = TIER_TTLS_MS[t]
                for k in [k for k, b in tmap.items() if (now_ms - b.last_updated_ms) > ttl]:
                    del tmap[k]

        # ------------------------------------------------------------------
        # Track 1: Inverted Foreign-ID Collection Sweep (Sybil / Botnet catcher!)
        # Keyed by (route_template, slot) -> aggregates across ALL low-trust IPs/actors!
        # Clean human-cadence verified staff triage is excluded from attacker sweep buckets;
        # any context-shifted, scripted, fast, or 4xx staff misuse still feeds Track 1.
        # ------------------------------------------------------------------
        if cross_hits and (is_low_trust or has_context_shift) and not is_clean_staff_triage:
            for (rt, slot, val_hash), owner_id in cross_hits:
                bkey = f"foreign_sweep:{rt}[{slot}]"
                hit = PyramidHit(
                    timestamp_ms=now_ms,
                    actor_id=actor_id,
                    subnet=subnet,
                    target_id=val_hash,
                    target_owner=owner_id,
                    header_fp=header_fp,
                    ua_family=ua_family,
                    surprisal_bits=max(surp_bits, 4.0),
                    is_low_trust=is_low_trust,
                )
                inc = 3.5 + min(4.0, surp_bits * 0.4) + (2.0 if has_context_shift else 0.0)
                b0 = self._append_hit(0, bkey, "foreign_sweep", rt, hit, inc)

                # Promote Tier 0 -> Tier 1 (6h probation) whenever foreign sweep shows >=2 hits or high rarity
                if len(b0.hits) >= 2 or surp_bits >= 5.0 or is_low_trust:
                    if not b0.promoted:
                        b0.promoted = True
                        self.promotions_to_t1 += 1
                    b1 = self._append_hit(1, bkey, "foreign_sweep", rt, hit, inc * 0.85)
                    st1 = b1.summary_stats(now_ms)

                    # Promote Tier 1 -> Tier 2 (7d campaign) when multi-subnet or multi-owner foreign pattern forms
                    if (
                        int(st1["low_trust_subnets"]) >= 2  # type: ignore[arg-type]
                        or int(st1["distinct_target_ids"]) >= 4  # type: ignore[arg-type]
                    ):
                        if not b1.promoted:
                            b1.promoted = True
                            self.promotions_to_t2 += 1
                        b2 = self._append_hit(2, bkey, "foreign_sweep", rt, hit, inc * 0.70)
                        st2 = b2.summary_stats(now_ms)
                        det = self._evaluate_foreign_sweep(b2, st2, now_ms, hit)
                        if det is not None:
                            detections.append(det)
                            break  # one detection per event is plenty
                    else:
                        det = self._evaluate_foreign_sweep(b1, st1, now_ms, hit)
                        if det is not None:
                            detections.append(det)
                            break

        # ------------------------------------------------------------------
        # Track 2: Slow-Drip Distributed Single-Actor Campaign (e.g. 60-IP rotating drip over days)
        # Keyed by actor_id in Tier 1 (6h) / Tier 2 (7d) when an authenticated actor shows
        # foreign ID hits, multi-subnet hopping, OR repeated off-baseline elevated bulk pulls!
        # ------------------------------------------------------------------
        off_baseline_bulk_drip = (
            not same_subnet_as_baseline and is_elevated_list_pull
        )
        if actor_type != "anonymous" and (
            (cross_hits and not is_clean_staff_triage)
            or off_baseline_bulk_drip
            or (has_context_shift and (is_unseen_route_for_actor or distinct_actor_subnets_recent >= 3))
        ):
            dkey = f"distributed_drip:{actor_id}"
            t_id = (
                cross_hits[0][0][2]
                if cross_hits
                else (f"bulk:{route_template}:{now_ms}" if off_baseline_bulk_drip else f"{route_template}:{subnet}")
            )
            t_own = cross_hits[0][1] if cross_hits else ""
            hit = PyramidHit(
                timestamp_ms=now_ms,
                actor_id=actor_id,
                subnet=subnet,
                target_id=t_id,
                target_owner=t_own,
                header_fp=header_fp,
                ua_family=ua_family,
                surprisal_bits=max(surp_bits, 3.0),
                is_low_trust=is_low_trust,
                is_adversarial=bool(cross_hits or has_context_shift or off_baseline_bulk_drip),
            )
            inc = (
                (4.5 if cross_hits else (5.0 if off_baseline_bulk_drip else 2.5))
                + (2.5 if has_context_shift else 0.0)
            )
            b1 = self._append_hit(1, dkey, "distributed_drip", route_template, hit, inc)
            b2 = self._append_hit(2, dkey, "distributed_drip", route_template, hit, inc * 0.85)
            st2 = b2.summary_stats()
            det = self._evaluate_distributed_drip(b2, st2, now_ms)
            if det is not None:
                detections.append(det)

        # ------------------------------------------------------------------
        # Track 3: Rare / High-Sensitivity Endpoint Convergence (e.g. /admin/taxes/2014)
        # Never fires on normal 2xx signup/auth provisioning routes (v0.5.0 viral-surge safe).
        # ------------------------------------------------------------------
        if (
            self.total_clean_events >= 200
            and not (is_provision_event and not is_4xx)
            and (surp_bits >= 8.0 or (blast_radius >= 1.40 and is_4xx))
            and (is_low_trust or is_4xx or has_context_shift)
        ):
            rkey = f"rare_route:{route_template}"
            hit = PyramidHit(
                timestamp_ms=now_ms,
                actor_id=actor_id,
                subnet=subnet,
                target_id=f"{actor_id}:{now_ms}",
                target_owner="",
                header_fp=header_fp,
                ua_family=ua_family,
                surprisal_bits=surp_bits,
                is_low_trust=is_low_trust,
                is_adversarial=(is_4xx or has_context_shift),
            )
            inc = min(10.0, surp_bits * 0.65) + (2.0 if is_4xx else 0.0)
            b0 = self._append_hit(0, rkey, "rare_route", route_template, hit, inc)
            if len(b0.hits) >= 3 or surp_bits >= 9.0:
                b1 = self._append_hit(1, rkey, "rare_route", route_template, hit, inc * 0.8)
                st1 = b1.summary_stats()
                det = self._evaluate_rare_route_campaign(b1, st1, now_ms, surp_bits, hit)
                if det is not None:
                    detections.append(det)

        # ------------------------------------------------------------------
        # Track 4: Coordinated Zero-ID Bulk List-Harvest Sweep (v0.3.0, INC-002)
        # Keyed by service -> aggregates elevated sensitive list pulls across low-trust or
        # context-shifted /24 subnets even with ZERO {id} path params and ZERO 4xx errors!
        # ------------------------------------------------------------------
        if is_elevated_list_pull and (is_low_trust or has_context_shift):
            lkey = f"bulk_list_harvest:{self.service}"
            lhit = PyramidHit(
                timestamp_ms=now_ms,
                actor_id=actor_id,
                subnet=subnet,
                target_id=route_template,
                target_owner="",
                header_fp=header_fp,
                ua_family=ua_family,
                surprisal_bits=max(surp_bits, 4.0),
                is_low_trust=(is_low_trust or has_context_shift),
                is_adversarial=has_adversarial_corroboration,
            )
            linc = (
                5.0
                + min(4.0, max(0.0, rel_byte_ratio) * 0.6)
                + (3.0 if (requested_page_size or 0) >= 40 else 0.0)
                + (2.0 if has_context_shift else 0.0)
            )
            lb0 = self._append_hit(0, lkey, "bulk_list_harvest", route_template, lhit, linc)
            if len(lb0.hits) >= 2 or is_low_trust or has_context_shift:
                if not lb0.promoted:
                    lb0.promoted = True
                    self.promotions_to_t1 += 1
                lb1 = self._append_hit(1, lkey, "bulk_list_harvest", route_template, lhit, linc * 0.85)
                lst1 = lb1.summary_stats(now_ms)
                ldet = self._evaluate_bulk_list_harvest(lb1, lst1, now_ms, lhit)
                if not lb1.promoted and (
                    int(lst1["low_trust_subnets"]) >= 2  # type: ignore[arg-type]
                    or int(lst1["distinct_target_ids"]) >= 2  # type: ignore[arg-type]
                    or is_low_trust
                ):
                    lb1.promoted = True
                    self.promotions_to_t2 += 1
                lb2 = self._append_hit(
                    2, lkey, "bulk_list_harvest", route_template, lhit, linc * 0.70
                )
                if ldet is None:
                    lst2 = lb2.summary_stats(now_ms)
                    ldet = self._evaluate_bulk_list_harvest(lb2, lst2, now_ms, lhit)
                if ldet is not None:
                    detections.append(ldet)

        # ------------------------------------------------------------------
        # Track 5: Coordinated Fresh-Signup List-Only Sweep (v0.5.0 Precision-Gated)
        # Tracks fresh-signup list sweeps; even during a viral launch or SPA onboarding surge,
        # detects cohesive Sybil cells sharing an unknown header across >= 3 /24 subnets while
        # producing 0% FP on diverse organic browsers or known onboarding SPA headers!
        # ------------------------------------------------------------------
        track5_eligible = (
            is_freshly_provisioned
            and is_sensitive_list_route
            and zero_detail_reads_in_window
            and (
                not in_clean_onboarding_cohort
                or has_adversarial_corroboration
                or (bool(header_fp) and not is_known_onboarding_header)
            )
        )
        if track5_eligible:
            fkey = f"fresh_signup_sweep:{self.service}"
            fhit = PyramidHit(
                timestamp_ms=now_ms,
                actor_id=actor_id,
                subnet=subnet,
                target_id=route_template,
                target_owner="",
                header_fp=header_fp,
                ua_family=ua_family,
                surprisal_bits=max(surp_bits, 4.0),
                is_low_trust=True,
                is_adversarial=has_adversarial_corroboration,
            )
            finc = (
                6.0
                + (2.5 if is_elevated_list_pull else 0.0)
                + (2.0 if has_adversarial_corroboration else 0.0)
                + min(3.0, max(0.0, rel_byte_ratio - 1.0) * 1.5)
            )
            fb0 = self._append_hit(0, fkey, "fresh_signup_sweep", route_template, fhit, finc)
            if len(fb0.hits) >= 2:
                if not fb0.promoted:
                    fb0.promoted = True
                    self.promotions_to_t1 += 1
                    for prev_hit in list(fb0.hits)[:-1]:
                        self._append_hit(
                            1,
                            fkey,
                            "fresh_signup_sweep",
                            prev_hit.target_id,
                            prev_hit,
                            6.0 * 0.90,
                        )
                fb1 = self._append_hit(1, fkey, "fresh_signup_sweep", route_template, fhit, finc * 0.90)
                fst1 = fb1.summary_stats(now_ms)
                fdet = self._evaluate_fresh_signup_sweep(fb1, fst1, now_ms, fhit)
                if fdet is not None:
                    detections.append(fdet)

        return detections

    def _evaluate_foreign_sweep(
        self,
        bucket: InvertedBucket,
        st: dict[str, object],
        now_ms: int,
        trigger_hit: PyramidHit | None = None,
    ) -> PyramidDetection | None:
        lt_actors = int(st["low_trust_actors"])  # type: ignore[arg-type]
        lt_subnets = int(st["low_trust_subnets"])  # type: ignore[arg-type]
        recent_6h_lt_subnets = int(st.get("recent_6h_low_trust_subnets", lt_subnets))  # type: ignore[arg-type]
        target_ids = int(st["distinct_target_ids"])  # type: ignore[arg-type]
        target_owners = int(st["distinct_target_owners"])  # type: ignore[arg-type]
        cohesion = float(st["fingerprint_cohesion"])  # type: ignore[arg-type]
        unique_target_ratio = float(st.get("unique_target_ratio", 1.0))  # type: ignore[arg-type]
        cusum = float(st["cusum"])  # type: ignore[arg-type]

        # Guard 1: Distinguish genuine target-enumeration sweeps (mostly new foreign IDs)
        # from collaborative shared objects accessed repeatedly by diverse users over 7 days.
        if unique_target_ratio < 0.55:
            return None

        # Guard 2: Active-campaign attribution — do not blame an unrelated benign user days after
        # a finished campaign unless the campaign is actively pulsing in the last 6h OR this hit
        # matches the campaign's dominant header/UA fingerprint.
        if trigger_hit is not None:
            dom_hdr = str(st.get("dominant_header_fp", ""))
            dom_hdr_share = float(st.get("dominant_header_share", 0.0))  # type: ignore[arg-type]
            dom_ua = str(st.get("dominant_ua_family", ""))
            actor_hits_in_bucket = sum(1 for h in bucket.hits if h.actor_id == trigger_hit.actor_id)
            matches_dom_hdr = dom_hdr != "" and trigger_hit.header_fp == dom_hdr and dom_hdr_share >= 0.40
            if recent_6h_lt_subnets < 3:
                matches_dom = (
                    (dom_hdr != "" and trigger_hit.header_fp == dom_hdr and cohesion >= 0.45)
                    or (dom_ua != "" and trigger_hit.ua_family == dom_ua and cohesion >= 0.55)
                )
                if not matches_dom:
                    return None
            # Active-participant guard: avoid pinning a multi-IP botnet alert on a single
            # 1-hit unrelated caller whose header fingerprint diverges from the cohesive campaign.
            if actor_hits_in_bucket < 2 and dom_hdr != "" and dom_hdr_share >= 0.40 and not matches_dom_hdr:
                return None

        # Sybil / Distributed Botnet signature:
        # >= 4 distinct low-trust subnets/actors collectively sweeping >= 8 foreign IDs
        # across >= 3 victim owners (or >= 3 subnets with strong fingerprint cohesion >= 0.65 & >= 6 IDs)
        strong_sybil = (
            lt_subnets >= 4
            and lt_actors >= 4
            and target_ids >= 8
            and target_owners >= 3
            and cusum >= 22.0
            and (cohesion >= 0.45 or (lt_subnets >= 6 and unique_target_ratio >= 0.70 and recent_6h_lt_subnets >= 4))
        )
        cohesive_sybil = (
            lt_subnets >= 3
            and lt_actors >= 3
            and target_ids >= 6
            and target_owners >= 2
            and cohesion >= 0.65
            and cusum >= 18.0
        )
        if not (strong_sybil or cohesive_sybil):
            return None

        self.campaigns_detected += 1
        bucket.last_alert_ms = now_ms
        pts = min(
            78.0,
            48.0 + min(18.0, lt_subnets * 2.2) + min(12.0, target_ids * 0.6),
        )
        return PyramidDetection(
            kind="sybil_foreign_sweep",
            tier=bucket.tier,
            tier_name=TIER_NAMES[bucket.tier],
            bucket_key=bucket.key,
            route_template=bucket.route_template,
            points=pts,
            categories=("idor_cross_actor", "id_enumeration"),
            summary=(
                f"Coordinated multi-IP foreign sweep on {bucket.route_template} "
                f"({lt_subnets} low-trust subnets, {target_ids} foreign IDs across {target_owners} owners, "
                f"cohesion={cohesion:.0%}, tier={TIER_NAMES[bucket.tier]})"
            ),
            stats=st,
        )

    def _evaluate_distributed_drip(
        self, bucket: InvertedBucket, st: dict[str, object], now_ms: int
    ) -> PyramidDetection | None:
        subnets = int(st["distinct_subnets"])  # type: ignore[arg-type]
        target_ids = int(st["distinct_target_ids"])  # type: ignore[arg-type]
        target_owners = int(st["distinct_target_owners"])  # type: ignore[arg-type]
        cusum = float(st["cusum"])  # type: ignore[arg-type]

        # Single authenticated actor hopping across >= 4 distinct /24 subnets over hours/days
        # while touching foreign IDs, >= 7 subnets with high CUSUM, or >= 3 off-baseline bulk pulls
        bulk_hits = sum(1 for h in bucket.hits if h.target_id.startswith("bulk:"))
        drip_idor = subnets >= 4 and target_ids >= 4 and target_owners >= 2 and cusum >= 20.0
        drip_proxy_hop = subnets >= 7 and target_ids >= 5 and cusum >= 26.0
        drip_off_baseline_bulk = bulk_hits >= 3 and cusum >= 7.5
        if not (drip_idor or drip_proxy_hop or drip_off_baseline_bulk):
            return None

        self.campaigns_detected += 1
        bucket.last_alert_ms = now_ms
        pts = min(74.0, 46.0 + min(16.0, subnets * 2.0) + min(12.0, target_ids * 1.2))
        if drip_off_baseline_bulk and target_owners == 0:
            cats: tuple[str, ...] = ("context_shift", "exfiltration_volume")
        elif target_owners >= 1:
            cats = ("context_shift", "idor_cross_actor")
        else:
            cats = ("context_shift", "id_enumeration")
        return PyramidDetection(
            kind="distributed_actor_drip",
            tier=bucket.tier,
            tier_name=TIER_NAMES[bucket.tier],
            bucket_key=bucket.key,
            route_template=bucket.route_template,
            points=pts,
            categories=cats,
            summary=(
                f"Distributed multi-IP slow drip across {subnets} distinct /24 subnets "
                f"({target_ids} target IDs across {target_owners} owners in {TIER_NAMES[bucket.tier]})"
            ),
            stats=st,
        )

    def _evaluate_bulk_list_harvest(
        self,
        bucket: InvertedBucket,
        st: dict[str, object],
        now_ms: int,
        trigger_hit: PyramidHit | None = None,
    ) -> PyramidDetection | None:
        """Evaluate Track 4 coordinated multi-IP bulk list-harvest campaign (v0.5.0).

        Requires >= 2 distinct low-trust/shifted /24 subnets + fingerprint cohesion (>= 0.60)
        OR strong >= 3-route bulk sweep, plus active-participant attribution guard.
        """
        lt_subnets = int(st["low_trust_subnets"])  # type: ignore[arg-type]
        recent_6h_lt_subnets = int(st.get("recent_6h_low_trust_subnets", lt_subnets))  # type: ignore[arg-type]
        distinct_routes = int(st["distinct_target_ids"])  # type: ignore[arg-type]
        total_hits = int(st["total_hits"])  # type: ignore[arg-type]
        dom_hdr = str(st.get("dominant_header_fp", ""))
        dom_hdr_share = float(st.get("dominant_header_share", 0.0))  # type: ignore[arg-type]
        dom_ua = str(st.get("dominant_ua_family", ""))
        dom_ua_share = float(st.get("dominant_ua_share", 0.0))  # type: ignore[arg-type]
        cusum = float(st["cusum"])  # type: ignore[arg-type]

        if bucket.tier == 2:
            if lt_subnets < 3:
                return None
        elif lt_subnets < 2 or recent_6h_lt_subnets < 2:
            return None

        dom_hdr_subnets: set[str] = set()
        dom_ua_subnets: set[str] = set()
        same_hdr_subnets: set[str] = set()
        same_hdr_routes: set[str] = set()
        same_hdr_hits = 0
        for h in bucket.hits:
            if dom_hdr and h.header_fp == dom_hdr:
                dom_hdr_subnets.add(h.subnet)
            if dom_ua and h.ua_family == dom_ua:
                dom_ua_subnets.add(h.subnet)
            if trigger_hit is not None and trigger_hit.header_fp and h.header_fp == trigger_hit.header_fp:
                same_hdr_hits += 1
                same_hdr_subnets.add(h.subnet)
                if h.target_id:
                    same_hdr_routes.add(h.target_id)

        cohesive_hdr_subcell = (
            len(same_hdr_subnets) >= 2 and len(same_hdr_routes) >= 2 and same_hdr_hits >= 3
        )

        if trigger_hit is not None and not cohesive_hdr_subcell:
            actor_hits = sum(1 for h in bucket.hits if h.actor_id == trigger_hit.actor_id)
            matches_dom_hdr = (
                dom_hdr != ""
                and trigger_hit.header_fp == dom_hdr
                and dom_hdr_share >= 0.45
                and len(dom_hdr_subnets) >= 2
            )
            if (
                actor_hits < 2
                and dom_hdr != ""
                and dom_hdr_share >= 0.45
                and len(dom_hdr_subnets) >= 2
                and not matches_dom_hdr
            ):
                return None

        tooling_cohesive = (
            cohesive_hdr_subcell
            or (dom_hdr != "" and dom_hdr_share >= 0.60 and len(dom_hdr_subnets) >= 2)
            or (
                dom_ua.startswith(("script:", "scanner:", "tool:"))
                and dom_ua_share >= 0.60
                and len(dom_ua_subnets) >= 2
            )
        )
        adv_hits = int(st.get("adversarial_hits", 0))  # type: ignore[arg-type]
        multi_route_sweep = distinct_routes >= 3 and total_hits >= 3 and adv_hits >= 3 and cusum >= 16.0
        sustained_cohesive = tooling_cohesive and distinct_routes >= 2 and total_hits >= 3 and cusum >= 16.0
        t2_patient_cell = (
            bucket.tier == 2
            and lt_subnets >= 3
            and total_hits >= 3
            and distinct_routes >= 2
            and cusum >= 12.0
            and (tooling_cohesive or (distinct_routes >= 3 and adv_hits >= 3))
        )
        if not (multi_route_sweep or sustained_cohesive or t2_patient_cell):
            return None

        self.campaigns_detected += 1
        bucket.last_alert_ms = now_ms
        pts = min(
            78.0,
            50.0 + min(16.0, lt_subnets * 4.0) + min(12.0, distinct_routes * 3.0),
        )
        return PyramidDetection(
            kind="sybil_bulk_list_harvest",
            tier=bucket.tier,
            tier_name=TIER_NAMES[bucket.tier],
            bucket_key=bucket.key,
            route_template=bucket.route_template,
            points=pts,
            categories=("exfiltration_volume", "id_enumeration"),
            summary=(
                f"Coordinated multi-IP zero-ID bulk list harvest on {self.service} "
                f"({lt_subnets} low-trust subnets, {distinct_routes} list routes, "
                f"{total_hits} elevated pulls, tier={TIER_NAMES[bucket.tier]})"
            ),
            stats=st,
        )

    def _evaluate_rare_route_campaign(
        self,
        bucket: InvertedBucket,
        st: dict[str, object],
        now_ms: int,
        surp_bits: float,
        trigger_hit: PyramidHit | None = None,
    ) -> PyramidDetection | None:
        """Evaluate Track 3 rare/high-sensitivity endpoint convergence (v0.5.0 Cohesion-Gated).

        Prevents organic viral-surge users with diverse browsers clicking a locked feature link
        from tripping Track 3 by requiring EITHER:
          - Sybil fingerprint/tooling cohesion across >= 3 low-trust subnets (dominant header
            share >= 0.55 across >= 2 subnets, cohesive per-header sub-cell, or script/scanner/tool
            UA share >= 0.55), OR
          - Concentrated probing volume (>= 15 hits from <= 4 low-trust subnets, e.g. single-IP
            or small-cell fuzzer).
        """
        lt_subnets = int(st["low_trust_subnets"])  # type: ignore[arg-type]
        total_hits = int(st["total_hits"])  # type: ignore[arg-type]
        cusum = float(st["cusum"])  # type: ignore[arg-type]
        if total_hits < 8 or cusum < 28.0:
            return None

        dom_hdr = str(st.get("dominant_header_fp", ""))
        dom_hdr_share = float(st.get("dominant_header_share", 0.0))  # type: ignore[arg-type]
        dom_ua = str(st.get("dominant_ua_family", ""))
        dom_ua_share = float(st.get("dominant_ua_share", 0.0))  # type: ignore[arg-type]

        dom_hdr_subnets: set[str] = set()
        same_hdr_subnets: set[str] = set()
        same_hdr_hits = 0
        trigger_subnet_hits = 0
        for h in bucket.hits:
            if dom_hdr and h.header_fp == dom_hdr:
                dom_hdr_subnets.add(h.subnet)
            if trigger_hit is not None:
                if trigger_hit.header_fp and h.header_fp == trigger_hit.header_fp:
                    same_hdr_hits += 1
                    same_hdr_subnets.add(h.subnet)
                if h.subnet == trigger_hit.subnet:
                    trigger_subnet_hits += 1

        adv_hits = int(st.get("adversarial_hits", 0))  # type: ignore[arg-type]
        cohesive_hdr_subcell = len(same_hdr_subnets) >= 3 and same_hdr_hits >= 6
        cohesive_sybil = (
            lt_subnets >= 3
            and (
                cohesive_hdr_subcell
                or (dom_hdr != "" and dom_hdr_share >= 0.55 and len(dom_hdr_subnets) >= 2)
                or (dom_ua.startswith(("script:", "scanner:", "tool:")) and dom_ua_share >= 0.55)
            )
        )
        # Concentrated probing requires actual error/shift-backed probing (never 1 actor making 200 OK calls!)
        concentrated_probe = (
            total_hits >= 15
            and lt_subnets <= 4
            and adv_hits >= 5
            and (trigger_hit is None or (trigger_hit.is_adversarial and trigger_subnet_hits >= 3))
        )

        # Active-participant attribution guard: never blame an unrelated 1-hit browser
        if trigger_hit is not None and cohesive_sybil and not cohesive_hdr_subcell and not concentrated_probe:
            if dom_hdr != "" and dom_hdr_share >= 0.40 and trigger_hit.header_fp != dom_hdr:
                return None

        if not (cohesive_sybil or concentrated_probe):
            return None

        self.campaigns_detected += 1
        bucket.last_alert_ms = now_ms
        return PyramidDetection(
            kind="rare_route_campaign",
            tier=bucket.tier,
            tier_name=TIER_NAMES[bucket.tier],
            bucket_key=bucket.key,
            route_template=bucket.route_template,
            points=min(62.0, 42.0 + cusum * 0.4),
            categories=("error_probing", "workflow_transition_anomaly"),
            summary=(
                f"Coordinated probing on rare route {bucket.route_template} "
                f"(I={surp_bits:.1f} bits, {lt_subnets} low-trust subnets, "
                f"{total_hits} hits, cohesion={dom_hdr_share:.0%} in {TIER_NAMES[bucket.tier]})"
            ),
            stats=st,
        )

    def _evaluate_fresh_signup_sweep(
        self,
        bucket: InvertedBucket,
        st: dict[str, object],
        now_ms: int,
        trigger_hit: PyramidHit | None = None,
    ) -> PyramidDetection | None:
        """Evaluate Track 5 coordinated post-signup sensitive list sweep (v0.5.0 Precision-Gated).

        Prevents organic SPA mount prefetches and viral signup surges (diverse browsers/headers)
        from firing by requiring EITHER:
          - Sybil fingerprint/tooling cohesion (shared header >= 0.65 OR script/scanner UA >= 0.65), OR
          - Out-of-cohort adversarial corroboration (>= 2 adversarial hits across >= 2 subnets).
        """
        lt_subnets = int(st["low_trust_subnets"])  # type: ignore[arg-type]
        lt_actors = int(st["low_trust_actors"])  # type: ignore[arg-type]
        recent_6h_lt_subnets = int(st.get("recent_6h_low_trust_subnets", lt_subnets))  # type: ignore[arg-type]
        distinct_routes = int(st["distinct_target_ids"])  # type: ignore[arg-type]
        total_hits = int(st["total_hits"])  # type: ignore[arg-type]
        adv_hits = int(st.get("adversarial_hits", 0))  # type: ignore[arg-type]
        dom_hdr = str(st.get("dominant_header_fp", ""))
        dom_hdr_share = float(st.get("dominant_header_share", 0.0))  # type: ignore[arg-type]
        dom_ua = str(st.get("dominant_ua_family", ""))
        dom_ua_share = float(st.get("dominant_ua_share", 0.0))  # type: ignore[arg-type]
        cusum = float(st["cusum"])  # type: ignore[arg-type]

        # Per-header Sybil sub-cell detection: even during a 50-user viral launch where
        # diverse organic browsers dilute bucket-wide dominant_header_share, a cohesive
        # Sybil cell sharing one header_fp across >= 3 /24 subnets & >= 2 routes stands out!
        same_hdr_subnets: set[str] = set()
        same_hdr_routes: set[str] = set()
        same_hdr_hits = 0
        dom_hdr_subnets: set[str] = set()
        dom_ua_subnets: set[str] = set()
        for h in bucket.hits:
            if dom_hdr and h.header_fp == dom_hdr:
                dom_hdr_subnets.add(h.subnet)
            if dom_ua and h.ua_family == dom_ua:
                dom_ua_subnets.add(h.subnet)
            if trigger_hit is not None and trigger_hit.header_fp and h.header_fp == trigger_hit.header_fp:
                same_hdr_hits += 1
                same_hdr_subnets.add(h.subnet)
                if h.target_id:
                    same_hdr_routes.add(h.target_id)
        cohesive_header_subcell = (
            len(same_hdr_subnets) >= 3 and len(same_hdr_routes) >= 2 and same_hdr_hits >= 3
        )

        # Active-participant attribution guard: never blame an unrelated browser user whose
        # header diverges from the dominant campaign header.
        if trigger_hit is not None and not cohesive_header_subcell:
            matches_dom_hdr = dom_hdr != "" and trigger_hit.header_fp == dom_hdr and dom_hdr_share >= 0.50
            if dom_hdr != "" and dom_hdr_share >= 0.40 and not matches_dom_hdr:
                return None

        # True cross-subnet cohesion requires the dominant header (or script UA) to span >= 2 subnets!
        cohesive_sybil = (
            cohesive_header_subcell
            or (dom_hdr != "" and dom_hdr_share >= 0.65 and len(dom_hdr_subnets) >= 2)
            or (
                dom_ua.startswith(("script:", "scanner:", "tool:"))
                and dom_ua_share >= 0.65
                and len(dom_ua_subnets) >= 2
            )
        )
        adversarial_corroborated = adv_hits >= 2

        if not (cohesive_sybil or adversarial_corroborated):
            return None

        multi_subnet_cell = (
            lt_subnets >= 2
            and recent_6h_lt_subnets >= 2
            and distinct_routes >= 2
            and total_hits >= 3
            and cusum >= 15.0
        )
        multi_account_cell = (
            lt_actors >= 3
            and distinct_routes >= 2
            and total_hits >= 4
            and cusum >= 18.0
        )
        if not (multi_subnet_cell or multi_account_cell):
            return None

        self.campaigns_detected += 1
        bucket.last_alert_ms = now_ms
        pts = min(
            76.0,
            48.0 + min(16.0, max(lt_subnets, lt_actors) * 4.0) + min(12.0, distinct_routes * 3.0),
        )
        return PyramidDetection(
            kind="sybil_fresh_signup_sweep",
            tier=bucket.tier,
            tier_name=TIER_NAMES[bucket.tier],
            bucket_key=bucket.key,
            route_template=bucket.route_template,
            points=pts,
            categories=("exfiltration_volume", "id_enumeration"),
            summary=(
                f"Coordinated fresh-signup list sweep on {self.service} "
                f"({lt_actors} fresh accounts across {lt_subnets} /24 subnets, "
                f"{distinct_routes} sensitive list routes, {total_hits} list-only pulls, "
                f"cohesion={dom_hdr_share:.0%}, tier={TIER_NAMES[bucket.tier]})"
            ),
            stats=st,
        )

    def snapshot(self) -> dict[str, object]:
        """Read-only introspection snapshot for Oddleaf UI & diagnostics."""
        hot_buckets: list[dict[str, object]] = []
        tier_counts: dict[str, int] = {}
        for t in (0, 1, 2):
            tier_counts[TIER_NAMES[t]] = len(self.tiers[t])
            for b in self.tiers[t].values():
                if b.cusum >= 8.0 or len(b.hits) >= 3:
                    st = b.summary_stats()
                    hot_buckets.append(
                        {
                            "tier": TIER_NAMES[t],
                            "kind": b.kind,
                            "key": b.key,
                            "route_template": b.route_template,
                            "cusum": st["cusum"],
                            "distinct_subnets": st["distinct_subnets"],
                            "low_trust_subnets": st["low_trust_subnets"],
                            "distinct_target_ids": st["distinct_target_ids"],
                            "distinct_target_owners": st["distinct_target_owners"],
                            "cohesion": st["fingerprint_cohesion"],
                        }
                    )
        hot_buckets.sort(key=lambda x: float(x["cusum"]), reverse=True)  # type: ignore[arg-type]
        return {
            "service": self.service,
            "total_clean_prior_events": self.total_clean_events,
            "tracked_routes": len(self.route_clean_counts),
            "tier_bucket_counts": tier_counts,
            "promotions_to_6h": self.promotions_to_t1,
            "promotions_to_7d": self.promotions_to_t2,
            "campaigns_detected": self.campaigns_detected,
            "hot_buckets": hot_buckets[:20],
        }

    def export_state(self, *, max_buckets_per_tier: int = 512, max_hits_per_bucket: int = 128) -> dict[str, object]:
        """Export bounded, zero-PII Inverted Pyramid campaign & structural prior state for restarts."""
        tiers_out: list[list[dict[str, object]]] = []
        for t in (0, 1, 2):
            buckets = sorted(
                self.tiers[t].values(),
                key=lambda b: (b.last_updated_ms, b.cusum),
                reverse=True,
            )[:max_buckets_per_tier]
            b_list: list[dict[str, object]] = []
            for b in buckets:
                hits_slice = list(b.hits)[-max_hits_per_bucket:]
                b_list.append(
                    {
                        "key": b.key,
                        "kind": b.kind,
                        "route_template": b.route_template,
                        "cusum": round(float(b.cusum), 4),
                        "last_updated_ms": int(b.last_updated_ms),
                        "promoted": bool(b.promoted),
                        "last_alert_ms": int(b.last_alert_ms),
                        "hits": [
                            [
                                int(h.timestamp_ms),
                                h.actor_id,
                                h.subnet,
                                h.target_id,
                                h.target_owner,
                                h.header_fp,
                                h.ua_family,
                                round(float(h.surprisal_bits), 4),
                                1 if h.is_low_trust else 0,
                                1 if h.is_adversarial else 0,
                            ]
                            for h in hits_slice
                        ],
                    }
                )
            tiers_out.append(b_list)
        return {
            "service": self.service,
            "total_clean_events": int(self.total_clean_events),
            "route_clean_counts": dict(self.route_clean_counts.most_common(512)),
            "promotions_to_t1": int(self.promotions_to_t1),
            "promotions_to_t2": int(self.promotions_to_t2),
            "campaigns_detected": int(self.campaigns_detected),
            "tiers": tiers_out,
        }

    def load_state(self, data: dict[str, object]) -> None:
        """Restore bounded Inverted Pyramid campaign & structural prior state."""
        if not isinstance(data, dict):
            return
        self.total_clean_events = max(
            self.total_clean_events, int(data.get("total_clean_events", 0))  # type: ignore[arg-type]
        )
        for rt, cnt in dict(data.get("route_clean_counts") or {}).items():  # type: ignore[arg-type]
            self.route_clean_counts[str(rt)] = max(self.route_clean_counts[str(rt)], int(cnt))
        self.promotions_to_t1 = max(
            self.promotions_to_t1, int(data.get("promotions_to_t1", 0))  # type: ignore[arg-type]
        )
        self.promotions_to_t2 = max(
            self.promotions_to_t2, int(data.get("promotions_to_t2", 0))  # type: ignore[arg-type]
        )
        self.campaigns_detected = max(
            self.campaigns_detected, int(data.get("campaigns_detected", 0))  # type: ignore[arg-type]
        )
        tiers_raw = data.get("tiers")
        if not isinstance(tiers_raw, list):
            return
        for t_idx in range(min(3, len(tiers_raw))):
            t_list = tiers_raw[t_idx]
            if not isinstance(t_list, list):
                continue
            tmap = self.tiers[t_idx]
            for bdata in t_list[: TIER_MAX_BUCKETS[t_idx]]:
                if not isinstance(bdata, dict) or not bdata.get("key"):
                    continue
                b = InvertedBucket(
                    key=str(bdata["key"]),
                    kind=str(bdata.get("kind", "rare_route")),
                    service=self.service,
                    route_template=str(bdata.get("route_template", "")),
                    tier=t_idx,
                    cusum=float(bdata.get("cusum", 0.0)),  # type: ignore[arg-type]
                    last_updated_ms=int(bdata.get("last_updated_ms", 0)),  # type: ignore[arg-type]
                    promoted=bool(bdata.get("promoted", False)),
                    last_alert_ms=int(bdata.get("last_alert_ms", 0)),  # type: ignore[arg-type]
                )
                for hraw in bdata.get("hits") or []:  # type: ignore[union-attr]
                    if isinstance(hraw, (list, tuple)) and len(hraw) >= 10:
                        b.hits.append(
                            PyramidHit(
                                timestamp_ms=int(hraw[0]),
                                actor_id=str(hraw[1]),
                                subnet=str(hraw[2]),
                                target_id=str(hraw[3]),
                                target_owner=str(hraw[4]),
                                header_fp=str(hraw[5]),
                                ua_family=str(hraw[6]),
                                surprisal_bits=float(hraw[7]),
                                is_low_trust=bool(hraw[8]),
                                is_adversarial=bool(hraw[9]),
                            )
                        )
                tmap[b.key] = b


class InvertedPyramidManager:
    """Manages per-service InvertedBehaviorPyramid instances."""

    def __init__(self) -> None:
        self._by_service: dict[str, ServiceInvertedPyramid] = {}

    def reset(self) -> None:
        self._by_service.clear()

    def reset_service(self, service: str) -> None:
        self._by_service.pop(service, None)

    def get(self, service: str) -> ServiceInvertedPyramid:
        p = self._by_service.get(service)
        if p is None:
            p = ServiceInvertedPyramid(service)
            self._by_service[service] = p
        return p

    def export_service_state(self, service: str, *, max_buckets_per_tier: int = 512) -> dict[str, object]:
        p = self._by_service.get(service)
        if p is None:
            return {}
        return p.export_state(max_buckets_per_tier=max_buckets_per_tier)

    def load_service_state(self, service: str, data: dict[str, object]) -> None:
        if not isinstance(data, dict) or not data:
            return
        self.get(service).load_state(data)

    def snapshot_all(self, service: str | None = None) -> list[dict[str, object]]:
        services = [service] if service else sorted(self._by_service.keys())
        return [self._by_service[s].snapshot() for s in services if s in self._by_service]
