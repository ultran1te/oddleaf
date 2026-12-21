"""Behavioral feature vector extraction, multi-modal persistent regimes, and adaptive peer-group clustering (v0.2.0).

Upgrades from v0.1.0:
- Scale-consistent `distinct_id_per_req` between sliding window and baseline vectors.
- Per-profile multi-modal clean operating regimes (K<=3) with robust per-dimension variance
  envelopes so dual-mode users (human + personal AI assistant) and circadian business tenants
  do not explode with vector_drift FPs, while strictly never absorbing alerted windows.
- Adaptive ServicePeerClusterer refit cadence (eliminates the O(N * A) 20-event refit cliff).
- Clean per-cluster response-byte envelopes for non-poisonable exfiltration comparison.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field

import numpy as np

from oddleaf_engine.store import WRITE_METHODS, ActorState, OperatingRegime, ServiceState

FEATURE_NAMES: tuple[str, ...] = (
    "route_entropy",
    "unique_route_ratio",
    "log_median_iat",
    "iat_cv",
    "burstiness",
    "write_ratio",
    "error_4xx_rate",
    "error_5xx_rate",
    "distinct_id_per_req",
    "id_novelty_rate",
    "log_mean_resp_bytes",
    "log_max_resp_bytes",
    "client_stability",
)
FEATURE_DIM = len(FEATURE_NAMES)

# Per-dimension minimum standard deviation floors so tight dimensions never explode z-scores
_REGIME_STD_FLOOR = np.array(
    [
        0.16,  # route_entropy
        0.16,  # unique_route_ratio
        0.22,  # log_median_iat (naturally varies with circadian/think time)
        0.20,  # iat_cv
        0.24,  # burstiness
        0.18,  # write_ratio
        0.10,  # error_4xx_rate (keep sharp!)
        0.10,  # error_5xx_rate
        0.18,  # distinct_id_per_req
        0.20,  # id_novelty_rate
        0.16,  # log_mean_resp_bytes
        0.18,  # log_max_resp_bytes
        0.18,  # client_stability
    ],
    dtype=np.float64,
)

# Dimensions where genuine security drift matters most (down-weight pure circadian pacing swings)
_DRIFT_WEIGHTS = np.array(
    [
        0.85,  # route_entropy
        0.85,  # unique_route_ratio
        0.55,  # log_median_iat
        0.50,  # iat_cv
        0.55,  # burstiness
        0.90,  # write_ratio
        1.45,  # error_4xx_rate
        0.70,  # error_5xx_rate
        1.15,  # distinct_id_per_req
        1.10,  # id_novelty_rate
        1.10,  # log_mean_resp_bytes
        1.05,  # log_max_resp_bytes
        0.85,  # client_stability
    ],
    dtype=np.float64,
)


def _shannon_entropy(counts: Counter[str]) -> float:
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    h = 0.0
    for c in counts.values():
        if c > 0:
            p = c / total
            h -= p * math.log2(p)
    return h


def _iat_features(iats_s: list[float]) -> tuple[float, float, float]:
    """Return (log_median_iat, iat_cv, burstiness) normalized roughly to [0, 1]."""
    if not iats_s:
        return 0.35, 0.25, 0.0
    arr = np.asarray(iats_s, dtype=np.float64)
    arr = np.clip(arr, 0.0, 3600.0)
    median_iat = float(np.median(arr))
    mean_iat = float(np.mean(arr))
    std_iat = float(np.std(arr)) if len(arr) >= 2 else 0.0

    log_median = min(1.5, math.log1p(median_iat) / 4.0)
    cv = min(3.0, std_iat / (mean_iat + 1e-4)) / 3.0 if len(arr) >= 2 else 0.25
    burstiness = float(np.mean(arr < 0.5))
    return log_median, cv, burstiness


def _client_stability(n_subnets: int, n_ua_families: int, n_headers: int, n_tls: int) -> float:
    penalty = (
        0.45 * max(0, n_subnets - 1)
        + 0.55 * max(0, n_ua_families - 1)
        + 0.25 * max(0, n_headers - 1)
        + 0.25 * max(0, n_tls - 1)
    )
    return 1.0 / (1.0 + penalty)


def compute_window_vector(actor: ActorState) -> np.ndarray:
    """Compute the normalized 13-dim behavioral feature vector from actor.window."""
    events = actor.window
    n = len(events)
    if n == 0:
        return np.zeros(FEATURE_DIM, dtype=np.float64)

    route_counts: Counter[str] = Counter()
    write_count = 0
    err_4xx = 0
    err_5xx = 0
    resp_sum = 0
    resp_max = 0
    iats_s: list[float] = []
    distinct_ids: set[tuple[str, str, str]] = set()
    novel_ids = 0
    total_ids = 0
    ips: set[str] = set()
    uas: set[str] = set()
    headers: set[str] = set()
    tls_fps: set[str] = set()

    prev_ts: int | None = None
    for we in events:
        route_counts[we.route_template] += 1
        if we.method in WRITE_METHODS:
            write_count += 1
        if 400 <= we.status_code < 500:
            err_4xx += 1
        elif we.status_code >= 500:
            err_5xx += 1
        resp_sum += we.resp_bytes
        if we.resp_bytes > resp_max:
            resp_max = we.resp_bytes
        if prev_ts is not None and we.timestamp_ms >= prev_ts:
            iats_s.append((we.timestamp_ms - prev_ts) / 1000.0)
        prev_ts = we.timestamp_ms

        for slot, val_hash, _, _ in we.resource_ids:
            distinct_ids.add((we.route_template, slot, val_hash))
        novel_ids += we.novel_id_count
        total_ids += we.total_id_count

        ips.add(we.client_ip)
        if we.user_agent:
            uas.add(we.user_agent)
        if we.header_fingerprint:
            headers.add(we.header_fingerprint)
        if we.tls_fingerprint:
            tls_fps.add(we.tls_fingerprint)

    route_entropy = min(1.5, _shannon_entropy(route_counts) / 4.0)
    unique_route_ratio = min(1.5, math.log1p(len(route_counts)) / 3.5)
    log_median_iat, iat_cv, burstiness = _iat_features(iats_s)
    write_ratio = write_count / n
    err_4xx_rate = err_4xx / n
    err_5xx_rate = err_5xx / n
    # Scale-consistent rate of distinct IDs per request in the window
    distinct_id_per_req = min(1.0, len(distinct_ids) / max(1, n))
    id_novelty_rate = (novel_ids / total_ids) if total_ids > 0 else 0.0
    mean_rb = resp_sum / n
    log_mean_rb = min(1.5, math.log1p(mean_rb) / 16.0)
    log_max_rb = min(1.5, math.log1p(resp_max) / 18.0)
    stability = _client_stability(len(ips), len(uas), len(headers), len(tls_fps))

    return np.array(
        [
            route_entropy,
            unique_route_ratio,
            log_median_iat,
            iat_cv,
            burstiness,
            write_ratio,
            err_4xx_rate,
            err_5xx_rate,
            distinct_id_per_req,
            id_novelty_rate,
            log_mean_rb,
            log_max_rb,
            stability,
        ],
        dtype=np.float64,
    )


def compute_baseline_vector(actor: ActorState) -> np.ndarray:
    """Compute the normalized 13-dim behavioral feature vector from actor's historical baseline."""
    n = actor.baseline_events
    if n <= 0:
        return compute_window_vector(actor)

    route_entropy = min(1.5, _shannon_entropy(actor.baseline_route_counts) / 4.0)
    unique_route_ratio = min(1.5, math.log1p(len(actor.baseline_route_counts)) / 3.5)
    log_median_iat, iat_cv, burstiness = _iat_features(list(actor.baseline_iats_s))
    write_ratio = actor.baseline_write_count / n
    err_4xx_rate = actor.baseline_4xx_count / n
    err_5xx_rate = actor.baseline_5xx_count / n

    # Scale-consistent distinct ID rate per request (matching compute_window_vector)
    distinct_id_per_req = min(1.0, actor.baseline_distinct_id_events / max(1, n))
    id_novelty_rate = (
        actor.baseline_id_novel_count / actor.baseline_id_total_count
        if actor.baseline_id_total_count > 0
        else 0.0
    )
    mean_rb = actor.baseline_mean_resp_bytes()
    max_rb = float(actor.baseline_resp_bytes_max)
    log_mean_rb = min(1.5, math.log1p(mean_rb) / 16.0)
    log_max_rb = min(1.5, math.log1p(max_rb) / 18.0)
    stability = _client_stability(
        max(1, len(actor.baseline_subnets) or len(actor.baseline_ips)),
        max(1, len(actor.baseline_ua_families) or len(actor.baseline_uas)),
        len(actor.baseline_headers),
        len(actor.baseline_tls),
    )

    return np.array(
        [
            route_entropy,
            unique_route_ratio,
            log_median_iat,
            iat_cv,
            burstiness,
            write_ratio,
            err_4xx_rate,
            err_5xx_rate,
            distinct_id_per_req,
            id_novelty_rate,
            log_mean_rb,
            log_max_rb,
            stability,
        ],
        dtype=np.float64,
    )


def vector_distance(v1: np.ndarray, v2: np.ndarray) -> float:
    """Combined L2 + cosine distance between two behavioral feature vectors."""
    diff = v1 - v2
    l2 = math.sqrt(float(np.dot(diff, diff)))
    n1 = math.sqrt(float(np.dot(v1, v1)))
    n2 = math.sqrt(float(np.dot(v2, v2)))
    if n1 < 1e-9 or n2 < 1e-9:
        cos_dist = 0.0 if (n1 < 1e-9 and n2 < 1e-9) else 1.0
    else:
        cos_sim = max(-1.0, min(1.0, float(np.dot(v1, v2)) / (n1 * n2)))
        cos_dist = 1.0 - cos_sim
    return 0.70 * l2 + 0.30 * cos_dist


def regime_distance(window_vec: np.ndarray, regime: OperatingRegime) -> float:
    """Robust per-dimension variance-scaled RMS distance from a clean operating regime."""
    std = np.maximum(_REGIME_STD_FLOOR, np.sqrt(np.maximum(0.0, regime.var)))
    z = (window_vec - regime.centroid) / std
    weighted = z * _DRIFT_WEIGHTS
    # RMS scaled z-distance (around 0.5-1.5 for normal variance; >= 2.6 for genuine drift)
    return math.sqrt(float(np.mean(weighted * weighted)))


def min_regime_distance(actor: ActorState, window_vec: np.ndarray) -> tuple[float, float]:
    """Return (raw_min_vector_dist, robust_regime_z_dist) against all clean regimes (K<=3)
    and baseline vector. Falls back cleanly when regimes are still warming up.
    """
    raw_candidates: list[float] = []
    if actor.baseline_vector is not None:
        raw_candidates.append(vector_distance(window_vec, actor.baseline_vector))
    if not actor.regimes:
        raw_d = raw_candidates[0] if raw_candidates else 0.0
        # Approximate z-distance using default std floor against baseline
        if actor.baseline_vector is not None:
            z = ((window_vec - actor.baseline_vector) / _REGIME_STD_FLOOR) * _DRIFT_WEIGHTS
            z_d = math.sqrt(float(np.mean(z * z)))
        else:
            z_d = 0.0
        return raw_d, z_d

    best_raw = min([vector_distance(window_vec, r.centroid) for r in actor.regimes] + raw_candidates)
    best_z = min(regime_distance(window_vec, r) for r in actor.regimes)
    return best_raw, best_z


def update_clean_regimes(
    actor: ActorState,
    window_vec: np.ndarray,
    now_ms: int,
    max_regimes: int = 3,
) -> None:
    """Update multi-modal operating regimes STRICTLY on clean non-anomalous windows.

    INVARIANT: Caller MUST verify `is_benign_for_baseline` before invoking!
    """
    if len(actor.window) < 6:
        return
    # Update regimes periodically (every 5 clean events) to stay fast and avoid over-correlating adjacent events
    if actor.regimes and (actor.baseline_events - actor.last_regime_update_events) < 5:
        return
    actor.last_regime_update_events = actor.baseline_events

    if not actor.regimes:
        actor.regimes.append(
            OperatingRegime(
                centroid=window_vec.copy(),
                var=(_REGIME_STD_FLOOR * _REGIME_STD_FLOOR).copy(),
                count=1,
                last_seen_ms=now_ms,
            )
        )
        return

    # Find nearest existing regime
    best_idx = 0
    best_dist = float("inf")
    for idx, r in enumerate(actor.regimes):
        d = vector_distance(window_vec, r.centroid)
        if d < best_dist:
            best_dist = d
            best_idx = idx

    # If meaningfully distinct from existing modes AND we still have room (< K), spawn a new clean mode
    # (e.g. a power user's personal AI assistant burst mode alongside their human browsing mode)
    if best_dist > 0.42 and len(actor.regimes) < max_regimes:
        actor.regimes.append(
            OperatingRegime(
                centroid=window_vec.copy(),
                var=(_REGIME_STD_FLOOR * _REGIME_STD_FLOOR).copy(),
                count=1,
                last_seen_ms=now_ms,
            )
        )
        return

    # Exponentially weighted update of nearest regime centroid and per-dimension variance
    reg = actor.regimes[best_idx]
    reg.count += 1
    alpha = max(0.03, 1.0 / min(reg.count, 40))
    diff = window_vec - reg.centroid
    reg.centroid = reg.centroid + alpha * diff
    reg.var = (1.0 - alpha) * reg.var + alpha * (diff * diff)
    reg.last_seen_ms = now_ms


def vector_to_dict(vec: np.ndarray | None) -> dict[str, float]:
    if vec is None:
        return {}
    return {name: round(float(vec[i]), 4) for i, name in enumerate(FEATURE_NAMES)}


def _label_centroid(centroid: np.ndarray, idx: int) -> str:
    """Assign a clean, environment-agnostic behavioral archetype label from centroid stats."""
    f = {name: float(centroid[i]) for i, name in enumerate(FEATURE_NAMES)}
    if f["burstiness"] >= 0.55 and f["iat_cv"] >= 0.25:
        archetype = "bursty-agent"
    elif f["iat_cv"] <= 0.16 and f["route_entropy"] <= 0.38:
        archetype = "rhythmic-service"
    elif f["write_ratio"] >= 0.35:
        archetype = "active-writer"
    elif f["log_mean_resp_bytes"] >= 0.62:
        archetype = "heavy-reader"
    elif f["route_entropy"] >= 0.45:
        archetype = "interactive-explorer"
    else:
        archetype = "steady-client"
    return f"cluster-{idx} ({archetype})"


@dataclass
class PeerCluster:
    cluster_id: str
    label: str
    centroid: np.ndarray
    radius: float
    clean_resp_bytes_max: int = 0
    members: list[str] = field(default_factory=list)


class ServicePeerClusterer:
    """Online pure-NumPy k-means++ peer-group clusterer with adaptive O(1)-amortized refit cadence."""

    def __init__(
        self,
        min_actors: int = 4,
        min_baseline_events: int = 8,
        max_k: int = 6,
        refit_every_events: int = 20,
    ) -> None:
        self.min_actors = min_actors
        self.min_baseline_events = min_baseline_events
        self.max_k = max_k
        self.refit_every_events = refit_every_events
        self.clusters: dict[str, PeerCluster] = {}
        self.last_refit_events: int = 0
        self.last_eligible_count: int = 0

    def maybe_refit(self, svc: ServiceState) -> bool:
        """Adaptive refit cadence: refits rapidly during startup (20..200 events)
        and scales gracefully to every 5,000 events at 1M-event scale, avoiding the O(N * A) cliff.
        """
        delta = svc.total_events - self.last_refit_events
        adaptive_interval = max(
            self.refit_every_events,
            min(5_000, svc.total_events // 20),
        )
        if self.clusters and delta < adaptive_interval:
            return False

        eligible = [
            a
            for a in svc.actors.values()
            if a.baseline_events >= self.min_baseline_events and a.baseline_vector is not None
        ]
        n = len(eligible)
        if n < self.min_actors:
            return False

        # Cap clustering sample at the 400 most established profiles for bounded O(1) cost
        if n > 400:
            eligible.sort(key=lambda a: a.baseline_events, reverse=True)
            eligible = eligible[:400]

        self.fit(svc, eligible)
        self.last_refit_events = svc.total_events
        self.last_eligible_count = n
        return True

    def fit(self, svc: ServiceState, eligible: list[ActorState]) -> None:
        X = np.vstack([a.baseline_vector for a in eligible if a.baseline_vector is not None])
        n = X.shape[0]
        if n < self.min_actors:
            return

        k = min(self.max_k, max(2, int(round(math.sqrt(n / 2.0)))))
        k = min(k, n)

        rng = np.random.default_rng(seed=42 + k)
        centroids = np.empty((k, FEATURE_DIM), dtype=np.float64)
        global_mean = np.mean(X, axis=0)
        first_idx = int(np.argmin(np.linalg.norm(X - global_mean, axis=1)))
        centroids[0] = X[first_idx]

        for c_idx in range(1, k):
            dists_sq = np.min(
                np.sum((X[:, None, :] - centroids[None, :c_idx, :]) ** 2, axis=2),
                axis=1,
            )
            total = float(np.sum(dists_sq))
            if total <= 1e-12:
                next_idx = int(rng.integers(0, n))
            else:
                next_idx = int(np.argmax(dists_sq))
            centroids[c_idx] = X[next_idx]

        labels = np.zeros(n, dtype=np.int64)
        for it in range(20):
            dists = np.linalg.norm(X[:, None, :] - centroids[None, :, :], axis=2)
            new_labels = np.argmin(dists, axis=1)
            if np.array_equal(new_labels, labels) and it > 0:
                break
            labels = new_labels
            for c_idx in range(k):
                mask = labels == c_idx
                if np.any(mask):
                    centroids[c_idx] = np.mean(X[mask], axis=0)

        new_clusters: dict[str, PeerCluster] = {}
        rank_idx = 0
        order = sorted(range(k), key=lambda idx: float(np.linalg.norm(centroids[idx])))
        for c_idx in order:
            mask = labels == c_idx
            if not np.any(mask):
                continue
            member_actors = [eligible[i] for i in range(n) if mask[i]]
            c_vec = centroids[c_idx]
            member_dists = [
                vector_distance(a.baseline_vector, c_vec)
                for a in member_actors
                if a.baseline_vector is not None
            ]
            radius = float(np.mean(member_dists) + np.std(member_dists)) if member_dists else 0.30
            radius = max(0.28, radius)
            clean_max_rb = max((a.baseline_resp_bytes_max for a in member_actors), default=0)
            cid = f"cluster-{rank_idx}"
            label = _label_centroid(c_vec, rank_idx)
            new_clusters[cid] = PeerCluster(
                cluster_id=cid,
                label=label,
                centroid=c_vec.copy(),
                radius=radius,
                clean_resp_bytes_max=clean_max_rb,
                members=[a.actor_id for a in member_actors],
            )
            for a in member_actors:
                a.peer_cluster = label
            rank_idx += 1

        self.clusters = new_clusters

        # Rebuild per-cluster Markov tables cleanly from member actors' trusted Markov tables
        svc.cluster_markov_counts.clear()
        svc.cluster_markov_totals.clear()
        for cluster in self.clusters.values():
            c_counts: dict[str, Counter[str]] = {}
            c_totals: Counter[str] = Counter()
            for aid in cluster.members:
                a = svc.actors.get(aid)
                if a is None:
                    continue
                for prev_r, next_counter in a.markov_counts.items():
                    c_counts.setdefault(prev_r, Counter()).update(next_counter)
                c_totals.update(a.markov_totals)
            svc.cluster_markov_counts[cluster.label] = c_counts
            svc.cluster_markov_totals[cluster.label] = c_totals

    def cluster_clean_max_bytes(self, cluster_label: str | None) -> int:
        if cluster_label is None:
            return 0
        for c in self.clusters.values():
            if c.label == cluster_label:
                return c.clean_resp_bytes_max
        return 0

    def assign_and_distance(self, vec: np.ndarray) -> tuple[str | None, float]:
        """Find nearest peer cluster for a feature vector and return (label, normalized_distance)."""
        if not self.clusters:
            return None, 0.0
        best_cluster: PeerCluster | None = None
        best_raw = float("inf")
        for cluster in self.clusters.values():
            d = vector_distance(vec, cluster.centroid)
            if d < best_raw:
                best_raw = d
                best_cluster = cluster
        if best_cluster is None:
            return None, 0.0
        norm_dist = best_raw / max(best_cluster.radius, 0.28)
        return best_cluster.label, norm_dist


class PeerClusterManager:
    """Manages per-service PeerClusterer instances."""

    def __init__(self) -> None:
        self._by_service: dict[str, ServicePeerClusterer] = {}

    def reset(self) -> None:
        self._by_service.clear()

    def get(self, service: str) -> ServicePeerClusterer:
        cl = self._by_service.get(service)
        if cl is None:
            cl = ServicePeerClusterer()
            self._by_service[service] = cl
        return cl

    def all_clusters(self, service: str | None = None) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        services = [service] if service else sorted(self._by_service.keys())
        for svc_name in services:
            cl = self._by_service.get(svc_name)
            if cl is None:
                continue
            for c in cl.clusters.values():
                out.append(
                    {
                        "service": svc_name,
                        "cluster_id": c.cluster_id,
                        "label": c.label,
                        "member_count": len(c.members),
                        "members": list(c.members),
                        "radius": round(c.radius, 4),
                        "clean_resp_bytes_max": c.clean_resp_bytes_max,
                        "centroid": vector_to_dict(c.centroid),
                    }
                )
        return out
