"""Read-only behavioral introspection for oddleaf-engine.

Strictly READ-ONLY against BehavioralDetector / BehavioralStore / PeerClusterManager /
SequenceModelManager: never mutates detection state, baselines, or scoring math.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from oddleaf_engine.detector import BehavioralDetector
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.features import FEATURE_NAMES, vector_to_dict
from oddleaf_engine.inverted_pyramid import TIER_NAMES, ip_subnet24
from oddleaf_engine.schemas import AlertEvent, TelemetryEvent
from oddleaf_engine.store import ActorState, OperatingRegime, ServiceState, ua_family

FEATURE_META: dict[str, tuple[str, str]] = {
    "route_entropy": ("Route Diversity", "Shannon entropy of visited route templates"),
    "unique_route_ratio": ("Unique Route Breadth", "Distinct endpoints touched relative to window"),
    "log_median_iat": ("Request Pacing (IAT)", "Log-scaled median seconds between requests"),
    "iat_cv": ("Timing Irregularity", "Coefficient of variation of inter-arrival times"),
    "burstiness": ("Burstiness (<0.5s)", "Share of requests arriving within 500ms"),
    "write_ratio": ("Write Mutation Mix", "Share of POST, PUT, PATCH, and DELETE requests"),
    "error_4xx_rate": ("Client Error Rate (4xx)", "Fraction of 400-499 responses"),
    "error_5xx_rate": ("Server Error Rate (5xx)", "Fraction of 500-599 responses"),
    "distinct_id_per_req": ("Distinct IDs / Req", "Normalized resource ID cardinality per request"),
    "id_novelty_rate": ("ID Novelty Rate", "Share of resource IDs never seen before by this actor"),
    "log_mean_resp_bytes": ("Avg Payload Size", "Log-scaled mean response payload bytes"),
    "log_max_resp_bytes": ("Peak Payload Size", "Log-scaled maximum single response payload bytes"),
    "client_stability": ("Client Stability", "Consistency of IP, User-Agent, header & TLS context"),
}

ARCHETYPE_DESCRIPTIONS: dict[str, str] = {
    "bursty-agent": "Automated or agentic clients sending rapid clusters of requests (<0.5s apart) separated by variable pauses.",
    "rhythmic-service": "Clockwork machine-to-machine or CI/cron clients hitting a narrow set of routes on a regular interval.",
    "active-writer": "Mutation-heavy identities with >=35% write operations (POST/PUT/PATCH/DELETE) such as editors or publishers.",
    "heavy-reader": "High-bandwidth read consumers pulling large payloads (exports, reports, or rich listings) with low mutation rates.",
    "interactive-explorer": "Human browser or power-user sessions navigating a broad, diverse set of routes with organic pacing.",
    "steady-client": "Balanced everyday API consumers with predictable route mix, modest payload sizes, and consistent rhythm.",
}

CATEGORY_LABELS: dict[str, str] = {
    "id_enumeration": "ID Enumeration",
    "idor_cross_actor": "Cross-Actor IDOR",
    "step0_recon_to_api": "Step-0 Recon Bridge",
    "context_shift": "Context Shift",
    "workflow_transition_anomaly": "Workflow Drift",
    "vector_drift": "Behavioral Drift",
    "sequence_surprisal": "L3 Sequence Surprisal",
    "exfiltration_volume": "Exfiltration Volume",
    "error_probing": "Error Probing",
    "cadence_anomaly": "Cadence Surge",
}

ACTOR_TYPE_LABELS: dict[str, str] = {
    "api_token": "API Token",
    "session": "Session",
    "basic_auth": "Basic Auth",
    "anonymous": "Anonymous",
}

ACTION_LABELS: dict[str, str] = {
    "observe": "Observe Only",
    "step_up_auth": "Step-Up Auth",
    "throttle": "Throttle Client",
    "shadow_sandbox": "Shadow Sandbox",
    "revoke_token": "Revoke Token",
}


def extract_archetype(cluster_label: str | None) -> str | None:
    """Extract the archetype slug from a PeerCluster label like 'cluster-0 (steady-client)'."""
    if not cluster_label:
        return None
    if "(" in cluster_label and cluster_label.endswith(")"):
        return cluster_label.split("(", 1)[1][:-1].strip()
    return None


def describe_archetype(cluster_label: str | None) -> str:
    slug = extract_archetype(cluster_label)
    if slug and slug in ARCHETYPE_DESCRIPTIONS:
        return ARCHETYPE_DESCRIPTIONS[slug]
    return "Peer group formed dynamically from actors sharing similar cadence, route mix, and payload shape."


@dataclass
class _BucketStats:
    total_events: int = 0
    flagged_events: int = 0
    resp_bytes: int = 0
    actor_types: Counter[str] = field(default_factory=Counter)
    alerts_by_severity: Counter[str] = field(default_factory=Counter)


class TelemetryOverviewObserver:
    """Lightweight, bounded observer maintained by the API layer (outside detector math).

    Records coarse per-minute telemetry aggregates as batches arrive via /v1/ingest so
    GET /v1/overview has accurate traffic history even after an actor's 5m window prunes.
    """

    def __init__(self, bucket_ms: int = 60_000, max_buckets: int = 20_160) -> None:
        self.bucket_ms = bucket_ms
        self.max_buckets = max_buckets
        # service -> bucket_ts_ms -> _BucketStats
        self._buckets: dict[str, dict[int, _BucketStats]] = {}

    def reset(self) -> None:
        self._buckets.clear()

    def record(self, event: TelemetryEvent, alert: AlertEvent | None) -> None:
        b_ts = (event.timestamp_ms // self.bucket_ms) * self.bucket_ms
        svc_map = self._buckets.setdefault(event.service, {})
        stats = svc_map.get(b_ts)
        if stats is None:
            if len(svc_map) >= self.max_buckets:
                oldest = min(svc_map.keys())
                del svc_map[oldest]
            stats = _BucketStats()
            svc_map[b_ts] = stats
        stats.total_events += 1
        stats.resp_bytes += event.resp_bytes
        stats.actor_types[event.actor_type] += 1
        if alert is not None:
            stats.flagged_events += 1
            stats.alerts_by_severity[alert.severity] += 1

    def has_data(self, service: str | None = None) -> bool:
        if service:
            return bool(self._buckets.get(service))
        return any(bool(m) for m in self._buckets.values())

    def raw_buckets(self, service: str | None = None) -> dict[int, _BucketStats]:
        if service:
            return dict(self._buckets.get(service, {}))
        merged: dict[int, _BucketStats] = {}
        for svc_map in self._buckets.values():
            for ts, st in svc_map.items():
                dst = merged.get(ts)
                if dst is None:
                    dst = _BucketStats()
                    merged[ts] = dst
                dst.total_events += st.total_events
                dst.flagged_events += st.flagged_events
                dst.resp_bytes += st.resp_bytes
                dst.actor_types.update(st.actor_types)
                dst.alerts_by_severity.update(st.alerts_by_severity)
        return merged


def enrich_alert(alert: AlertEvent) -> dict[str, Any]:
    """Return AlertEvent JSON enriched with human-readable headline, narrative steps, and signal bars."""
    data = alert.model_dump(mode="json")
    sigs = alert.signals or {}

    cat_names = [CATEGORY_LABELS.get(c, c.replace("_", " ").title()) for c in alert.categories]
    if len(cat_names) == 1:
        headline = f"{cat_names[0]} detected on {alert.actor_id}"
    elif len(cat_names) == 2:
        headline = f"{cat_names[0]} + {cat_names[1]} on {alert.actor_id}"
    else:
        headline = f"{cat_names[0]}, {cat_names[1]} (+{len(cat_names) - 2} signals) on {alert.actor_id}"

    steps: list[str] = []
    if "context_shift" in alert.categories:
        flags = sigs.get("context_shift_flags") or []
        flag_str = ", ".join(str(f).replace("_", " ") for f in flags) if flags else "client context"
        steps.append(
            f"Layer-1 Context Shift: identity {alert.actor_id} appeared with unfamiliar {flag_str} compared to its trusted baseline."
        )
    if "step0_recon_to_api" in alert.categories:
        rpaths = sigs.get("recon_paths") or []
        p_str = ", ".join(str(p) for p in rpaths[:3]) if rpaths else "API documentation"
        probed = sigs.get("post_recon_unique_routes", 0)
        steps.append(
            f"Step-0 Recon Bridge: origin scraped {p_str} and then probed {probed} distinct API routes within the correlation window."
        )
    if "idor_cross_actor" in alert.categories:
        hits = sigs.get("cross_actor_id_hits", 0)
        owners = sigs.get("cross_actor_distinct_owners", 0)
        steps.append(
            f"Cross-Actor IDOR: accessed {hits} resource identifier(s) previously touched exclusively by {owners} other authenticated profile(s)."
        )
    if "id_enumeration" in alert.categories:
        run = sigs.get("max_monotonic_run", 0)
        distinct = sigs.get("distinct_ids_window", 0)
        nov = float(sigs.get("id_novelty_rate", 0.0) or 0.0)
        if run and int(run) >= 6:
            steps.append(
                f"ID Enumeration: sequential numeric ID sweep of {run} consecutive values ({distinct} distinct IDs in window, {nov:.0%} novel)."
            )
        else:
            steps.append(
                f"ID Enumeration: swept {distinct} distinct resource IDs in a single slot with {nov:.0%} novelty."
            )
    if "workflow_transition_anomaly" in alert.categories:
        msurp = float(sigs.get("markov_surprisal", 0.0) or 0.0)
        mprob = float(sigs.get("markov_prob", 0.0) or 0.0)
        steps.append(
            f"Workflow Transition Drift: jumped along an improbable route transition (Markov surprisal {msurp:.2f} nats, p={mprob:.4f})."
        )
    if "vector_drift" in alert.categories:
        sd = float(sigs.get("self_vector_distance", 0.0) or 0.0)
        pd = float(sigs.get("peer_vector_distance", 0.0) or 0.0)
        steps.append(
            f"Behavioral Fingerprint Drift: current 5-minute window diverged from self baseline (dist={sd:.2f}) and peer cluster centroid (peer={pd:.2f})."
        )
    if "exfiltration_volume" in alert.categories:
        wb = int(sigs.get("window_resp_bytes", 0) or 0)
        rr = float(sigs.get("resp_bytes_ratio", 0.0) or 0.0)
        steps.append(
            f"Exfiltration Volume: transferred {wb:,} bytes in window ({rr:.1f}x baseline response size)."
        )
    if "error_probing" in alert.categories:
        c4 = int(sigs.get("window_4xx_count", 0) or 0)
        r4 = float(sigs.get("window_4xx_rate", 0.0) or 0.0)
        steps.append(
            f"Error Probing: triggered {c4} client errors ({r4:.0%} 4xx rate in current window)."
        )
    if "cadence_anomaly" in alert.categories:
        spd = float(sigs.get("iat_speedup_ratio", 1.0) or 1.0)
        steps.append(
            f"Cadence Surge: request pace accelerated {spd:.1f}x faster than this profile's established median inter-arrival time."
        )
    if "sequence_surprisal" in alert.categories:
        sq = float(sigs.get("sequence_surprisal", 0.0) or 0.0)
        sz = float(sigs.get("sequence_surprisal_zscore", 0.0) or 0.0)
        steps.append(
            f"Layer-3 Neural Sequence Model: rolling next-event surprisal reached {sq:.2f} (z={sz:+.1f} above service benign norm)."
        )

    raw_pyramids = sigs.get("pyramid_detections") or []
    pyramid_list: list[dict[str, Any]] = []
    if isinstance(raw_pyramids, list):
        for pd in raw_pyramids:
            if not isinstance(pd, dict):
                continue
            pyramid_list.append(pd)
            pkind = str(pd.get("kind", "campaign")).replace("_", " ")
            ptier = str(pd.get("tier", ""))
            pbucket = str(pd.get("bucket_key", ""))
            pstats = pd.get("stats") if isinstance(pd.get("stats"), dict) else {}
            lsub = pstats.get("low_trust_subnets", pstats.get("distinct_subnets", 0))
            tids = pstats.get("distinct_target_ids", 0)
            towns = pstats.get("distinct_target_owners", 0)
            steps.append(
                f"Inverted Behavior Pyramid ({ptier}): correlated {pkind} on {pbucket} "
                f"({lsub} subnets, {tids} target IDs across {towns} owners)."
            )

    blast = float(sigs.get("blast_radius_multiplier", 1.0) or 1.0)
    susp = float(sigs.get("session_suspicion", 0.0) or 0.0)
    ev_bits = float(sigs.get("evidence_bits", 0.0) or 0.0)
    ev_breakdown = sigs.get("evidence_breakdown")
    if isinstance(ev_breakdown, dict) and ev_breakdown:
        parts = ", ".join(f"{k}={v:.1f}b" for k, v in ev_breakdown.items())
        steps.append(f"Unified Evidence-Bits Combiner: {ev_bits:.1f} bits total ({parts}).")
    if blast > 1.05:
        steps.append(
            f"Blast-Radius Weighting: endpoint sensitivity and method/payload scaled risk by {blast:.2f}x (accumulated session suspicion: {susp:.1f})."
        )
    if not steps:
        steps.append(alert.summary)

    # Structured signal attribution bars normalized to [0, 100]
    self_dist = float(sigs.get("self_vector_distance", 0.0) or 0.0)
    peer_dist = float(sigs.get("peer_vector_distance", 0.0) or 0.0)
    markov = float(sigs.get("rolling_markov_surprisal", sigs.get("markov_surprisal", 0.0)) or 0.0)
    id_nov = float(sigs.get("id_novelty_rate", 0.0) or 0.0)
    distinct_ids = int(sigs.get("distinct_ids_window", 0) or 0)
    mono_run = int(sigs.get("max_monotonic_run", 0) or 0)
    idor_hits = int(sigs.get("cross_actor_id_hits", 0) or 0)
    step0_linked = bool(sigs.get("step0_recon_linked", False))
    seq_z = float(sigs.get("sequence_surprisal_zscore", 0.0) or 0.0)
    ctx_flags = sigs.get("context_shift_flags") or []

    signal_bars = [
        {
            "key": "vector_drift",
            "label": "Behavioral Vector Drift",
            "value_text": f"self {self_dist:.2f} / peer {peer_dist:.2f}",
            "pct": min(100, int(round(max(self_dist / 1.2, peer_dist / 3.2) * 100))),
            "active": "vector_drift" in alert.categories,
        },
        {
            "key": "markov_surprisal",
            "label": "Markov Workflow Surprisal",
            "value_text": f"{markov:.2f} nats",
            "pct": min(100, int(round((markov / 6.0) * 100))),
            "active": "workflow_transition_anomaly" in alert.categories,
        },
        {
            "key": "id_enumeration",
            "label": "ID Enumeration & Novelty",
            "value_text": f"{distinct_ids} IDs ({id_nov:.0%} novel, run {mono_run})",
            "pct": min(100, int(round(max(distinct_ids / 20.0, mono_run / 10.0, id_nov * 0.85) * 100))),
            "active": "id_enumeration" in alert.categories,
        },
        {
            "key": "idor_cross_actor",
            "label": "Cross-Actor IDOR",
            "value_text": f"{idor_hits} foreign IDs",
            "pct": min(100, int(round((idor_hits / 8.0) * 100))),
            "active": "idor_cross_actor" in alert.categories,
        },
        {
            "key": "step0_recon",
            "label": "Step-0 Recon Bridge",
            "value_text": f"Linked ({sigs.get('post_recon_unique_routes', 0)} routes)" if step0_linked else "Not linked",
            "pct": min(100, 35 + int(sigs.get("post_recon_unique_routes", 0) or 0) * 15) if step0_linked else 0,
            "active": "step0_recon_to_api" in alert.categories,
        },
        {
            "key": "context_shift",
            "label": "Layer-1 Context Shift",
            "value_text": ", ".join(str(f).replace("_", " ") for f in ctx_flags) if ctx_flags else "Consistent",
            "pct": min(100, len(ctx_flags) * 35),
            "active": "context_shift" in alert.categories,
        },
        {
            "key": "sequence_surprisal",
            "label": "Layer-3 Sequence Surprisal",
            "value_text": f"{float(sigs.get('sequence_surprisal', 0.0) or 0.0):.2f} (z={seq_z:+.1f})",
            "pct": min(100, max(0, int(round((seq_z / 6.0) * 100)))),
            "active": "sequence_surprisal" in alert.categories,
        },
        {
            "key": "blast_radius",
            "label": "Blast-Radius Multiplier",
            "value_text": f"{blast:.2f}x (suspicion {susp:.1f})",
            "pct": min(100, int(round(((blast - 1.0) / 1.5) * 100))),
            "active": blast >= 1.25,
        },
    ]

    logical_profile_id = str(sigs.get("logical_profile_id") or alert.actor_id)
    linked_tokens_count = int(sigs.get("linked_tokens_count", 1) or 1)

    data["headline"] = headline
    data["category_labels"] = cat_names
    data["recommended_action_label"] = ACTION_LABELS.get(
        alert.recommended_hook_action, alert.recommended_hook_action
    )
    data["reasoning_steps"] = steps
    data["why_it_fired"] = steps[0] if steps else alert.summary
    data["signal_bars"] = signal_bars
    data["logical_profile_id"] = logical_profile_id
    data["linked_tokens_count"] = linked_tokens_count
    data["pyramid_detections"] = pyramid_list
    return data


def _actor_status(actor: ActorState) -> str:
    score = max(actor.last_risk_score, actor.suspicion)
    if score >= 88.0:
        return "critical"
    if score >= 70.0:
        return "high"
    if score >= 50.0:
        return "medium"
    if score >= 35.0 or actor.alert_count > 0:
        return "low"
    return "normal"


def _synthesize_buckets_from_state(
    detector: BehavioralDetector,
    emitter: AlertEmitter,
    service: str | None,
) -> dict[int, _BucketStats]:
    """Fallback time-bucket synthesis from live actor windows & emitter ring buffer."""
    all_ts: list[int] = []
    services = [service] if service else sorted(detector.store.services.keys())
    for sname in services:
        svc = detector.store.services.get(sname)
        if not svc:
            continue
        for actor in svc.actors.values():
            for we in actor.window:
                all_ts.append(we.timestamp_ms)
    alerts = emitter.query_events(service=service, limit=2000)
    for a in alerts:
        all_ts.append(a.timestamp_ms)

    if not all_ts:
        return {}

    min_ts = min(all_ts)
    max_ts = max(all_ts)
    span_ms = max(1, max_ts - min_ts)
    # Choose adaptive bucket size so we produce 12..36 buckets
    bucket_ms = max(1_000, span_ms // 28)

    buckets: dict[int, _BucketStats] = {}
    for sname in services:
        svc = detector.store.services.get(sname)
        if not svc:
            continue
        for actor in svc.actors.values():
            for we in actor.window:
                b_ts = (we.timestamp_ms // bucket_ms) * bucket_ms
                st = buckets.setdefault(b_ts, _BucketStats())
                st.total_events += 1
                st.resp_bytes += we.resp_bytes
                st.actor_types[actor.actor_type] += 1
    for a in alerts:
        b_ts = (a.timestamp_ms // bucket_ms) * bucket_ms
        st = buckets.setdefault(b_ts, _BucketStats())
        st.flagged_events += 1
        st.alerts_by_severity[a.severity] += 1
    return buckets


def _rebin_series(
    raw: dict[int, _BucketStats],
    target_points: int = 32,
) -> list[dict[str, Any]]:
    """Coalesce arbitrarily dense time buckets into <= target_points uniform buckets."""
    if not raw:
        return []
    keys = sorted(raw.keys())
    min_ts = keys[0]
    max_ts = keys[-1]
    if min_ts == max_ts:
        st = raw[min_ts]
        return [
            {
                "ts_ms": min_ts,
                "total_events": st.total_events,
                "benign_events": max(0, st.total_events - st.flagged_events),
                "flagged_events": st.flagged_events,
                "alerts_critical": st.alerts_by_severity.get("critical", 0),
                "alerts_high": st.alerts_by_severity.get("high", 0),
                "alerts_medium": st.alerts_by_severity.get("medium", 0),
                "alerts_low": st.alerts_by_severity.get("low", 0),
                "resp_bytes": st.resp_bytes,
            }
        ]

    span = max_ts - min_ts
    step = max(1, int(math.ceil(span / max(1, target_points - 1))))
    n_bins = min(target_points, int(span // step) + 1)
    bins = [_BucketStats() for _ in range(n_bins)]
    bin_ts = [min_ts + i * step for i in range(n_bins)]

    for ts, st in raw.items():
        idx = min(n_bins - 1, max(0, (ts - min_ts) // step))
        dst = bins[idx]
        dst.total_events += st.total_events
        dst.flagged_events += st.flagged_events
        dst.resp_bytes += st.resp_bytes
        dst.alerts_by_severity.update(st.alerts_by_severity)

    out: list[dict[str, Any]] = []
    for ts, st in zip(bin_ts, bins, strict=True):
        out.append(
            {
                "ts_ms": ts,
                "total_events": st.total_events,
                "benign_events": max(0, st.total_events - st.flagged_events),
                "flagged_events": st.flagged_events,
                "alerts_critical": st.alerts_by_severity.get("critical", 0),
                "alerts_high": st.alerts_by_severity.get("high", 0),
                "alerts_medium": st.alerts_by_severity.get("medium", 0),
                "alerts_low": st.alerts_by_severity.get("low", 0),
                "resp_bytes": st.resp_bytes,
            }
        )
    return out


def _build_heatmap(
    raw: dict[int, _BucketStats],
    rows: int = 7,
    cols: int = 24,
) -> dict[str, Any]:
    """Build an activity and alert intensity tile matrix (rows x cols)."""
    total_cells = rows * cols
    if not raw:
        return {"rows": rows, "cols": cols, "cells": []}

    keys = sorted(raw.keys())
    min_ts = keys[0]
    max_ts = keys[-1]
    span = max(total_cells * 1_000, max_ts - min_ts + 1)
    cell_span = max(1, span // total_cells)

    cells_acc = [_BucketStats() for _ in range(total_cells)]
    for ts, st in raw.items():
        if max_ts == min_ts:
            idx = total_cells - 1
        else:
            frac = (ts - min_ts) / max(1, max_ts - min_ts)
            idx = min(total_cells - 1, max(0, int(frac * (total_cells - 1))))
        dst = cells_acc[idx]
        dst.total_events += st.total_events
        dst.flagged_events += st.flagged_events
        dst.alerts_by_severity.update(st.alerts_by_severity)

    # Activity score prioritizes alerts (weighted) + event volume
    scores = [
        st.flagged_events * 10 + (1 if st.total_events > 0 else 0) + math.log1p(st.total_events)
        for st in cells_acc
    ]
    max_score = max(scores) if scores else 1.0

    cells: list[dict[str, Any]] = []
    for i, st in enumerate(cells_acc):
        total_alerts = sum(st.alerts_by_severity.values())
        if st.total_events == 0 and total_alerts == 0:
            level = 0
        else:
            ratio = scores[i] / max(max_score, 1e-6)
            if ratio >= 0.78:
                level = 4
            elif ratio >= 0.50:
                level = 3
            elif ratio >= 0.25:
                level = 2
            else:
                level = 1
        cells.append(
            {
                "index": i,
                "row": i % rows,
                "col": i // rows,
                "ts_start_ms": min_ts + i * cell_span,
                "ts_end_ms": min_ts + (i + 1) * cell_span,
                "total_events": st.total_events,
                "total_alerts": total_alerts,
                "critical": st.alerts_by_severity.get("critical", 0),
                "high": st.alerts_by_severity.get("high", 0),
                "medium": st.alerts_by_severity.get("medium", 0),
                "low": st.alerts_by_severity.get("low", 0),
                "intensity": level,
            }
        )
    return {"rows": rows, "cols": cols, "cells": cells}


def build_overview(
    detector: BehavioralDetector,
    emitter: AlertEmitter,
    observer: TelemetryOverviewObserver,
    started_at_uptime_s: float,
    service: str | None = None,
) -> dict[str, Any]:
    """Build the read-only payload for GET /v1/overview."""
    all_services = sorted(detector.store.services.keys())
    target_services = [service] if service else all_services

    actors: list[ActorState] = []
    events_analyzed = 0
    linked_rotations_count = 0
    for sname in target_services:
        svc = detector.store.services.get(sname)
        if svc is None:
            continue
        events_analyzed += svc.total_events
        linked_rotations_count += svc.linked_rotations_count
        actors.extend(svc.actors.values())
    if not service:
        events_analyzed = max(events_analyzed, detector.events_processed)

    alerts = emitter.query_events(service=service, limit=2000)
    sev_counts: Counter[str] = Counter()
    cat_counts: Counter[str] = Counter()
    if service:
        for a in alerts:
            sev_counts[a.severity] += 1
            for c in a.categories:
                cat_counts[c] += 1
        alerts_emitted = len(alerts)
    else:
        sev_counts.update(detector.alerts_by_severity)
        cat_counts.update(detector.alerts_by_category)
        alerts_emitted = emitter.total_emitted

    actor_type_events: Counter[str] = Counter()
    actor_type_profiles: Counter[str] = Counter()
    flagged_profiles = 0
    veteran_profiles = 0
    for a in actors:
        actor_type_events[a.actor_type] += max(1, a.total_events)
        actor_type_profiles[a.actor_type] += 1
        if a.alert_count > 0 or a.last_risk_score >= 35.0:
            flagged_profiles += 1
        if a.is_veteran(a.last_seen_ms):
            veteran_profiles += 1

    pyramid_snaps = detector.pyramids.snapshot_all(service=service)
    pyramid_campaigns_detected = sum(int(p.get("campaigns_detected", 0) or 0) for p in pyramid_snaps)
    pyramid_hot_buckets_count = sum(len(p.get("hot_buckets") or []) for p in pyramid_snaps)  # type: ignore[arg-type]

    total_type_events = sum(actor_type_events.values()) or 1
    by_actor_type = []
    for atype in ("api_token", "session", "basic_auth", "anonymous"):
        cnt = actor_type_events.get(atype, 0)
        if cnt > 0 or atype in ("api_token", "session", "anonymous"):
            by_actor_type.append(
                {
                    "type": atype,
                    "label": ACTOR_TYPE_LABELS.get(atype, atype),
                    "events": cnt,
                    "profiles": actor_type_profiles.get(atype, 0),
                    "pct": round((cnt / total_type_events) * 100.0, 1) if sum(actor_type_events.values()) else 0.0,
                }
            )

    flagged_events = min(events_analyzed, alerts_emitted)
    benign_events = max(0, events_analyzed - flagged_events)
    denom_ev = max(1, events_analyzed)
    benign_vs_flagged = {
        "benign_events": benign_events,
        "flagged_events": flagged_events,
        "benign_pct": round((benign_events / denom_ev) * 100.0, 2) if events_analyzed else 100.0,
        "flagged_pct": round((flagged_events / denom_ev) * 100.0, 2) if events_analyzed else 0.0,
        "benign_profiles": max(0, len(actors) - flagged_profiles),
        "flagged_profiles": flagged_profiles,
    }

    total_cats = sum(cat_counts.values()) or 1
    by_category = [
        {
            "category": cat,
            "label": CATEGORY_LABELS.get(cat, cat),
            "count": cnt,
            "pct": round((cnt / total_cats) * 100.0, 1),
        }
        for cat, cnt in cat_counts.most_common(10)
    ]

    # Prefer observer buckets if available, else synthesize cleanly from live store windows
    raw_buckets = (
        observer.raw_buckets(service=service)
        if observer.has_data(service=service)
        else _synthesize_buckets_from_state(detector, emitter, service=service)
    )
    time_series = _rebin_series(raw_buckets, target_points=32)
    heatmap = _build_heatmap(raw_buckets, rows=7, cols=24)

    clusters_list = detector.clusters.all_clusters(service=service)
    if service:
        seq_steps = (
            detector.seq_models._by_service[service].train_steps
            if service in detector.seq_models._by_service
            else 0
        )
    else:
        seq_steps = detector.seq_models.total_train_steps()

    return {
        "service_filter": service,
        "services": all_services,
        "kpis": {
            "events_analyzed": events_analyzed,
            "alerts_emitted": alerts_emitted,
            "active_profiles": len(actors),
            "flagged_profiles": flagged_profiles,
            "veteran_profiles": veteran_profiles,
            "linked_rotations_count": linked_rotations_count,
            "pyramid_campaigns_detected": pyramid_campaigns_detected,
            "pyramid_hot_buckets_count": pyramid_hot_buckets_count,
            "active_services": len(target_services),
            "clusters_count": len(clusters_list),
            "avg_process_ms": round(detector.avg_process_ms, 4),
            "uptime_s": round(started_at_uptime_s, 1),
            "sequence_model_steps": seq_steps,
            "severity_counts": {
                "critical": sev_counts.get("critical", 0),
                "high": sev_counts.get("high", 0),
                "medium": sev_counts.get("medium", 0),
                "low": sev_counts.get("low", 0),
            },
        },
        "time_series": time_series,
        "composition": {
            "by_actor_type": by_actor_type,
            "benign_vs_flagged": benign_vs_flagged,
            "by_category": by_category,
        },
        "heatmap": heatmap,
        "recent_alerts": [enrich_alert(a) for a in alerts[:6]],
    }


def _build_normal_summary(actor: ActorState) -> str:
    """Compose a concise plain-English summary of what Oddleaf considers normal for this profile."""
    type_label = ACTOR_TYPE_LABELS.get(actor.actor_type, actor.actor_type)
    if actor.baseline_events < 10:
        return (
            f"Warming up ({actor.baseline_events} trusted events out of {actor.total_events} total). "
            f"Oddleaf is still establishing a baseline for this {type_label} profile and compares it against peer clusters."
        )

    n_ips = len(actor.baseline_ips)
    n_uas = len(actor.baseline_uas)
    med_iat = actor.baseline_median_iat_s()
    iat_text = f"{med_iat:.2f}s median cadence" if med_iat is not None else "variable cadence"
    write_pct = (actor.baseline_write_count / max(1, actor.baseline_events)) * 100.0
    mean_b = actor.baseline_mean_resp_bytes()
    if mean_b >= 1024 * 1024:
        size_text = f"{mean_b / (1024 * 1024):.1f} MB"
    elif mean_b >= 1024:
        size_text = f"{mean_b / 1024:.1f} KB"
    else:
        size_text = f"{int(mean_b)} B"
    cluster_text = f" Peer group: {actor.peer_cluster}." if actor.peer_cluster else ""
    return (
        f"Established {type_label} profile built from {actor.baseline_events:,} trusted baseline requests. "
        f"Typically operates from {n_ips} IP(s) and {n_uas} User-Agent(s) at {iat_text}, "
        f"with {write_pct:.0f}% write mutations and {size_text} average responses.{cluster_text}"
    )


def _describe_regime(regime: OperatingRegime, index: int) -> tuple[str, str]:
    """Produce a plain-English label and description for one clean operating regime (K<=3)."""
    c = regime.centroid
    route_ent = float(c[0]) if len(c) > 0 else 0.0
    burst = float(c[4]) if len(c) > 4 else 0.0
    write_r = float(c[5]) if len(c) > 5 else 0.0
    resp_b = float(c[10]) if len(c) > 10 else 0.0

    if burst >= 0.45:
        label = "Rapid Burst / Assistant Mode"
        desc = "Fast clusters of back-to-back calls (<0.5s apart) typical of an AI assistant, CLI, or scripted workflow."
    elif write_r >= 0.35:
        label = "Active Write Mode"
        desc = "Mutation-heavy activity creating or updating records (POST/PUT/PATCH/DELETE)."
    elif resp_b >= 0.55 and write_r < 0.2:
        label = "Bulk Read / Export Mode"
        desc = "Large response payloads with read-dominant queries such as reports, listings, or exports."
    elif route_ent >= 0.55:
        label = "Interactive Browsing Mode"
        desc = "Organic navigation across a wide variety of API routes with human-like pacing."
    else:
        label = f"Steady Baseline Mode #{index}"
        desc = "Predictable routine API usage with stable endpoints, modest payload sizes, and regular pacing."
    return label, desc


def _build_correlation_summary(
    actor: ActorState,
    linked_tokens_count: int,
    untrusted_ips: list[str],
    pyramid_campaigns: list[dict[str, Any]],
    recon_links: list[dict[str, Any]],
    idor_victims: list[dict[str, Any]],
    verdict_info: dict[str, Any] | None,
) -> str:
    """Plain-English explanation of who this logical profile is and how Oddleaf correlated its activity."""
    parts: list[str] = []
    if actor.is_veteran(actor.last_seen_ms):
        parts.append(
            f"Verified veteran profile ({actor.baseline_events:,} clean requests across sustained history)."
        )
    elif actor.is_low_trust(actor.last_seen_ms):
        parts.append(
            f"Low-trust / freshly observed profile ({actor.baseline_events} clean requests so far; treated strictly by the Inverted Pyramid)."
        )
    else:
        parts.append(
            f"Established profile with {actor.baseline_events:,} clean baseline requests across {len(actor.regimes)} learned clean operating mode(s)."
        )

    if linked_tokens_count > 1:
        parts.append(
            f"Oddleaf linked {linked_tokens_count} rotated credentials into this single logical profile using stable IP, User-Agent family, and header continuity."
        )
    if untrusted_ips:
        parts.append(
            f"Observed activity from {len(untrusted_ips)} untrusted IP(s) outside its established baseline."
        )
    if pyramid_campaigns:
        total_peers = len(
            {
                pa["actor_id"]
                for camp in pyramid_campaigns
                for pa in camp.get("peer_actors", [])
            }
        )
        parts.append(
            f"Participates in {len(pyramid_campaigns)} Inverted Behavior Pyramid campaign bucket(s) alongside {total_peers} correlated peer identity/identities."
        )
    if recon_links:
        parts.append(
            f"Linked to Step-0 API documentation/spec reconnaissance ({len(recon_links)} origin record(s))."
        )
    if idor_victims:
        total_foreign = sum(int(v.get("foreign_ids_count", 0)) for v in idor_victims)
        parts.append(
            f"Accessed {total_foreign} resource ID(s) exclusively owned by {len(idor_victims)} other profile(s)."
        )
    if verdict_info and verdict_info.get("verdict"):
        v_label = str(verdict_info["verdict"]).replace("_", " ")
        parts.append(f"Analyst verdict recorded: {v_label}.")
    return " ".join(parts)


def build_profile_detail(
    detector: BehavioralDetector,
    emitter: AlertEmitter,
    service: str,
    actor_id: str,
) -> dict[str, Any] | None:
    """Build full v0.2.0 Investigation Bundle for GET /v1/profiles/{service}/{actor_id}."""
    svc = detector.store.services.get(service)
    if svc is None:
        return None
    actor = svc.resolve_actor(actor_id)
    if actor is None:
        return None

    # Find peer cluster centroid if assigned
    centroid_dict: dict[str, float] = {}
    cluster_radius: float | None = None
    cluster_member_count: int | None = None
    for c in detector.clusters.all_clusters(service=service):
        if c["label"] == actor.peer_cluster:
            centroid_dict = dict(c.get("centroid") or {})  # type: ignore[arg-type]
            cluster_radius = float(c.get("radius", 0.0))  # type: ignore[arg-type]
            cluster_member_count = int(c.get("member_count", 0))  # type: ignore[arg-type]
            break

    base_vec = vector_to_dict(actor.baseline_vector)
    win_vec = vector_to_dict(actor.window_vector)
    vector_comparison: list[dict[str, Any]] = []
    for name in FEATURE_NAMES:
        label, desc = FEATURE_META.get(name, (name, ""))
        bv = round(float(base_vec.get(name, 0.0)), 4)
        wv = round(float(win_vec.get(name, 0.0)), 4)
        cv = round(float(centroid_dict[name]), 4) if name in centroid_dict else None
        delta = round(wv - bv, 4)
        vector_comparison.append(
            {
                "key": name,
                "label": label,
                "description": desc,
                "baseline": bv,
                "window": wv,
                "cluster_centroid": cv,
                "delta": delta,
                "abs_delta": round(abs(delta), 4),
            }
        )

    # Multi-modal clean operating regimes (K<=3)
    profile_top_routes = [r for r, _ in actor.baseline_route_counts.most_common(3)] or list(
        dict.fromkeys(reversed(actor.recent_routes))
    )[:3]
    regimes_out: list[dict[str, Any]] = []
    for idx, reg in enumerate(actor.regimes, start=1):
        r_label, r_desc = _describe_regime(reg, idx)
        regimes_out.append(
            {
                "index": idx,
                "label": r_label,
                "description": r_desc,
                "count": reg.count,
                "last_seen_ms": reg.last_seen_ms,
                "top_routes": profile_top_routes,
                "centroid": vector_to_dict(reg.centroid),
                "std": {
                    FEATURE_NAMES[j]: round(math.sqrt(max(float(reg.var[j]), 1e-6)), 4)
                    for j in range(min(len(FEATURE_NAMES), len(reg.var)))
                },
            }
        )

    # Top learned Markov transitions (sorted by count descending)
    transitions: list[dict[str, Any]] = []
    for prev_r, next_counter in actor.markov_counts.items():
        total_from = actor.markov_totals.get(prev_r, 0)
        if total_from <= 0:
            continue
        for next_r, cnt in next_counter.items():
            transitions.append(
                {
                    "from_route": prev_r,
                    "to_route": next_r,
                    "count": cnt,
                    "probability": round(cnt / total_from, 4),
                }
            )
    transitions.sort(key=lambda t: (t["count"], t["probability"]), reverse=True)

    # Distinct IDs per (route, slot)
    id_slots = [
        {"route": r, "slot": s, "distinct_count": len(vals)}
        for (r, s), vals in actor.seen_ids_by_slot.items()
    ]
    id_slots.sort(key=lambda x: x["distinct_count"], reverse=True)
    distinct_ids_total = sum(x["distinct_count"] for x in id_slots)

    # Linked rotated tokens (primary first, then sorted rotated tokens)
    linked_tokens_sorted = sorted(
        actor.linked_tokens or {actor.actor_id},
        key=lambda t: (0 if t == actor.actor_id else 1, t),
    )
    linked_tokens = [
        {"token": tok, "is_primary": tok == actor.actor_id}
        for tok in linked_tokens_sorted
    ]

    # Trusted vs untrusted client context (IPs, /24 subnets, UA families, headers, TLS)
    baseline_ips = [
        {"value": k, "subnet": ip_subnet24(k), "count": v, "trusted": True}
        for k, v in actor.baseline_ips.most_common(12)
    ]
    untrusted_ips = sorted(ip for ip in actor.seen_ips if ip not in actor.baseline_ips)
    all_ips = [
        {
            "ip": item["value"],
            "subnet": item["subnet"],
            "trusted": True,
            "baseline_count": item["count"],
        }
        for item in baseline_ips
    ] + [
        {
            "ip": ip,
            "subnet": ip_subnet24(ip),
            "trusted": False,
            "baseline_count": 0,
        }
        for ip in untrusted_ips[:20]
    ]
    baseline_subnets = [{"value": k, "count": v} for k, v in actor.baseline_subnets.most_common(12)]
    seen_subnets = {ip_subnet24(ip) for ip in actor.seen_ips}
    untrusted_subnets = sorted(s for s in seen_subnets if s not in actor.baseline_subnets)

    baseline_uas = [{"value": k, "count": v} for k, v in actor.baseline_uas.most_common(6)]
    untrusted_uas = sorted(ua for ua in actor.seen_uas if ua not in actor.baseline_uas)
    baseline_ua_families = [
        {"value": k, "count": v} for k, v in actor.baseline_ua_families.most_common(8)
    ]
    seen_uafs = {ua_family(ua) for ua in actor.seen_uas if ua}
    untrusted_ua_families = sorted(u for u in seen_uafs if u not in actor.baseline_ua_families)

    untrusted_headers = sorted(h for h in actor.seen_headers if h not in actor.baseline_headers)
    untrusted_tls = sorted(t for t in actor.seen_tls if t not in actor.baseline_tls)

    # Correlated Inverted Behavior Pyramid campaigns this profile participates in
    actor_aliases = set(linked_tokens_sorted) | {actor.actor_id}
    pyramid_campaigns: list[dict[str, Any]] = []
    svc_pyr = detector.pyramids._by_service.get(service)
    if svc_pyr is not None:
        for t_idx in (2, 1, 0):  # Prioritize longer-horizon campaign tiers first
            for bucket in svc_pyr.tiers[t_idx].values():
                actor_hits = [h for h in bucket.hits if h.actor_id in actor_aliases]
                if not actor_hits and bucket.key != f"distributed_drip:{actor.actor_id}":
                    continue
                st = bucket.summary_stats()
                peer_hits: Counter[str] = Counter()
                peer_meta: dict[str, tuple[str, str]] = {}
                peer_subnets: set[str] = set()
                victim_owners: set[str] = set()
                for h in bucket.hits:
                    peer_subnets.add(h.subnet)
                    if h.target_owner:
                        victim_owners.add(h.target_owner)
                    if h.actor_id not in actor_aliases:
                        peer_hits[h.actor_id] += 1
                        if h.actor_id not in peer_meta:
                            peer_meta[h.actor_id] = (h.subnet, h.ua_family)
                peer_actors = []
                for paid, pcnt in peer_hits.most_common(15):
                    pa_state = svc.resolve_actor(paid)
                    sub, uaf = peer_meta.get(paid, ("", ""))
                    peer_actors.append(
                        {
                            "actor_id": paid,
                            "hit_count": pcnt,
                            "subnet": sub,
                            "ua_family": uaf,
                            "risk_score": round(pa_state.last_risk_score, 2) if pa_state else 0.0,
                            "is_low_trust": pa_state.is_low_trust(pa_state.last_seen_ms) if pa_state else True,
                        }
                    )
                pyramid_campaigns.append(
                    {
                        "tier": TIER_NAMES[t_idx],
                        "kind": bucket.kind,
                        "key": bucket.key,
                        "route_template": bucket.route_template,
                        "cusum": st["cusum"],
                        "total_hits": st["total_hits"],
                        "actor_hit_count": len(actor_hits),
                        "distinct_actors": st["distinct_actors"],
                        "low_trust_actors": st["low_trust_actors"],
                        "distinct_subnets": st["distinct_subnets"],
                        "low_trust_subnets": st["low_trust_subnets"],
                        "distinct_target_ids": st["distinct_target_ids"],
                        "distinct_target_owners": st["distinct_target_owners"],
                        "fingerprint_cohesion": st["fingerprint_cohesion"],
                        "peer_actors": peer_actors,
                        "peer_subnets": sorted(peer_subnets)[:20],
                        "victim_owners": sorted(victim_owners)[:12],
                    }
                )
        pyramid_campaigns.sort(key=lambda c: (float(c["cusum"]), int(c["distinct_subnets"])), reverse=True)

    # Step-0 Recon origin links involving this profile or any of its observed IPs
    recon_links: list[dict[str, Any]] = []
    seen_recon_keys: set[tuple[str, str]] = set()
    actor_rec = svc.recon_by_actor.get(actor.actor_id)
    if actor_rec is not None and actor_rec.hits:
        fast_s, has_spec, med_gap, _ = actor_rec.kinematics()
        seen_recon_keys.add(("actor", actor.actor_id))
        recon_links.append(
            {
                "source_type": "actor",
                "source_key": actor.actor_id,
                "recon_paths": list(dict.fromkeys(p for _, p in actor_rec.hits))[:8],
                "recon_hit_count": len(actor_rec.hits),
                "last_recon_ms": actor_rec.last_recon_ms,
                "post_recon_api_reqs": actor_rec.post_recon_api_reqs,
                "post_recon_unique_routes": len(actor_rec.post_recon_routes),
                "post_recon_4xx": actor_rec.post_recon_4xx,
                "post_recon_routes": sorted(actor_rec.post_recon_routes)[:8],
                "fast_scrape": fast_s,
                "has_machine_spec": has_spec,
                "median_doc_gap_s": round(med_gap, 2) if med_gap is not None else None,
            }
        )
    for ip in sorted(actor.seen_ips):
        ip_rec = svc.recon_by_ip.get(ip)
        if ip_rec is None or not ip_rec.hits or ("ip", ip) in seen_recon_keys:
            continue
        fast_s, has_spec, med_gap, _ = ip_rec.kinematics()
        seen_recon_keys.add(("ip", ip))
        recon_links.append(
            {
                "source_type": "ip",
                "source_key": ip,
                "recon_paths": list(dict.fromkeys(p for _, p in ip_rec.hits))[:8],
                "recon_hit_count": len(ip_rec.hits),
                "last_recon_ms": ip_rec.last_recon_ms,
                "post_recon_api_reqs": ip_rec.post_recon_api_reqs,
                "post_recon_unique_routes": len(ip_rec.post_recon_routes),
                "post_recon_4xx": ip_rec.post_recon_4xx,
                "post_recon_routes": sorted(ip_rec.post_recon_routes)[:8],
                "fast_scrape": fast_s,
                "has_machine_spec": has_spec,
                "median_doc_gap_s": round(med_gap, 2) if med_gap is not None else None,
            }
        )

    # Cross-Actor IDOR victims touched by this profile (and any intruders who touched this profile's IDs)
    victim_ids: dict[str, set[tuple[str, str, str]]] = defaultdict(set)
    victim_routes: dict[str, set[str]] = defaultdict(set)
    victim_last_ts: dict[str, int] = {}
    for we in actor.window:
        for owner_key, owner_id in we.cross_actor_hits:
            victim_ids[owner_id].add(owner_key)
            victim_routes[owner_id].add(owner_key[0])
            victim_last_ts[owner_id] = max(victim_last_ts.get(owner_id, 0), we.timestamp_ms)
    idor_victims = [
        {
            "owner_actor_id": oid,
            "foreign_ids_count": len(keys),
            "sample_routes": sorted(victim_routes[oid])[:6],
            "last_seen_ms": victim_last_ts.get(oid, 0),
        }
        for oid, keys in sorted(victim_ids.items(), key=lambda kv: len(kv[1]), reverse=True)
    ]

    intruder_ids: dict[str, set[tuple[str, str, str]]] = defaultdict(set)
    intruder_routes: dict[str, set[str]] = defaultdict(set)
    for other in svc.actors.values():
        if other.actor_id == actor.actor_id:
            continue
        for we in other.window:
            for owner_key, owner_id in we.cross_actor_hits:
                if owner_id == actor.actor_id:
                    intruder_ids[other.actor_id].add(owner_key)
                    intruder_routes[other.actor_id].add(owner_key[0])
    idor_intruders = [
        {
            "intruder_actor_id": iid,
            "foreign_ids_count": len(keys),
            "sample_routes": sorted(intruder_routes[iid])[:6],
        }
        for iid, keys in sorted(intruder_ids.items(), key=lambda kv: len(kv[1]), reverse=True)
    ]

    # Correlated Request Timeline (last 40 newest first) + backwards-compatible recent_window (last 15)
    request_timeline: list[dict[str, Any]] = []
    for we in list(actor.window)[-40:][::-1]:
        is_untrusted_ip = bool(actor.baseline_ips) and (we.client_ip not in actor.baseline_ips)
        is_4xx = 400 <= we.status_code < 500
        is_5xx = we.status_code >= 500
        owners_hit = sorted({owner_id for _, owner_id in we.cross_actor_hits})
        tags: list[str] = []
        if is_4xx:
            tags.append("4xx")
        if is_5xx:
            tags.append("5xx")
        if owners_hit:
            tags.append("Foreign ID")
        if we.is_recon:
            tags.append("Doc/Recon")
        if is_untrusted_ip:
            tags.append("Untrusted IP")
        if we.novel_id_count > 0:
            tags.append(f"+{we.novel_id_count} Novel ID")
        request_timeline.append(
            {
                "timestamp_ms": we.timestamp_ms,
                "method": we.method,
                "route_template": we.route_template,
                "status_code": we.status_code,
                "resp_bytes": we.resp_bytes,
                "latency_ms": round(we.latency_ms, 2),
                "client_ip": we.client_ip,
                "subnet": ip_subnet24(we.client_ip),
                "user_agent": we.user_agent,
                "ua_family": ua_family(we.user_agent),
                "is_recon": we.is_recon,
                "is_untrusted_ip": is_untrusted_ip,
                "novel_id_count": we.novel_id_count,
                "total_id_count": we.total_id_count,
                "cross_actor_hits_count": len(we.cross_actor_hits),
                "cross_actor_owners": owners_hit,
                "tags": tags,
            }
        )
    recent_window = request_timeline[:15]

    # Match alerts across the primary profile ID and all linked rotated tokens
    all_svc_alerts = emitter.query_events(service=service, limit=500)
    actor_alerts = [
        a
        for a in all_svc_alerts
        if a.actor_id in actor_aliases
        or str((a.signals or {}).get("logical_profile_id", "")) == actor.actor_id
    ][:30]

    verdict_info = detector.profile_verdicts.get((actor.service, actor.actor_id))
    unlinked_edges = list(detector.unlinked_edges.get((actor.service, actor.actor_id), []))

    is_veteran = actor.is_veteran(actor.last_seen_ms)
    is_low_trust = actor.is_low_trust(actor.last_seen_ms)
    prob_w = actor.probation_weight(actor.last_seen_ms)
    if actor.actor_type == "anonymous":
        trust_tier = "anonymous"
    elif is_veteran:
        trust_tier = "veteran"
    elif actor.freshly_provisioned or prob_w > 0.0 or actor.baseline_events < 25:
        trust_tier = "probation"
    else:
        trust_tier = "established"

    idor_edges: list[dict[str, Any]] = [
        {
            "direction": "outgoing",
            "peer_actor_id": v["owner_actor_id"],
            "foreign_ids_count": v["foreign_ids_count"],
            "sample_routes": v["sample_routes"],
            "last_seen_ms": v["last_seen_ms"],
        }
        for v in idor_victims[:15]
    ] + [
        {
            "direction": "incoming",
            "peer_actor_id": intr["intruder_actor_id"],
            "foreign_ids_count": intr["foreign_ids_count"],
            "sample_routes": intr["sample_routes"],
            "last_seen_ms": actor.last_seen_ms,
        }
        for intr in idor_intruders[:15]
    ]

    if actor.baseline_route_counts:
        top_routes_out = [
            {"route": r, "count": c} for r, c in actor.baseline_route_counts.most_common(10)
        ]
    else:
        win_rt_counts = Counter(we.route_template for we in actor.window)
        top_routes_out = [{"route": r, "count": c} for r, c in win_rt_counts.most_common(10)]

    base_n = max(1, actor.baseline_events)
    write_ratio = round(actor.baseline_write_count / base_n, 4) if actor.baseline_events else 0.0

    correlation_summary = _build_correlation_summary(
        actor=actor,
        linked_tokens_count=len(linked_tokens),
        untrusted_ips=untrusted_ips,
        pyramid_campaigns=pyramid_campaigns,
        recon_links=recon_links,
        idor_victims=idor_victims,
        verdict_info=verdict_info,
    )

    return {
        "service": actor.service,
        "actor_id": actor.actor_id,
        "requested_actor_id": actor_id,
        "actor_type": actor.actor_type,
        "actor_type_label": ACTOR_TYPE_LABELS.get(actor.actor_type, actor.actor_type),
        "status": _actor_status(actor),
        "is_veteran": is_veteran,
        "is_low_trust": is_low_trust,
        "trust_tier": trust_tier,
        "verified_principal_id": actor.verified_principal_id,
        "principal_kind": actor.principal_kind,
        "credential_ids": sorted(actor.credential_ids),
        "session_ids": sorted(actor.session_ids),
        "heuristic_linked_tokens": sorted(actor.heuristic_linked_tokens),
        "verified_role": (
            (actor.last_verified_identity_summary["roles"][0] if actor.last_verified_identity_summary.get("roles") else None)
            if actor.last_verified_identity_summary
            else None
        ),
        "tenant_org_hash": (
            actor.last_verified_identity_summary.get("active_tenant")
            if actor.last_verified_identity_summary
            else None
        ),
        "last_verified_identity": actor.last_verified_identity_summary,
        "seen_ips": sorted(actor.seen_ips)[:25],
        "seen_uas": sorted(actor.seen_uas)[:12],
        "verdict": verdict_info,
        "unlinked_edges": unlinked_edges,
        "linked_tokens": linked_tokens,
        "linked_tokens_count": len(linked_tokens),
        "regimes": regimes_out,
        "regimes_count": len(regimes_out),
        "peer_cluster": actor.peer_cluster,
        "cluster_archetype": extract_archetype(actor.peer_cluster),
        "cluster_description": describe_archetype(actor.peer_cluster),
        "cluster_radius": cluster_radius,
        "cluster_member_count": cluster_member_count,
        "first_seen_ms": actor.first_seen_ms,
        "last_seen_ms": actor.last_seen_ms,
        "total_events": actor.total_events,
        "baseline_events": actor.baseline_events,
        "window_events": len(actor.window),
        "alert_count": actor.alert_count,
        "risk_score": round(actor.last_risk_score, 2),
        "suspicion": round(actor.suspicion, 2),
        "self_vector_distance": round(actor.self_vector_distance, 4),
        "peer_vector_distance": round(actor.peer_vector_distance, 4),
        "rolling_markov_surprisal": round(actor.rolling_markov_surprisal, 4),
        "rolling_sequence_surprisal": round(actor.rolling_seq_surprisal, 4),
        "normal_summary": _build_normal_summary(actor),
        "correlation_summary": correlation_summary,
        "identity_context": {
            "baseline_ips": baseline_ips,
            "untrusted_ips": untrusted_ips[:20],
            "all_ips": all_ips,
            "seen_ips_count": len(actor.seen_ips),
            "baseline_subnets": baseline_subnets,
            "untrusted_subnets": untrusted_subnets[:20],
            "baseline_uas": baseline_uas,
            "untrusted_uas": untrusted_uas[:10],
            "seen_uas_count": len(actor.seen_uas),
            "baseline_ua_families": baseline_ua_families,
            "untrusted_ua_families": untrusted_ua_families[:10],
            "baseline_headers": [{"value": k, "count": v} for k, v in actor.baseline_headers.most_common(5)],
            "untrusted_headers": untrusted_headers[:8],
            "seen_headers_count": len(actor.seen_headers),
            "baseline_tls": [{"value": k, "count": v} for k, v in actor.baseline_tls.most_common(5)],
            "untrusted_tls": untrusted_tls[:8],
            "seen_tls_count": len(actor.seen_tls),
        },
        "cadence_and_mix": {
            "baseline_median_iat_s": (
                round(actor.baseline_median_iat_s(), 3)
                if actor.baseline_median_iat_s() is not None
                else None
            ),
            "baseline_mean_resp_bytes": round(actor.baseline_mean_resp_bytes(), 1),
            "baseline_max_resp_bytes": actor.baseline_resp_bytes_max,
            "write_ratio": write_ratio,
            "read_ratio": round(1.0 - write_ratio, 4) if actor.baseline_events else 0.0,
            "error_4xx_rate": round(actor.baseline_4xx_count / base_n, 4) if actor.baseline_events else 0.0,
            "error_5xx_rate": round(actor.baseline_5xx_count / base_n, 4) if actor.baseline_events else 0.0,
            "distinct_ids_total": distinct_ids_total,
            "distinct_id_slots": id_slots[:10],
        },
        "pyramid_campaigns": pyramid_campaigns[:15],
        "recon_links": recon_links[:10],
        "idor_victims": idor_victims[:15],
        "idor_intruders": idor_intruders[:15],
        "idor_edges": idor_edges,
        "vector_comparison": vector_comparison,
        "markov_transitions": transitions[:15],
        "top_routes": top_routes_out,
        "recent_routes": list(actor.recent_routes),
        "request_timeline": request_timeline,
        "recent_window": recent_window,
        "recent_alerts": [enrich_alert(a) for a in actor_alerts],
    }


def _collect_service_connections(
    sname: str,
    svc: ServiceState,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Read-only extraction of Step-0 recon bridges and cross-actor IDOR ownership maps."""
    recon_bridges: list[dict[str, Any]] = []

    def _actor_brief(aid: str) -> dict[str, Any]:
        a = svc.actors.get(aid)
        if a is None:
            return {"actor_id": aid, "actor_type": "unknown", "risk_score": 0.0, "alert_count": 0}
        return {
            "actor_id": a.actor_id,
            "actor_type": a.actor_type,
            "peer_cluster": a.peer_cluster,
            "risk_score": round(a.last_risk_score, 2),
            "alert_count": a.alert_count,
        }

    for ip, rec in svc.recon_by_ip.items():
        if not rec.hits:
            continue
        paths = list(dict.fromkeys(p for _, p in rec.hits))
        linked_ids = sorted(svc.ip_to_actors.get(ip, set()))
        fast_s, has_spec, _, _ = rec.kinematics()
        recon_bridges.append(
            {
                "service": sname,
                "source_type": "ip",
                "source_key": ip,
                "recon_paths": paths[:8],
                "recon_hit_count": len(rec.hits),
                "last_recon_ms": rec.last_recon_ms,
                "post_recon_api_reqs": rec.post_recon_api_reqs,
                "post_recon_unique_routes": len(rec.post_recon_routes),
                "post_recon_4xx": rec.post_recon_4xx,
                "fast_scrape": fast_s,
                "has_machine_spec": has_spec,
                "post_recon_routes": sorted(rec.post_recon_routes)[:8],
                "linked_actors": [_actor_brief(aid) for aid in linked_ids[:10]],
            }
        )

    # Also include actor-keyed recon records not already covered by an IP with the exact actor
    covered_actors = {
        la["actor_id"] for b in recon_bridges for la in b["linked_actors"]
    }
    for aid, rec in svc.recon_by_actor.items():
        if not rec.hits or aid in covered_actors:
            continue
        paths = list(dict.fromkeys(p for _, p in rec.hits))
        fast_s, has_spec, _, _ = rec.kinematics()
        recon_bridges.append(
            {
                "service": sname,
                "source_type": "actor",
                "source_key": aid,
                "recon_paths": paths[:8],
                "recon_hit_count": len(rec.hits),
                "last_recon_ms": rec.last_recon_ms,
                "post_recon_api_reqs": rec.post_recon_api_reqs,
                "post_recon_unique_routes": len(rec.post_recon_routes),
                "post_recon_4xx": rec.post_recon_4xx,
                "fast_scrape": fast_s,
                "has_machine_spec": has_spec,
                "post_recon_routes": sorted(rec.post_recon_routes)[:8],
                "linked_actors": [_actor_brief(aid)],
            }
        )

    # Cross-actor ID ownership summary & shared-resource exclusions
    total_tracked = len(svc.id_owners)
    exclusive_count = 0
    shared_count = 0
    shared_by_slot: Counter[tuple[str, str]] = Counter()
    shared_max_owners: dict[tuple[str, str], int] = {}

    for (route, slot, _val_hash), owners in svc.id_owners.items():
        n_own = len(owners)
        if 1 <= n_own <= 2:
            exclusive_count += 1
        elif n_own >= 3:
            shared_count += 1
            key = (route, slot)
            shared_by_slot[key] += 1
            shared_max_owners[key] = max(shared_max_owners.get(key, 0), n_own)

    shared_examples = [
        {
            "service": sname,
            "route_template": r,
            "slot": s,
            "shared_ids_count": cnt,
            "max_distinct_actors": shared_max_owners.get((r, s), 3),
        }
        for (r, s), cnt in shared_by_slot.most_common(8)
    ]

    # Active cross-actor IDOR crossings from actor windows
    edge_ids: dict[tuple[str, str], set[tuple[str, str, str]]] = defaultdict(set)
    edge_routes: dict[tuple[str, str], set[str]] = defaultdict(set)
    edge_last_ts: dict[tuple[str, str], int] = {}

    for actor in svc.actors.values():
        for we in actor.window:
            for owner_key, owner_id in we.cross_actor_hits:
                pair = (actor.actor_id, owner_id)
                edge_ids[pair].add(owner_key)
                edge_routes[pair].add(owner_key[0])
                edge_last_ts[pair] = max(edge_last_ts.get(pair, 0), we.timestamp_ms)

    idor_edges: list[dict[str, Any]] = []
    for (intruder_id, owner_id), hit_keys in edge_ids.items():
        intr = svc.actors.get(intruder_id)
        own = svc.actors.get(owner_id)
        idor_edges.append(
            {
                "service": sname,
                "intruder_actor_id": intruder_id,
                "intruder_type": intr.actor_type if intr else "unknown",
                "intruder_risk": round(intr.last_risk_score, 2) if intr else 0.0,
                "owner_actor_id": owner_id,
                "owner_type": own.actor_type if own else "unknown",
                "foreign_ids_count": len(hit_keys),
                "sample_routes": sorted(edge_routes[(intruder_id, owner_id)])[:5],
                "last_seen_ms": edge_last_ts.get((intruder_id, owner_id), 0),
            }
        )

    idor_summary = {
        "total_tracked_ids": total_tracked,
        "exclusive_owner_ids": exclusive_count,
        "shared_excluded_ids": shared_count,
    }
    return recon_bridges, idor_summary, idor_edges, shared_examples


def build_connections(
    detector: BehavioralDetector,
    service: str | None = None,
) -> dict[str, Any]:
    """Build read-only correlation & Layer-3 telemetry payload for GET /v1/connections."""
    target_services = [service] if service else sorted(detector.store.services.keys())

    all_recon: list[dict[str, Any]] = []
    all_idor_edges: list[dict[str, Any]] = []
    all_shared_examples: list[dict[str, Any]] = []
    total_tracked = 0
    total_exclusive = 0
    total_shared = 0
    linked_rotations_count = 0

    for sname in target_services:
        svc = detector.store.services.get(sname)
        if svc is None:
            continue
        r_bridges, id_sum, i_edges, sh_ex = _collect_service_connections(sname, svc)
        all_recon.extend(r_bridges)
        all_idor_edges.extend(i_edges)
        all_shared_examples.extend(sh_ex)
        total_tracked += id_sum["total_tracked_ids"]
        total_exclusive += id_sum["exclusive_owner_ids"]
        total_shared += id_sum["shared_excluded_ids"]
        linked_rotations_count += svc.linked_rotations_count

    all_recon.sort(
        key=lambda x: (x["post_recon_unique_routes"], x["post_recon_api_reqs"], x["last_recon_ms"]),
        reverse=True,
    )
    all_idor_edges.sort(key=lambda x: (x["foreign_ids_count"], x["intruder_risk"]), reverse=True)
    all_shared_examples.sort(key=lambda x: x["shared_ids_count"], reverse=True)

    # Layer-3 Neural Sequence Model telemetry per service
    seq_services = (
        [service] if (service and service in detector.seq_models._by_service)
        else sorted(detector.seq_models._by_service.keys())
    )
    seq_models_info: list[dict[str, Any]] = []
    for sname in seq_services:
        model = detector.seq_models._by_service.get(sname)
        if model is None:
            continue
        svc = detector.store.services.get(sname)
        std = round(max(math.sqrt(max(model.surprisal_var, 1e-4)), 1.0), 4)
        ready = model.train_steps >= model.warmup_steps
        warmup_pct = round(min(100.0, (model.train_steps / max(1, model.warmup_steps)) * 100.0), 1)

        actor_rows: list[dict[str, Any]] = []
        vals: list[float] = []
        for aid, roll in model._actor_rolling.items():
            vals.append(float(roll))
            z = (float(roll) - model.surprisal_mean) / std if ready else 0.0
            st = svc.actors.get(aid) if svc else None
            actor_rows.append(
                {
                    "actor_id": aid,
                    "rolling_surprisal": round(float(roll), 3),
                    "zscore": round(z, 2),
                    "peer_cluster": st.peer_cluster if st else None,
                    "risk_score": round(st.last_risk_score, 2) if st else 0.0,
                }
            )
        actor_rows.sort(key=lambda r: r["rolling_surprisal"], reverse=True)

        # Build 10-bin surprisal distribution histogram
        histogram: list[dict[str, Any]] = []
        if vals:
            lo = min(0.0, min(vals))
            hi = max(lo + 1.0, max(vals) + 0.01)
            n_bins = 10
            step = (hi - lo) / n_bins
            counts = [0] * n_bins
            for v in vals:
                idx = min(n_bins - 1, max(0, int((v - lo) / step)))
                counts[idx] += 1
            for i in range(n_bins):
                histogram.append(
                    {
                        "bin_start": round(lo + i * step, 2),
                        "bin_end": round(lo + (i + 1) * step, 2),
                        "count": counts[i],
                    }
                )

        seq_models_info.append(
            {
                "service": sname,
                "ready": ready,
                "train_steps": model.train_steps,
                "warmup_steps": model.warmup_steps,
                "warmup_pct": warmup_pct,
                "active_routes": model.active_routes,
                "max_routes": model.max_routes,
                "embed_dim": model.dim,
                "rolling_window": model.rolling_window,
                "surprisal_mean": round(model.surprisal_mean, 4),
                "surprisal_std": std,
                "tracked_actors": len(model._actor_rolling),
                "avg_process_ms": round(detector.avg_process_ms, 4),
                "histogram": histogram,
                "top_actors": actor_rows[:12],
            }
        )

    # Enrich Inverted Pyramid snapshots (read-only) with sample participating actors for click-through investigation
    pyramids_raw = detector.pyramids.snapshot_all(service=service)
    pyramids_out: list[dict[str, Any]] = []
    tier_name_to_idx = {name: idx for idx, name in enumerate(TIER_NAMES)}
    for psnap in pyramids_raw:
        sname = str(psnap.get("service", ""))
        svc_pyr = detector.pyramids._by_service.get(sname)
        enriched_hot: list[dict[str, Any]] = []
        for hb in psnap.get("hot_buckets") or []:  # type: ignore[union-attr]
            hb_copy = dict(hb)
            sample_actors: list[str] = []
            if svc_pyr is not None:
                t_idx = tier_name_to_idx.get(str(hb.get("tier", "")), 0)
                bucket = svc_pyr.tiers[t_idx].get(str(hb.get("key", "")))
                if bucket is not None:
                    seen_a: list[str] = []
                    for h in reversed(bucket.hits):
                        if h.actor_id not in seen_a:
                            seen_a.append(h.actor_id)
                        if len(seen_a) >= 6:
                            break
                    sample_actors = seen_a
            hb_copy["sample_actors"] = sample_actors
            enriched_hot.append(hb_copy)
        pyramids_out.append({**psnap, "hot_buckets": enriched_hot})

    return {
        "service_filter": service,
        "linked_rotations_count": linked_rotations_count,
        "pyramids": pyramids_out,
        "step0_bridges": all_recon[:40],
        "idor": {
            "summary": {
                "total_tracked_ids": total_tracked,
                "exclusive_owner_ids": total_exclusive,
                "shared_excluded_ids": total_shared,
                "active_cross_actor_edges": len(all_idor_edges),
            },
            "cross_actor_edges": all_idor_edges[:40],
            "shared_resource_examples": all_shared_examples[:10],
        },
        "sequence_models": seq_models_info,
    }


def owner_activity(
    rows: list[dict[str, Any]],
    cited_id: str,
    detector: BehavioralDetector,
) -> dict[str, Any] | None:
    """Compare observed ownership in one session to prior retained sessions.

    Rows are time-ordered and already restricted to the same service and actor.
    Use immutable verification at request time, never a current profile or an
    inferred customer ID. This is investigation context only, independent of scoring.
    """
    anchor = detector.get_event_identity_decision(cited_id)
    if not anchor or not (anchor.principal_id and anchor.session_id and anchor.active_tenant):
        return None

    sessions: dict[str, list[tuple[int, str]]] = {}
    seen = set()
    for row in rows:
        event_id = row["event_id"]
        if event_id in seen or not 200 <= row["status_code"] < 300:
            continue
        decision = detector.get_event_identity_decision(event_id)
        if (
            not decision or not decision.collector_authenticated
            or not decision.authentication_confirmed or decision.tenant_status != "present"
            or decision.service != anchor.service or decision.source_id != anchor.source_id
            or decision.trust_domain != anchor.trust_domain
            or decision.principal_id != anchor.principal_id
            or decision.active_tenant != anchor.active_tenant
            or decision.event_timestamp_ms != row["timestamp_ms"]
            or not decision.session_id or not decision.resource_owner_tenant
            or decision.resource_owner_tenant != row.get("resource_owner_tenant")
        ):
            continue
        seen.add(event_id)
        sessions.setdefault(decision.session_id, []).append(
            (row["timestamp_ms"], decision.resource_owner_tenant)
        )
    if cited_id not in seen:
        return None

    current = sessions.pop(anchor.session_id)
    count = len({owner for _, owner in current})
    if count < 2:
        return None
    start = current[0][0]
    prior = sorted(
        (entries[-1][0], len({owner for _, owner in entries}))
        for entries in sessions.values() if entries[-1][0] < start
    )
    return {
        "owners": count,
        "span_ms": current[-1][0] - start,
        "previous": [n for _, n in prior[-10:]],
    }
