"""v0.6.0 Self-Calibrating Behavioral Anomaly Detector + Inverted Behavior Map CUSUM Pyramid.

Thin stateful orchestrator delegating scoring to the unified log-odds evidence-bits combiner
(`oddleaf_engine.evidence`), self-defining Log-MAD + Conformal + Canary calibration to
`oddleaf_engine.calibration`, and onboarding/cohort state to `oddleaf_engine.store`:
- Self-Defining Per-Route Log-MAD + Quorum Anti-Poisoning + Empirical Bayes Shrinkage
- Two-Sided Conformal FPR Control + 5-Canary Synthetic Self-Grader + Offline Prior Export/Load
- Learned Clean Onboarding Prior (`OnboardingCohortModel`, zero-config SPA/viral surge safe)
- Cohort/Role-Conditioned Baselines + Optional Passive JWT Context + Static `oddleaf.yaml` Policy
- Multi-modal clean operating regimes (K<=3) + veteran-weighted deploy-shift discounting
- Precision-gated Inverted Behavior Map CUSUM Pyramid (Tracks 1-5)
- Layer-3 online self-supervised factored sequence surprisal

INVARIANT: Flagged or >=4.0-bit events MUST NEVER auto-absorb into clean baselines,
Log-MAD distributions, conformal reservoirs, operating regimes, onboarding cohorts, or veteran tables.
Strictly emit-only: never drops, delays, or mutates traffic.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from oddleaf_engine.calibration import CalibrationManager, ServiceEmpiricalModel
from oddleaf_engine.evidence import (
    EMIT_BITS_THRESHOLD,
    SEVERITY_RANK,
    EventEvaluationContext,
    evaluate_evidence,
    recommend_action,
)
from oddleaf_engine.features import (
    PeerClusterManager,
    compute_baseline_vector,
    compute_window_vector,
    min_regime_distance,
    update_clean_regimes,
    vector_to_dict,
)
from oddleaf_engine.identity_trust import (
    CollectorBinding,
    ResolvedIdentityDecision,
    SourceRegistry,
    resolve_event_identity,
)
from oddleaf_engine.inverted_pyramid import InvertedPyramidManager, ip_subnet24
from oddleaf_engine.policy import OddleafPolicy, load_policy
from oddleaf_engine.schemas import AlertEvent, TelemetryEvent
from oddleaf_engine.sequence_model import SequenceModelManager
from oddleaf_engine.store import (
    WRITE_METHODS,
    ActorState,
    BehavioralStore,
    ServiceState,
    WindowEvent,
    classify_anon_provision_event,
    is_recon_event,
    ua_family,
)

# Generic, environment-agnostic REST sensitivity tokens (NEVER app-specific paths!)
HIGH_SENSITIVITY_TOKENS = frozenset(
    {
        "admin", "admins", "root", "system", "superuser", "superusers",
        "token", "tokens", "key", "keys", "apikey", "apikeys",
        "secret", "secrets", "credential", "credentials", "oauth", "auth",
        "role", "roles", "permission", "permissions", "audit", "config", "settings",
    }
)
MEDIUM_SENSITIVITY_TOKENS = frozenset(
    {
        "export", "exports", "dump", "backup", "backups", "download", "bulk", "batch",
        "user", "users", "account", "accounts", "invoice", "invoices",
        "billing", "payment", "payments", "customer", "customers",
    }
)

_SEGMENT_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def compute_blast_radius(event: TelemetryEvent, policy: OddleafPolicy | None = None) -> float:
    """Generic, environment-agnostic endpoint sensitivity / blast-radius multiplier [1.0, 2.5]."""
    mult = 1.0
    method = event.method.upper()
    if method == "DELETE":
        mult *= 1.50
    elif method in ("PUT", "PATCH"):
        mult *= 1.25
    elif method == "POST":
        mult *= 1.10

    tokens = {t for t in _SEGMENT_SPLIT_RE.split(event.route_template.lower()) if t}
    if tokens & HIGH_SENSITIVITY_TOKENS or (policy and policy.is_extra_sensitive_route(event.route_template)):
        mult *= 1.40
    elif tokens & MEDIUM_SENSITIVITY_TOKENS:
        mult *= 1.22

    if event.resp_bytes >= 500_000:
        mult *= 1.35
    elif event.resp_bytes >= 100_000:
        mult *= 1.18

    return round(min(2.5, mult), 3)


@dataclass
class DetectorConfig:
    window_ms: int = 300_000
    recon_ttl_ms: int = 900_000
    suspicion_half_life_s: float = 180.0
    emit_risk_threshold: float = 35.0
    emit_bits_threshold: float = EMIT_BITS_THRESHOLD
    cooldown_ms: int = 15_000
    enable_inverted_pyramid: bool = True
    policy: OddleafPolicy | None = None
    priors_path: str | Path | None = None
    deployment_id: str = "default"
    source_registry: SourceRegistry | None = None
    default_collector_binding: CollectorBinding | None = None


class BehavioralDetector:
    """v0.6.0 Self-Calibrating Unified Evidence-Bits Behavioral Detector + Inverted Pyramid."""

    def __init__(
        self,
        config: DetectorConfig | None = None,
        *,
        source_registry: SourceRegistry | None = None,
        default_collector_binding: CollectorBinding | None = None,
    ) -> None:
        self.config = config or DetectorConfig()
        self.policy = self.config.policy if self.config.policy is not None else load_policy()
        self.deployment_id: str = self.config.deployment_id or "default"
        self.source_registry: SourceRegistry = (
            source_registry or self.config.source_registry or SourceRegistry()
        )
        self.default_collector_binding: CollectorBinding | None = (
            default_collector_binding
            if default_collector_binding is not None
            else self.config.default_collector_binding
        )
        self.store = BehavioralStore(
            window_ms=self.config.window_ms,
            recon_ttl_ms=self.config.recon_ttl_ms,
            policy=self.policy,
        )
        self.clusters = PeerClusterManager()
        self.seq_models = SequenceModelManager()
        self.pyramids = InvertedPyramidManager()
        self.calibration = CalibrationManager(policy=self.policy.calibration)

        self.profile_verdicts: dict[tuple[str, str], dict[str, object]] = {}
        self.unlinked_edges: dict[tuple[str, str], list[dict[str, object]]] = {}
        self._route_first_clean_ms: dict[tuple[str, str, str], int] = {}
        self._event_identity_decisions: OrderedDict[str, ResolvedIdentityDecision] = OrderedDict()
        self._max_event_identity_cache: int = 8_000

        # Restart checkpoint telemetry
        self.priors_checkpoint_path: str | None = None
        self.priors_last_exported_at_ms: int | None = None
        self.priors_last_loaded_at_ms: int | None = None
        self.priors_snapshot_exported_at_ms: int | None = None
        self.priors_restored_actors_count: int = 0
        self.priors_forgotten_actors_count: int = 0
        self.priors_quarantined_legacy_actors_count: int = 0

        self.events_processed: int = 0
        self.alerts_generated: int = 0
        self.alerts_by_severity: Counter[str] = Counter()
        self.alerts_by_category: Counter[str] = Counter()
        self._total_process_ms: float = 0.0

        raw_priors = self.config.priors_path or self.policy.calibration.priors_path
        if raw_priors:
            p = Path(raw_priors)
            self.priors_checkpoint_path = str(p)
            if p.is_file():
                self.load_priors(p)

    def reset(self) -> None:
        self.store.reset()
        self.clusters.reset()
        self.seq_models.reset()
        self.pyramids.reset()
        self.calibration.reset()
        self.profile_verdicts.clear()
        self.unlinked_edges.clear()
        self._route_first_clean_ms.clear()
        self._event_identity_decisions.clear()
        self.events_processed = 0
        self.alerts_generated = 0
        self.alerts_by_severity.clear()
        self.alerts_by_category.clear()
        self._total_process_ms = 0.0

    def record_event_identity_decision(self, decision: ResolvedIdentityDecision) -> None:
        self._event_identity_decisions[decision.event_id] = decision
        self._event_identity_decisions.move_to_end(decision.event_id)
        while len(self._event_identity_decisions) > self._max_event_identity_cache:
            self._event_identity_decisions.popitem(last=False)

    def get_event_identity_decision(self, event_id: str) -> ResolvedIdentityDecision | None:
        return self._event_identity_decisions.get(event_id)

    def checkpoint_status(self) -> dict[str, object]:
        now_ms = int(time.time() * 1000)
        ref_ts = self.priors_last_exported_at_ms or self.priors_snapshot_exported_at_ms
        age_s = round(max(0.0, (now_ms - ref_ts) / 1000.0), 2) if ref_ts is not None else None
        return {
            "checkpoint_path": self.priors_checkpoint_path,
            "snapshot_exported_at_ms": self.priors_snapshot_exported_at_ms,
            "last_exported_at_ms": self.priors_last_exported_at_ms,
            "last_loaded_at_ms": self.priors_last_loaded_at_ms,
            "snapshot_age_s": age_s,
            "restored_actor_count": self.priors_restored_actors_count,
            "forgotten_actor_count": self.priors_forgotten_actors_count,
            "quarantined_legacy_actor_count": self.priors_quarantined_legacy_actors_count,
        }

    def calibration_snapshot(self, service: str | None = None) -> dict[str, object]:
        snap = self.calibration.snapshot_all(service=service)
        snap["checkpoint"] = self.checkpoint_status()
        return snap

    def _export_one_service_priors(
        self,
        svc_name: str,
        *,
        max_actors: int = 2048,
        max_pyramid_buckets: int = 512,
    ) -> dict[str, object]:
        emp, cal = self.calibration.get(svc_name)
        cal.recalibrate()
        svc = self.store.services.get(svc_name)
        markov_data: dict[str, object] = {}
        onboarding_data: dict[str, object] = {}
        actors_data: list[dict[str, object]] = []
        veteran_tables: dict[str, object] = {}
        if svc is not None:
            markov_data = {
                "clean_total_events": svc.clean_total_events,
                "clean_route_counts": dict(svc.clean_route_counts),
                "known_routes": sorted(svc.known_routes),
                "service_markov_counts": {
                    prev: dict(nxt_cnts) for prev, nxt_cnts in svc.service_markov_counts.items()
                },
                "service_markov_totals": dict(svc.service_markov_totals),
            }
            onb = svc.onboarding
            onboarding_data = {
                "committed_sessions": onb.committed_sessions,
                "committed_subnets": list(onb.committed_subnets),
                "committed_ua_families": dict(onb.committed_ua_families),
                "committed_header_fps": dict(onb.committed_header_fps),
                "recent_header_fps": list(onb.recent_header_fps),
                "route_session_counts": dict(onb.route_session_counts),
                "list_pulls_before_detail": list(onb.list_pulls_before_detail),
                "route_page_sizes": {k: list(v) for k, v in onb.route_page_sizes.items()},
                "route_resp_bytes": {k: list(v) for k, v in onb.route_resp_bytes.items()},
            }

            eligible_actors = [
                a
                for a in svc.actors.values()
                if a.baseline_events >= 1
                or a.verified_principal_id is not None
                or a.analyst_approved_cross_tenant
            ]
            eligible_actors.sort(key=lambda a: (a.last_seen_ms, a.baseline_events), reverse=True)
            cap = max(0, max_actors)
            actors_data = [a.to_priors_dict() for a in eligible_actors[:cap]]
            forgotten_actors_count = max(0, len(eligible_actors) - len(actors_data))

            # Bounded veteran adoption tables, shared NAT activity, and hashed ID ownership
            vet_routes = sorted(
                svc.veteran_route_subnets.items(), key=lambda kv: len(kv[1]), reverse=True
            )[:256]
            vet_tx_subs = sorted(
                svc.veteran_transition_subnets.items(), key=lambda kv: len(kv[1]), reverse=True
            )[:256]
            vet_tx_profs = sorted(
                svc.veteran_transition_profiles.items(), key=lambda kv: len(kv[1]), reverse=True
            )[:256]
            shared_nat_map = {
                ip: {aid: int(ts) for aid, ts in list(amap.items())[:16]}
                for ip, amap in list(svc.ip_active_raw_actors.items())[:256]
                if len(amap) >= 2
            }
            # Preserve up to 2048 most recently inserted hashed ID ownership entries (zero PII)
            id_owners_slice = list(svc.id_owners.items())[-2048:]
            id_owners_out = [
                [rt, slot, vh, {owner: int(cnt) for owner, cnt in list(owners.items())[:8]}]
                for (rt, slot, vh), owners in id_owners_slice
            ]
            id_owner_tenants_out = [
                [rt, slot, vh, str(t_id)]
                for (rt, slot, vh), t_id in list(svc.id_owner_tenants.items())[-2048:]
            ]
            veteran_tables = {
                "veteran_route_subnets": {rt: sorted(subs)[:32] for rt, subs in vet_routes},
                "veteran_transition_subnets": [
                    [p, n, sorted(subs)[:32]] for (p, n), subs in vet_tx_subs
                ],
                "veteran_transition_profiles": [
                    [p, n, sorted(profs)[:32]] for (p, n), profs in vet_tx_profs
                ],
                "ip_active_raw_actors": shared_nat_map,
                "id_owners": id_owners_out,
                "id_owner_tenants": id_owner_tenants_out,
            }

        route_first_clean = {
            f"{m} {rt}": int(ts)
            for (sname, m, rt), ts in self._route_first_clean_ms.items()
            if sname == svc_name
        }

        return {
            "empirical": emp.to_dict(),
            "calibration": cal.to_dict(),
            "markov": markov_data,
            "onboarding": onboarding_data,
            "actors": actors_data,
            "actors_forgotten_count": forgotten_actors_count if svc is not None else 0,
            "pyramid": self.pyramids.export_service_state(
                svc_name, max_buckets_per_tier=max_pyramid_buckets
            ),
            "veteran_tables": veteran_tables,
            "route_first_clean_ms": route_first_clean,
        }

    def _load_one_service_priors(self, svc_name: str, sdata: dict[str, object]) -> None:
        emp_raw = sdata.get("empirical")
        if isinstance(emp_raw, dict):
            emp = ServiceEmpiricalModel.from_dict(emp_raw)
            self.calibration.empirical_by_service[svc_name] = emp
        else:
            emp, _ = self.calibration.get(svc_name)

        # Ensure calibrator is bound to the loaded ServiceEmpiricalModel
        from oddleaf_engine.calibration import ConformalCanaryCalibrator

        cal = ConformalCanaryCalibrator(svc_name, self.policy.calibration, emp)
        self.calibration.calibrators_by_service[svc_name] = cal
        cal_raw = sdata.get("calibration")
        if isinstance(cal_raw, dict):
            cal.load_dict(cal_raw)

        svc = self.store.get_service(svc_name)
        # Hydrate clean route quantiles in ServiceState from loaded Log-MAD distributions
        for rt, rd in emp.routes.items():
            keys = [rt, rt[4:]] if rt.startswith("GET ") else [rt]
            if rd.bytes_dist.count > 0:
                _, _, bp50, bp90, bp99, bn = rd.bytes_dist.stats()
                for k in keys:
                    svc.clean_route_resp_quantiles[k] = (bp50, bp90, bp99)
                    svc.clean_route_resp_sample_counts[k] = bn
                    svc.clean_route_resp_ewma[k] = bp50
                    svc.clean_route_resp_max[k] = max(svc.clean_route_resp_max.get(k, 0), int(bp99))
            if rd.page_dist.count > 0:
                _, _, pp50, pp90, pp99, pn = rd.page_dist.stats()
                for k in keys:
                    svc.clean_route_page_size_p50[k] = pp50
                    svc.clean_route_page_size_p90[k] = pp90
                    svc.clean_route_page_size_p99[k] = pp99
                    svc.clean_route_page_size_sample_counts[k] = pn

        markov_raw = sdata.get("markov")
        if isinstance(markov_raw, dict):
            svc.clean_total_events = max(
                svc.clean_total_events, int(markov_raw.get("clean_total_events", 0))
            )
            for rt, cnt in dict(markov_raw.get("clean_route_counts", {})).items():
                svc.clean_route_counts[str(rt)] = max(svc.clean_route_counts[str(rt)], int(cnt))
            for rt in markov_raw.get("known_routes", []):
                svc.known_routes.add(str(rt))
            for prev, nxt_map in dict(markov_raw.get("service_markov_counts", {})).items():
                if isinstance(nxt_map, dict):
                    c = svc.service_markov_counts.setdefault(str(prev), Counter())
                    for nxt, cnt in nxt_map.items():
                        c[str(nxt)] = max(c[str(nxt)], int(cnt))
            for prev, tot in dict(markov_raw.get("service_markov_totals", {})).items():
                svc.service_markov_totals[str(prev)] = max(
                    svc.service_markov_totals[str(prev)], int(tot)
                )

        onb_raw = sdata.get("onboarding")
        if isinstance(onb_raw, dict):
            onb = svc.onboarding
            onb.committed_sessions = int(onb_raw.get("committed_sessions", onb.committed_sessions))
            onb.committed_subnets = deque(onb_raw.get("committed_subnets", []), maxlen=256)
            onb.committed_ua_families = Counter(
                {str(k): int(v) for k, v in dict(onb_raw.get("committed_ua_families", {})).items()}
            )
            onb.committed_header_fps = Counter(
                {str(k): int(v) for k, v in dict(onb_raw.get("committed_header_fps", {})).items()}
            )
            onb.recent_header_fps = deque(onb_raw.get("recent_header_fps", []), maxlen=32)
            onb.route_session_counts = Counter(
                {str(k): int(v) for k, v in dict(onb_raw.get("route_session_counts", {})).items()}
            )
            onb.list_pulls_before_detail = deque(
                [int(x) for x in onb_raw.get("list_pulls_before_detail", [])], maxlen=128
            )
            onb.route_page_sizes = {
                str(k): deque([int(x) for x in v], maxlen=64)
                for k, v in dict(onb_raw.get("route_page_sizes", {})).items()
            }
            onb.route_resp_bytes = {
                str(k): deque([int(x) for x in v], maxlen=64)
                for k, v in dict(onb_raw.get("route_resp_bytes", {})).items()
            }

        # oddleaf-priors-v2: bounded actor maturity & baseline history (backwards-compatible with v1!)
        # INVARIANT: NEVER populate `svc.sub_to_profile` from legacy
        # unsigned `verified_sub_hash` or restore sticky `verified_role`/`tenant_org_hash`!
        restored_cnt = 0
        quarantined_cnt = 0
        actors_raw = sdata.get("actors")
        if isinstance(actors_raw, list):
            for adata in actors_raw:
                if not isinstance(adata, dict) or not adata.get("actor_id"):
                    continue
                actor = ActorState.from_priors_dict(svc_name, adata)
                svc.actors[actor.actor_id] = actor
                restored_cnt += 1
                if actor.quarantined_legacy_aliases:
                    quarantined_cnt += 1
                for tok in actor.linked_tokens:
                    svc.token_to_profile[tok] = actor.actor_id
                if actor.verified_principal_id:
                    scope_key = (self.deployment_id, svc_name, actor.verified_principal_id)
                    svc.principal_to_profile[scope_key] = actor.actor_id
        self.priors_restored_actors_count += restored_cnt
        self.priors_quarantined_legacy_actors_count += quarantined_cnt
        self.priors_forgotten_actors_count += int(sdata.get("actors_forgotten_count") or 0)  # type: ignore[arg-type]

        # oddleaf-priors-v2: bounded Inverted Pyramid state
        pyr_raw = sdata.get("pyramid")
        if isinstance(pyr_raw, dict) and pyr_raw:
            self.pyramids.load_service_state(svc_name, pyr_raw)

        # oddleaf-priors-v2: bounded veteran tables, shared NATs, and hashed ID ownership
        vt_raw = sdata.get("veteran_tables")
        if isinstance(vt_raw, dict):
            for rt, subs in dict(vt_raw.get("veteran_route_subnets") or {}).items():
                if isinstance(subs, list):
                    svc.veteran_route_subnets.setdefault(str(rt), set()).update(str(s) for s in subs)
            for item in vt_raw.get("veteran_transition_subnets") or []:
                if isinstance(item, list) and len(item) >= 3 and isinstance(item[2], list):
                    svc.veteran_transition_subnets.setdefault((str(item[0]), str(item[1])), set()).update(
                        str(s) for s in item[2]
                    )
            for item in vt_raw.get("veteran_transition_profiles") or []:
                if isinstance(item, list) and len(item) >= 3 and isinstance(item[2], list):
                    svc.veteran_transition_profiles.setdefault((str(item[0]), str(item[1])), set()).update(
                        str(p) for p in item[2]
                    )
            for ip, amap in dict(vt_raw.get("ip_active_raw_actors") or {}).items():
                if isinstance(amap, dict):
                    dst = svc.ip_active_raw_actors.setdefault(str(ip), {})
                    for aid, ts in amap.items():
                        dst[str(aid)] = max(dst.get(str(aid), 0), int(ts))
            for item in vt_raw.get("id_owners") or []:
                if isinstance(item, list) and len(item) >= 4 and isinstance(item[3], dict):
                    key = (str(item[0]), str(item[1]), str(item[2]))
                    owners = svc.id_owners.setdefault(key, {})
                    for owner, cnt in item[3].items():
                        owners[str(owner)] = max(owners.get(str(owner), 0), int(cnt))
            for item in vt_raw.get("id_owner_tenants") or []:
                if isinstance(item, list) and len(item) >= 4 and item[3]:
                    key = (str(item[0]), str(item[1]), str(item[2]))
                    svc.id_owner_tenants[key] = str(item[3])

        rfc_raw = sdata.get("route_first_clean_ms")
        if isinstance(rfc_raw, dict):
            for k, ts in rfc_raw.items():
                ks = str(k)
                if " " in ks:
                    m, rt = ks.split(" ", 1)
                    prev_ts = self._route_first_clean_ms.get((svc_name, m, rt))
                    ts_i = int(ts)
                    self._route_first_clean_ms[(svc_name, m, rt)] = (
                        min(prev_ts, ts_i) if prev_ts is not None else ts_i
                    )

    def export_service_priors(
        self,
        service: str,
        *,
        max_actors: int = 2048,
        max_pyramid_buckets: int = 512,
    ) -> dict[str, object]:
        """Export serializable oddleaf-priors-v2 state for a single service."""
        return {
            "schema_version": "oddleaf-priors-v2",
            "engine_version": "0.7.0",
            "exported_at_ms": int(time.time() * 1000),
            "services": {
                service: self._export_one_service_priors(
                    service,
                    max_actors=max_actors,
                    max_pyramid_buckets=max_pyramid_buckets,
                )
            },
        }

    def load_service_priors(self, service: str, source: dict[str, object] | str | Path) -> dict[str, object]:
        """Load priors for a single service without modifying unrelated services."""
        if isinstance(source, (str, Path)):
            data = json.loads(Path(source).read_text(encoding="utf-8"))
        else:
            data = dict(source)
        services_raw = data.get("services")
        if isinstance(services_raw, dict) and isinstance(services_raw.get(service), dict):
            sdata = services_raw[service]
        elif "empirical" in data or "actors" in data:
            sdata = data
        else:
            return {"loaded_services": 0, "service": service}
        self._load_one_service_priors(service, sdata)
        return {"loaded_services": 1, "service": service}

    def restart_service(self, service: str, *, preserve_priors: bool = True) -> dict[str, object]:
        """Restart one service cleanly (with or without priors) without touching other services."""
        snapshot = self.export_service_priors(service) if preserve_priors else None
        self.store.services.pop(service, None)
        self.calibration.empirical_by_service.pop(service, None)
        self.calibration.calibrators_by_service.pop(service, None)
        self.pyramids.reset_service(service)
        self.clusters._by_service.pop(service, None)
        self.seq_models._by_service.pop(service, None)
        for k in [k for k in self._route_first_clean_ms if k[0] == service]:
            del self._route_first_clean_ms[k]
        if preserve_priors and snapshot is not None:
            self.load_service_priors(service, snapshot)
        return {
            "service": service,
            "preserved_priors": preserve_priors,
            "remaining_services": sorted(self.store.services.keys()),
        }

    def export_priors(
        self,
        out_path: str | Path | None = None,
        *,
        max_actors: int = 2048,
        max_pyramid_buckets: int = 512,
    ) -> dict[str, object]:
        """Export serializable oddleaf-priors-v2 per-service empirical, actor, pyramid & calibration priors."""
        services_data: dict[str, object] = {}
        all_services = sorted(
            set(self.store.services.keys()) | set(self.calibration.empirical_by_service.keys())
        )
        for svc_name in all_services:
            services_data[svc_name] = self._export_one_service_priors(
                svc_name,
                max_actors=max_actors,
                max_pyramid_buckets=max_pyramid_buckets,
            )

        exported_at_ms = int(time.time() * 1000)
        total_forgotten = sum(
            int(sdata.get("actors_forgotten_count") or 0)  # type: ignore[union-attr,arg-type]
            for sdata in services_data.values()
            if isinstance(sdata, dict)
        )
        self.priors_last_exported_at_ms = exported_at_ms
        self.priors_forgotten_actors_count = total_forgotten
        payload: dict[str, object] = {
            "schema_version": "oddleaf-priors-v2",
            "identity_schema_version": "oddleaf.identity.v1",
            "engine_version": "0.7.0",
            "exported_at_ms": exported_at_ms,
            "forgotten_actors_count": total_forgotten,
            "services": services_data,
        }
        if out_path is not None:
            p = Path(out_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp_p = p.with_name(f".{p.name}.{uuid.uuid4().hex[:8]}.tmp")
            tmp_p.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
            tmp_p.replace(p)
            self.priors_checkpoint_path = str(p)
        return payload

    def load_priors(self, source: dict[str, object] | str | Path) -> dict[str, object]:
        """Load exported priors JSON/dict (v1 or v2) into empirical, actor, pyramid, Markov, onboarding & calibration state."""
        if isinstance(source, (str, Path)):
            p = Path(source)
            self.priors_checkpoint_path = str(p)
            data = json.loads(p.read_text(encoding="utf-8"))
        else:
            data = dict(source)
        services_raw = data.get("services")
        if not isinstance(services_raw, dict):
            return {"loaded_services": 0}

        self.priors_restored_actors_count = 0
        self.priors_quarantined_legacy_actors_count = 0
        self.priors_forgotten_actors_count = 0
        if data.get("exported_at_ms") is not None:
            self.priors_snapshot_exported_at_ms = int(data["exported_at_ms"])  # type: ignore[arg-type]
        self.priors_last_loaded_at_ms = int(time.time() * 1000)

        loaded = 0
        for svc_name, sdata in services_raw.items():
            if not isinstance(sdata, dict):
                continue
            self._load_one_service_priors(svc_name, sdata)
            loaded += 1
        if data.get("forgotten_actors_count") is not None:
            self.priors_forgotten_actors_count = max(
                self.priors_forgotten_actors_count,
                int(data["forgotten_actors_count"]),  # type: ignore[arg-type]
            )
        return {
            "loaded_services": loaded,
            "services": sorted(services_raw.keys()),
            "restored_actor_count": self.priors_restored_actors_count,
            "forgotten_actor_count": self.priors_forgotten_actors_count,
            "quarantined_legacy_actor_count": self.priors_quarantined_legacy_actors_count,
            "snapshot_exported_at_ms": self.priors_snapshot_exported_at_ms,
        }

    @property
    def avg_process_ms(self) -> float:
        return (self._total_process_ms / self.events_processed) if self.events_processed > 0 else 0.0

    def apply_analyst_feedback(
        self,
        *,
        service: str,
        actor_id: str,
        action: str,
        target_value: str = "",
        note: str = "",
    ) -> dict[str, object]:
        """Explicit analyst investigation actions."""
        svc = self.store.services.get(service)
        actor = svc.resolve_actor(actor_id) if svc is not None else None
        key = (service, actor.actor_id if actor is not None else actor_id)
        ts_ms = int(time.time() * 1000)

        if action == "unlink_token" and svc is not None and actor is not None and target_value:
            actor.linked_tokens.discard(target_value)
            if svc.token_to_profile.get(target_value) == actor.actor_id and target_value != actor.actor_id:
                del svc.token_to_profile[target_value]
            self.unlinked_edges.setdefault(key, []).append(
                {"kind": "token", "value": target_value, "note": note, "ts_ms": ts_ms}
            )
            return {"status": "ok", "action": action, "profile_id": actor.actor_id, "unlinked": target_value}

        if action == "unlink_ip" and actor is not None and target_value:
            actor.seen_ips.discard(target_value)
            actor.baseline_ips.pop(target_value, None)
            self.unlinked_edges.setdefault(key, []).append(
                {"kind": "ip", "value": target_value, "note": note, "ts_ms": ts_ms}
            )
            return {"status": "ok", "action": action, "profile_id": actor.actor_id, "unlinked": target_value}

        if action == "approve_expected" and actor is not None:
            _, cal = self.calibration.get(service)
            if actor.last_evidence_bits > 0.0:
                cal.record_clean_score(actor.last_evidence_bits, force=True)
                cal.recalibrate()
            actor.suspicion = 0.0
            actor.window_bits = 0.0
            actor.window_bits_by_channel.clear()
            actor.last_risk_score = 0.0
            actor.last_evidence_bits = 0.0
            actor.analyst_approved_cross_tenant = True
            if actor.window_vector is not None:
                update_clean_regimes(actor, actor.window_vector, ts_ms)
            self.profile_verdicts[key] = {
                "verdict": "benign_approved",
                "note": note or "Explicitly approved as expected behavior by analyst.",
                "updated_ms": ts_ms,
            }
            return {"status": "ok", "action": action, "profile_id": actor.actor_id, "verdict": "benign_approved"}

        if actor is not None:
            _, cal = self.calibration.get(service)
            if action == "confirm_threat" and actor.last_evidence_bits > 0.0:
                cal.register_confirmed_threat_canary(
                    f"analyst_confirmed:{actor.actor_id}", actor.last_evidence_bits
                )
            elif action == "mark_false_positive" and actor.last_evidence_bits > 0.0:
                cal.record_clean_score(actor.last_evidence_bits, force=True)
                cal.recalibrate()

        verdict_map = {
            "confirm_threat": "confirmed_threat",
            "mark_investigating": "investigating",
            "mark_false_positive": "false_positive",
        }
        verdict = verdict_map.get(action, action)
        self.profile_verdicts[key] = {"verdict": verdict, "note": note, "updated_ms": ts_ms}
        return {"status": "ok", "action": action, "profile_id": key[1], "verdict": verdict}

    def process_event(
        self,
        event: TelemetryEvent,
        *,
        collector_binding: CollectorBinding | None = None,
        now_ms: int | None = None,
    ) -> AlertEvent | None:
        t0 = time.perf_counter()
        try:
            return self._process_event_inner(
                event,
                collector_binding=collector_binding,
                now_ms=now_ms,
            )
        finally:
            self._total_process_ms += (time.perf_counter() - t0) * 1000.0
            self.events_processed += 1

    def _process_event_inner(
        self,
        event: TelemetryEvent,
        *,
        collector_binding: CollectorBinding | None = None,
        now_ms: int | None = None,
    ) -> AlertEvent | None:
        eff_binding = collector_binding if collector_binding is not None else self.default_collector_binding
        pre_identity = resolve_event_identity(
            event,
            collector_binding=eff_binding,
            source_registry=self.source_registry,
            policy=self.policy,
            now_ms=now_ms,
            deployment_id=self.deployment_id,
        )
        svc, actor = self.store.get_or_create_actor(event, identity_decision=pre_identity)
        event_ts_ms = event.timestamp_ms
        subnet = ip_subnet24(event.client_ip)
        uaf = ua_family(event.user_agent)

        dt_s = (
            (event_ts_ms - actor.last_event_ts_ms) / 1000.0
            if actor.last_event_ts_ms is not None and event_ts_ms >= actor.last_event_ts_ms
            else None
        )

        # 1. Pre-event snapshots & onboarding/cohort context
        prev_route = actor.last_route
        baseline_events = actor.baseline_events
        baseline_mean_bytes = actor.baseline_mean_resp_bytes()
        baseline_median_iat = actor.baseline_median_iat_s()
        baseline_4xx_rate = (actor.baseline_4xx_count / baseline_events) if baseline_events > 0 else 0.0
        baseline_id_ratio = sum(len(s) for s in actor.seen_ids_by_slot.values()) / max(1, actor.total_events)
        is_unseen_route = baseline_events >= 10 and event.route_template not in actor.baseline_route_counts
        route_rarity_bits = self.store.route_surprisal_bits(svc, event.route_template)
        veteran_adopted_tx = self.store.is_veteran_adopted_transition(svc, prev_route, event.route_template)
        is_veteran = actor.is_veteran(event_ts_ms)
        is_low_trust = actor.is_low_trust(event_ts_ms)
        probation_w = actor.probation_weight(event_ts_ms)
        is_trusted_ip = self.policy.is_trusted_ip(event.client_ip)

        # Compute familiar client/network context BEFORE authoritative per-event identity decision
        same_subnet = bool(actor.baseline_subnets and subnet in actor.baseline_subnets)
        has_context_shift = (
            event.actor_type != "anonymous"
            and baseline_events >= 10
            and not same_subnet
            and not (
                (not event.user_agent or uaf in actor.baseline_ua_families)
                and (not event.header_fingerprint or not actor.baseline_headers or event.header_fingerprint in actor.baseline_headers)
                and (not event.tls_fingerprint or not actor.baseline_tls or event.tls_fingerprint in actor.baseline_tls)
            )
        )
        has_ua_shift = bool(
            event.actor_type != "anonymous"
            and baseline_events >= 10
            and event.user_agent
            and actor.baseline_ua_families
            and uaf not in actor.baseline_ua_families
        )
        familiar_remote_staff_ctx = (
            not has_context_shift
            and not has_ua_shift
            and baseline_events >= 5
            and same_subnet
            and (not event.user_agent or not actor.baseline_ua_families or uaf in actor.baseline_ua_families)
            and (not event.header_fingerprint or not actor.baseline_headers or event.header_fingerprint in actor.baseline_headers)
            and (not event.tls_fingerprint or not actor.baseline_tls or event.tls_fingerprint in actor.baseline_tls)
        )

        # Authoritative immutable per-event ResolvedIdentityDecision (NEVER cached as sticky role!)
        identity_decision = resolve_event_identity(
            event,
            collector_binding=eff_binding,
            source_registry=self.source_registry,
            policy=self.policy,
            now_ms=now_ms,
            deployment_id=self.deployment_id,
            last_authority_ts_ms=actor.last_authority_ts_ms,
            is_trusted_ip=is_trusted_ip,
            is_familiar_client=familiar_remote_staff_ctx,
        )
        self.record_event_identity_decision(identity_decision)

        # Advance monotonic authority watermark ONLY from fresh, authenticated, in-scope verified events
        # (prevents unauthenticated spoofed timestamps or expired backlog events from DoS'ing authority!)
        if (
            identity_decision.collector_authenticated
            and not identity_decision.is_source_disabled
            and identity_decision.source_kind in ("oidc_jwt", "gateway_context", "app_middleware")
            and not any(
                c in identity_decision.reason_codes
                for c in (
                    "out_of_order_authority_not_resurrected",
                    "role_stale_or_expired",
                    "jwks_trust_cutoff_exceeded",
                )
            )
            and (
                identity_decision.principal_id is not None
                or identity_decision.role_status in ("present", "explicitly_empty", "missing")
            )
        ):
            if actor.last_authority_ts_ms is None or event_ts_ms > actor.last_authority_ts_ms:
                actor.last_authority_ts_ms = event_ts_ms

        # Read-only display summary for UI /v1/actors & /v1/profiles (NEVER consulted for policy!)
        if (
            identity_decision.collector_authenticated
            and not identity_decision.is_source_disabled
            and identity_decision.source_kind in ("oidc_jwt", "gateway_context", "app_middleware")
            and (
                identity_decision.principal_id is not None
                or identity_decision.active_tenant is not None
                or identity_decision.role_status in ("present", "explicitly_empty")
            )
        ):
            actor.last_verified_identity_summary = {
                "event_id": event.event_id,
                "timestamp_ms": event_ts_ms,
                "source_id": identity_decision.source_id,
                "source_kind": identity_decision.source_kind,
                "principal_id": identity_decision.principal_id,
                "principal_kind": identity_decision.principal_kind,
                "roles": list(identity_decision.roles),
                "role_status": identity_decision.role_status,
                "active_tenant": identity_decision.active_tenant,
                "resource_owner_tenant": identity_decision.resource_owner_tenant,
                "authentication_confirmed": identity_decision.authentication_confirmed,
            }

        now_ms = event_ts_ms

        emp, cal = self.calibration.get(event.service)
        clean_p50_b, clean_p90_b, _, clean_b_n = svc.route_clean_byte_quantiles_full(
            event.route_template, method=event.method
        )
        clean_p50_p, clean_p90_p, _, clean_p_n = svc.route_clean_page_size_quantiles_full(
            event.route_template, method=event.method
        )
        log_mad_byte_z, log_mad_page_z, shrunk_p50_b, shrunk_p90_b, emp_b_n, emp_p_n = emp.score_event_tails(
            event.route_template, event.resp_bytes, event.requested_page_size, method=event.method
        )
        if clean_b_n == 0 and emp_b_n > 0:
            clean_p50_b, clean_p90_b, clean_b_n = shrunk_p50_b, shrunk_p90_b, emp_b_n
        prev_sens_routes = {w.route_template for w in actor.window if w.is_sensitive_list_route}

        # 2. Step-0 recon & ID evaluation (BEFORE mutating ownership)
        recon_hit = is_recon_event(event)
        recon_info = self.store.inspect_and_update_recon_link(svc, actor, event, recon_hit)
        is_reg, is_auth = classify_anon_provision_event(event)
        is_provision = is_reg or is_auth
        resource_ids, novel_count, total_id_count, cross_hits = self.store.evaluate_extracted_ids(
            svc, actor, event, identity_decision=identity_decision
        )

        # 3. Payload / list-route & onboarding cohort features
        blast_radius = compute_blast_radius(event, self.policy)
        route_tokens = {t for t in _SEGMENT_SPLIT_RE.split(event.route_template.lower()) if t}
        route_is_high_sens = bool(
            route_tokens & HIGH_SENSITIVITY_TOKENS or self.policy.is_extra_sensitive_route(event.route_template)
        )
        rel_byte_ratio = (
            event.resp_bytes / max(clean_p50_b, 512.0) if clean_b_n >= 3 else (event.resp_bytes / 1024.0)
        )
        byte_vs_p90 = (
            event.resp_bytes / max(clean_p90_b, 2048.0) if clean_b_n >= 3 else (event.resp_bytes / 2048.0)
        )
        page_size_ratio = (
            (event.requested_page_size / max(clean_p50_p or 10.0, 10.0))
            if (event.requested_page_size is not None and event.requested_page_size > 0)
            else 0.0
        )
        is_zero_id_2xx_list = (
            event.method == "GET" and not resource_ids and 200 <= event.status_code < 300 and not recon_hit
        )
        is_sensitive_list_route = is_zero_id_2xx_list and (
            blast_radius >= 1.20 or (event.requested_page_size is not None and event.requested_page_size >= 35)
        )
        in_clean_onboarding = (
            actor.freshly_provisioned
            and baseline_events < 15
            and 200 <= event.status_code < 300
            and not cross_hits
            and svc.onboarding.is_normal_onboarding_route(
                event.route_template, event.requested_page_size, event.resp_bytes
            )
        )
        explicit_normal_page = event.requested_page_size is not None and event.requested_page_size <= 25
        is_strong_bulk_pull = is_sensitive_list_route and not in_clean_onboarding and (
            (
                not explicit_normal_page
                and (log_mad_page_z >= 3.5 or (event.requested_page_size is not None and event.requested_page_size >= 40))
                and (log_mad_byte_z >= 3.0 or event.resp_bytes >= 4_096)
                and event.resp_bytes >= 4_096
            )
            or (
                clean_b_n >= 3
                and (byte_vs_p90 >= 3.0 or log_mad_byte_z >= 4.0)
                and (event.resp_bytes >= 20_000 if explicit_normal_page else event.resp_bytes >= 6_144)
            )
            or (clean_b_n < 3 and event.resp_bytes >= 8_192 and (event.requested_page_size or 0) >= 40)
        )
        # Multi-subnet Sybil list sweep feed (v0.6.0): ONLY feed byte-z when the route itself has
        # warm clean bytes (`emp_b_n >= 5`) OR when `requested_page_size >= 20` is genuinely elevated
        # (never feed cold-route service-prior byte-z on normal Gitea/REST endpoints during warmup!).
        route_warm_byte_tail = emp_b_n >= 5 and (
            log_mad_byte_z >= 2.5 or (clean_b_n >= 3 and byte_vs_p90 >= 1.9)
        )
        elevated_page_tail = (
            event.requested_page_size is not None
            and event.requested_page_size >= 20
            and (emp_p_n >= 3 or clean_p_n >= 3)
            and (
                log_mad_page_z >= 2.5
                or event.requested_page_size >= max(20, int(1.8 * (clean_p90_p or 10.0)))
            )
        )
        is_pyramid_elevated_list_pull = is_strong_bulk_pull or (
            (is_sensitive_list_route or is_zero_id_2xx_list)
            and not in_clean_onboarding
            and event.resp_bytes >= 6_144
            and (route_warm_byte_tail or elevated_page_tail)
        )
        # Stage 2C: Actor+route-unusual large response flag (for persistent multi-pull detection).
        # Requires non-tiny 2xx data/list response exceeding BOTH the route's warm clean baseline
        # AND this actor's own personal byte/page baseline (using outlier-resistant p90 + mean).
        actor_p90_bytes = actor.baseline_p90_resp_bytes()
        exceeds_route_warm_baseline = clean_b_n >= 5 and (byte_vs_p90 >= 2.0 or log_mad_byte_z >= 3.5)
        if baseline_events >= 10:
            exceeds_actor_baseline = (
                event.resp_bytes >= 3.0 * baseline_mean_bytes
                and (actor_p90_bytes <= 0.0 or event.resp_bytes >= 2.0 * actor_p90_bytes)
            )
        else:
            page_vs_p90 = (
                (event.requested_page_size / clean_p90_p)
                if (event.requested_page_size is not None and clean_p_n >= 3 and clean_p90_p and clean_p90_p > 0)
                else 0.0
            )
            exceeds_actor_baseline = bool(
                event.requested_page_size is not None
                and event.requested_page_size >= 40
                and (clean_p_n < 3 or page_vs_p90 >= 2.5)
            )
        is_actor_route_unusual_bulk = bool(
            200 <= event.status_code < 300
            and not recon_hit
            and not is_provision
            and not in_clean_onboarding
            and event.resp_bytes >= 16_384
            and exceeds_route_warm_baseline
            and exceeds_actor_baseline
        )

        # 4. Markov transition & Layer-3 neural sequence surprisal
        markov_surp, markov_prob = self.store.markov_surprisal(svc, actor, prev_route, event.route_template)
        eff_markov_surp = markov_surp * 0.35 if veteran_adopted_tx else markov_surp
        if prev_route is not None:
            actor.markov_obs += 1
            actor.rolling_markov_surprisal = (
                eff_markov_surp
                if actor.markov_obs == 1
                else (0.35 * eff_markov_surp + 0.65 * actor.rolling_markov_surprisal)
            )

        seq_model = self.seq_models.get(event.service)
        seq_score, seq_tok, seq_h_prev = seq_model.score_event(
            actor.actor_id, event, dt_s, novel_count, total_id_count
        )
        actor.rolling_seq_surprisal = seq_score.rolling_surprisal
        actor.seq_obs += 1

        # 5. Append to sliding window (baseline update deferred until scored)
        we = WindowEvent(
            timestamp_ms=now_ms,
            method=event.method,
            route_template=event.route_template,
            status_code=event.status_code,
            req_bytes=event.req_bytes,
            resp_bytes=event.resp_bytes,
            latency_ms=event.latency_ms,
            client_ip=event.client_ip,
            user_agent=event.user_agent,
            header_fingerprint=event.header_fingerprint,
            tls_fingerprint=event.tls_fingerprint,
            is_recon=recon_hit,
            resource_ids=resource_ids,
            novel_id_count=novel_count,
            total_id_count=total_id_count,
            cross_actor_hits=cross_hits,
            requested_page_size=event.requested_page_size,
            is_sensitive_list_route=is_sensitive_list_route,
            is_bulk_list_pull=is_strong_bulk_pull,
            is_actor_route_unusual_bulk=is_actor_route_unusual_bulk,
        )
        self.store.commit_window_event(svc, actor, event, we, update_baseline=False)

        # 6. Window aggregation, regime/peer vectors & SPA parallel-mount check
        id_metrics = self.store.window_id_metrics(actor)
        window_vec = compute_window_vector(actor)
        actor.window_vector = window_vec

        self_dist, self_regime_z = (
            min_regime_distance(actor, window_vec)
            if (baseline_events >= 10 and actor.baseline_vector is not None)
            else (0.0, 0.0)
        )
        clusterer = self.clusters.get(event.service)
        assigned_cluster, peer_dist = clusterer.assign_and_distance(window_vec)
        if actor.peer_cluster is None and assigned_cluster is not None:
            actor.peer_cluster = assigned_cluster
        actor.self_vector_distance = self_dist
        actor.peer_vector_distance = peer_dist
        has_mature_cluster = (
            actor.peer_cluster is not None
            and len(clusterer.clusters) >= 2
            and sum(len(c.members) for c in clusterer.clusters.values()) >= 4
        )

        win_stats = self._compute_window_stats(actor, svc, emp, now_ms, baseline_events, baseline_mean_bytes)
        window_s = max(1.0, self.config.window_ms / 1000.0)
        actor_age_s = max(1.0, (now_ms - actor.first_seen_ms) / 1000.0)
        eff_window_s = min(window_s, max(30.0, actor_age_s))
        norm_win_bytes = int(int(win_stats["win_resp_bytes"]) * (window_s / eff_window_s))  # type: ignore[arg-type]
        actor_win_bytes_z, actor_win_bytes_n = (
            emp.score_actor_window_bytes(actor.actor_id, norm_win_bytes)
            if actor_age_s >= 30.0
            else (0.0, 0)
        )
        # Staff-aware human-cadence triage classification:
        # STRICTLY evaluated from THIS event's immutable `ResolvedIdentityDecision`!
        # NEVER reuses a cached previous role, NEVER trusts unsigned `jwt_role`,
        # and NEVER allows `is_learned_cross_tenant_staff()` to grant staff exemptions!
        is_staff_cohort = bool(identity_decision.staff_eligible)
        recent_med_iat = win_stats["recent_median_iat"]
        human_cadence_staff = (
            (recent_med_iat is None or float(recent_med_iat) >= 5.0)  # type: ignore[arg-type]
            and int(win_stats["recent_10s_count"]) < 4  # type: ignore[arg-type]
        )
        is_clean_staff_triage = bool(
            is_staff_cohort
            and not has_context_shift
            and not has_ua_shift
            and int(win_stats["win_4xx"]) == 0  # type: ignore[arg-type]
            and not (400 <= event.status_code < 500)
            and int(id_metrics["max_monotonic_run"]) < 4  # type: ignore[arg-type]
            and human_cadence_staff
            and not uaf.startswith(("script:", "scanner:"))
            and not is_strong_bulk_pull
        )

        # Detect parallel browser SPA dashboard mount (<= 1.5s burst of <= 4 standard list GETs, 0 errors/IDOR)
        first_win_ts = actor.window[0].timestamp_ms if actor.window else now_ms
        is_spa_parallel_mount = (
            actor.freshly_provisioned
            and uaf.startswith("browser:")
            and (now_ms - first_win_ts) <= 1_500
            and len(actor.window) <= 5
            and win_stats["win_4xx"] == 0
            and int(id_metrics["cross_actor_id_hits"]) == 0  # type: ignore[arg-type]
            and (event.requested_page_size is None or event.requested_page_size <= 25)
        )

        # 7. Inverted Behavior Map CUSUM Pyramid (Tracks 1-5, precision-gated)
        pyramid_detections = []
        pyramid = self.pyramids.get(event.service)
        if self.config.enable_inverted_pyramid:
            has_adv_corrob = bool(
                cross_hits
                or event.status_code in (401, 403)
                or is_strong_bulk_pull
                or has_context_shift
            )
            pyramid_detections = pyramid.observe(
                now_ms=now_ms,
                actor_id=actor.actor_id,
                actor_type=event.actor_type,
                client_ip=event.client_ip,
                header_fp=event.header_fingerprint,
                ua_family=uaf,
                route_template=event.route_template,
                cross_hits=cross_hits,
                is_low_trust=is_low_trust,
                is_unseen_route_for_actor=is_unseen_route,
                has_context_shift=has_context_shift,
                blast_radius=blast_radius,
                is_4xx=(400 <= event.status_code < 500),
                distinct_actor_subnets_recent=actor.distinct_recent_subnets(),
                is_elevated_list_pull=(is_pyramid_elevated_list_pull and not is_spa_parallel_mount),
                requested_page_size=event.requested_page_size,
                rel_byte_ratio=rel_byte_ratio,
                is_freshly_provisioned=(actor.freshly_provisioned and baseline_events < 25),
                is_sensitive_list_route=(is_sensitive_list_route or is_zero_id_2xx_list),
                zero_detail_reads_in_window=win_stats["zero_detail_reads"],
                is_provision_event=is_provision,
                in_clean_onboarding_cohort=(in_clean_onboarding or is_spa_parallel_mount),
                is_known_onboarding_header=svc.onboarding.is_known_onboarding_header(event.header_fingerprint),
                has_adversarial_corroboration=has_adv_corrob,
                same_subnet_as_baseline=(
                    same_subnet or baseline_events < 10 or not actor.baseline_subnets
                ),
                is_clean_staff_triage=is_clean_staff_triage,
            )

        # 8. Decay cross-channel window evidence bits & evaluate unified log-odds combiner
        if actor.suspicion_updated_ms > 0 and now_ms > actor.suspicion_updated_ms:
            elapsed_s = (now_ms - actor.suspicion_updated_ms) / 1000.0
            decay = 0.5 ** (elapsed_s / max(1.0, self.config.suspicion_half_life_s))
            actor.window_bits *= decay
            actor.suspicion *= decay
            for ch in list(actor.window_bits_by_channel.keys()):
                nv = actor.window_bits_by_channel[ch] * decay
                if nv < 0.05:
                    del actor.window_bits_by_channel[ch]
                else:
                    actor.window_bits_by_channel[ch] = nv
        actor.suspicion_updated_ms = now_ms

        eval_ctx = EventEvaluationContext(
            event=event,
            now_ms=now_ms,
            subnet=subnet,
            ua_family=uaf,
            blast_radius=blast_radius,
            route_is_high_sensitivity=route_is_high_sens,
            is_recon=recon_hit,
            is_provision_event=is_provision,
            is_sensitive_list_route=is_sensitive_list_route,
            is_trusted_ip=is_trusted_ip,
            is_staff_cohort=is_staff_cohort,
            is_veteran=is_veteran,
            is_low_trust=is_low_trust,
            freshly_provisioned=actor.freshly_provisioned,
            provisioned_had_registration=actor.provisioned_had_registration,
            provisioned_inherited_4xx=actor.provisioned_inherited_4xx,
            probation_weight=probation_w,
            in_clean_onboarding_cohort=in_clean_onboarding,
            is_spa_parallel_mount=is_spa_parallel_mount,
            baseline_events=baseline_events,
            baseline_mean_bytes=baseline_mean_bytes,
            baseline_median_iat=baseline_median_iat,
            baseline_4xx_rate=baseline_4xx_rate,
            baseline_id_ratio=baseline_id_ratio,
            is_unseen_route_for_actor=is_unseen_route,
            same_subnet_as_baseline=same_subnet,
            n_baseline_subnets=len(actor.baseline_subnets),
            n_baseline_ips=len(actor.baseline_ips),
            ip_in_baseline=(event.client_ip in actor.baseline_ips),
            n_baseline_ua_families=len(actor.baseline_ua_families),
            uaf_in_baseline=(uaf in actor.baseline_ua_families),
            ua_in_baseline=(event.user_agent in actor.baseline_uas),
            n_baseline_headers=len(actor.baseline_headers),
            header_in_baseline=(event.header_fingerprint in actor.baseline_headers),
            n_baseline_tls=len(actor.baseline_tls),
            tls_in_baseline=(event.tls_fingerprint in actor.baseline_tls),
            distinct_recent_subnets=actor.distinct_recent_subnets(),
            route_rarity_bits=route_rarity_bits,
            veteran_adopted_tx=veteran_adopted_tx,
            eff_markov_surp=eff_markov_surp,
            rolling_markov_surp=actor.rolling_markov_surprisal,
            markov_obs=actor.markov_obs,
            self_dist=self_dist,
            self_regime_z=self_regime_z,
            peer_dist=peer_dist,
            has_mature_cluster=has_mature_cluster,
            has_bursty_clean_regime=any(float(r.centroid[4]) >= 0.45 for r in actor.regimes),
            seq_model_ready=seq_score.model_ready,
            seq_obs=actor.seq_obs,
            seq_rolling_surp=seq_score.rolling_surprisal,
            seq_zscore=seq_score.surprisal_zscore,
            seq_mean=seq_model.surprisal_mean,
            clean_p50_bytes=clean_p50_b,
            clean_p90_bytes=clean_p90_b,
            clean_b_n=clean_b_n,
            clean_p50_page=clean_p50_p,
            clean_p90_page=clean_p90_p,
            clean_p_n=clean_p_n,
            rel_byte_ratio=rel_byte_ratio,
            byte_vs_p90=byte_vs_p90,
            page_size_ratio=page_size_ratio,
            win_len=len(actor.window),
            win_4xx=win_stats["win_4xx"],
            win_auth_err=win_stats["win_auth_err"],
            eff_4xx_rate=win_stats["eff_4xx_rate"],
            max_4xx=win_stats["max_4xx"],
            max_auth_err=win_stats["max_auth_err"],
            win_5xx=win_stats["win_5xx"],
            max_5xx=win_stats["max_5xx"],
            eff_5xx_rate=win_stats["eff_5xx_rate"],
            max_err=win_stats["max_err"],
            eff_err_rate=win_stats["eff_err_rate"],
            win_resp_bytes=win_stats["win_resp_bytes"],
            large_resp_count=win_stats["large_resp_count"],
            large_resp_bytes_sum=win_stats["large_resp_bytes_sum"],
            recent_10s_count=win_stats["recent_10s_count"],
            recent_60s_count=win_stats["recent_60s_count"],
            recent_median_iat=win_stats["recent_median_iat"],
            max_slot_distinct=int(id_metrics["max_slot_distinct_ids"]),  # type: ignore[arg-type]
            max_slot_key=id_metrics["max_slot_key"],  # type: ignore[arg-type]
            id_novelty_rate=float(id_metrics["id_novelty_rate"]),  # type: ignore[arg-type]
            max_monotonic_run=int(id_metrics["max_monotonic_run"]),  # type: ignore[arg-type]
            monotonic_slot_key=id_metrics["monotonic_slot_key"],  # type: ignore[arg-type]
            cross_id_hits=int(id_metrics["cross_actor_id_hits"]),  # type: ignore[arg-type]
            cross_owners=int(id_metrics["cross_actor_distinct_owners"]),  # type: ignore[arg-type]
            has_current_cross_hit=bool(cross_hits),
            zero_detail_reads_in_window=win_stats["zero_detail_reads"],
            non_onboarding_sensitive_routes=win_stats["non_onboarding_sens_routes"],
            elevated_bulk_routes_in_window=win_stats["bulk_routes"],
            sensitive_list_bytes_all=win_stats["sens_bytes"],
            is_new_sensitive_route_in_window=(is_sensitive_list_route and event.route_template not in prev_sens_routes),
            is_strong_bulk_pull=is_strong_bulk_pull,
            recon_info=recon_info,
            pyramid_detections=pyramid_detections,
            log_mad_byte_z=log_mad_byte_z,
            log_mad_page_z=log_mad_page_z,
            actor_win_bytes_z=actor_win_bytes_z,
            actor_win_bytes_n=actor_win_bytes_n,
            tenant_org_hash=identity_decision.active_tenant or "",
            unusual_bulk_pulls_in_window=int(win_stats["unusual_bulk_pulls"]),  # type: ignore[arg-type]
            unusual_bulk_bytes_in_window=int(win_stats["unusual_bulk_bytes"]),  # type: ignore[arg-type]
            is_current_unusual_bulk=is_actor_route_unusual_bulk,
        )

        effective_emit_bits = (
            self.config.emit_bits_threshold
            if self.config.emit_bits_threshold != EMIT_BITS_THRESHOLD
            else cal.effective_emit_bits
        )
        decision = evaluate_evidence(
            eval_ctx,
            decayed_window_bits=actor.window_bits,
            decayed_channel_bits=actor.window_bits_by_channel,
            emit_bits_threshold=effective_emit_bits,
        )
        we.evidence_bits = decision.instant_bits
        we.evidence_channels = tuple(decision.channel_bits.keys())
        actor.window_bits = decision.window_bits_after
        actor.last_evidence_bits = decision.total_bits
        actor.last_risk_score = decision.risk_score
        # Sync legacy suspicion display [0..100] cleanly (sub-threshold stays < 35.0; emits >= 45.0)
        if decision.instant_bits > 0.0:
            scaled = decision.risk_score if decision.emit else min(34.0, decision.total_bits * 6.5)
            actor.suspicion = round(min(100.0, max(actor.suspicion, scaled)), 2)

        # 9. Update pending onboarding session (deferred 60s clean commit)
        self._update_onboarding_session(svc, actor, event, we, decision.emit, bool(cross_hits))

        # 10. Trusted baseline, empirical Log-MAD, conformal reservoir & Layer-3 (invariant!)
        # NEVER let an unverified event update trusted baselines or ownership of a verified profile!
        unverified_on_verified_profile = bool(
            actor.verified_principal_id is not None
            and identity_decision.principal_id != actor.verified_principal_id
        )
        can_update_baseline = decision.is_benign_for_baseline and not unverified_on_verified_profile
        if can_update_baseline:
            prev_ts = actor.window[-2].timestamp_ms if len(actor.window) >= 2 else None
            self.store.commit_trusted_baseline(
                svc,
                actor,
                event,
                we,
                prev_route=prev_route,
                prev_ts=prev_ts,
                subnet=subnet,
                uaf=uaf,
                is_staff_triage=is_clean_staff_triage,
                identity_decision=identity_decision,
            )
            is_est = (
                baseline_events >= 15
                and event.actor_type != "anonymous"
                and not actor.freshly_provisioned
            )
            emp.observe_clean_event(
                route_template=event.route_template,
                method=event.method,
                resp_bytes=event.resp_bytes,
                requested_page_size=event.requested_page_size,
                subnet=subnet,
                header_fp=event.header_fingerprint,
                is_established=is_est,
                is_veteran=is_veteran,
                actor_id=actor.actor_id,
                actor_win_bytes=norm_win_bytes if actor_age_s >= 30.0 else 0,
            )
            cal.record_clean_score(
                decision.total_bits,
                subnet=subnet,
                is_established=is_est,
            )
            rkey = (svc.service, actor.actor_id, event.route_template)
            if rkey not in self._route_first_clean_ms and len(self._route_first_clean_ms) < 200_000:
                self._route_first_clean_ms[rkey] = event.timestamp_ms
            actor.baseline_vector = compute_baseline_vector(actor)
            update_clean_regimes(actor, window_vec, now_ms)
            pyramid.record_clean_prior(event.route_template)
            clusterer.maybe_refit(svc)

        seq_model.commit_and_train(
            actor.actor_id, event, seq_tok, seq_h_prev, seq_score, train=can_update_baseline
        )

        # 11. Emit AlertEvent if threshold exceeded & cooldown allows
        if not decision.emit or not decision.categories:
            return None

        sev_rank = SEVERITY_RANK[decision.severity]
        primary_key = "+".join(sorted(decision.categories))
        last_cd = actor.cooldowns.get(primary_key)
        if last_cd is not None:
            last_ts, last_rank = last_cd
            escalated = (sev_rank >= last_rank + 2) or (sev_rank == 4 and last_rank < 4)
            if (now_ms - last_ts) < self.config.cooldown_ms and not escalated:
                return None

        actor.cooldowns[primary_key] = (now_ms, sev_rank)
        actor.alert_count += 1
        self.alerts_generated += 1
        self.alerts_by_severity[decision.severity] += 1
        for c in decision.categories:
            self.alerts_by_category[c] += 1

        confidence = round(
            min(
                0.99,
                max(
                    0.35,
                    0.24
                    + min(0.50, (decision.risk_score / 100.0) * 0.50)
                    + min(0.24, 0.12 * (len(decision.categories) - 1))
                    + min(0.12, baseline_events / 150.0),
                ),
            ),
            3,
        )
        action = recommend_action(decision.severity, decision.categories, decision.risk_score)
        cluster_desc = f" ({actor.peer_cluster})" if actor.peer_cluster else ""
        notes_str = "; ".join(
            dict.fromkeys(t.note for t in sorted(decision.terms, key=lambda x: x.bits, reverse=True)[:4])
        )
        summary = (
            f"Actor {event.actor_id} on {event.service}{cluster_desc} triggered {', '.join(decision.categories)} "
            f"[{decision.severity}, risk {decision.risk_score:.1f}, {decision.total_bits:.1f}b]: {notes_str}."
        )
        sample_routes = list(dict.fromkeys(reversed(actor.recent_routes)))[:6]

        signals: dict[str, object] = {
            "evidence_bits": decision.total_bits,
            "calibration_emit_bits": round(effective_emit_bits, 3),
            "log_mad_byte_z": round(log_mad_byte_z, 3),
            "log_mad_page_z": round(log_mad_page_z, 3),
            # STRICTLY verified per-event tenant & identity snapshot (ZERO fallback to raw jwt_*!)
            "tenant_org_hash": identity_decision.active_tenant,
            "actor_tenant": identity_decision.active_tenant,
            "resource_owner_tenant": identity_decision.resource_owner_tenant,
            "principal_id": identity_decision.principal_id,
            "credential_id": identity_decision.credential_id,
            "identity_reason_codes": list(identity_decision.reason_codes),
            "identity_decision": identity_decision.to_snapshot_dict(),
            "prior_bits": decision.prior_bits,
            "instant_bits": decision.instant_bits,
            "window_bits": decision.window_bits_after,
            "evidence_breakdown": decision.channel_bits,
            "vector_distance": round(max(self_dist, peer_dist * 0.4), 4),
            "self_vector_distance": round(self_dist, 4),
            "self_regime_z": round(self_regime_z, 3),
            "peer_vector_distance": round(peer_dist, 4),
            "markov_surprisal": round(eff_markov_surp, 4),
            "rolling_markov_surprisal": round(actor.rolling_markov_surprisal, 4),
            "markov_prob": round(markov_prob, 5),
            "route_rarity_bits": round(route_rarity_bits, 3),
            "veteran_adopted_transition": veteran_adopted_tx,
            "distinct_ids_window": eval_ctx.max_slot_distinct,
            "total_distinct_ids_window": int(id_metrics["total_distinct_ids"]),  # type: ignore[arg-type]
            "id_novelty_rate": round(eval_ctx.id_novelty_rate, 4),
            "max_monotonic_run": eval_ctx.max_monotonic_run,
            "cross_actor_id_hits": eval_ctx.cross_id_hits,
            "cross_actor_distinct_owners": eval_ctx.cross_owners,
            "step0_recon_linked": bool(recon_info["linked"]),
            "step0_fast_scrape": bool(recon_info["fast_scrape"]),
            "recon_paths": recon_info["recon_paths"],
            "post_recon_unique_routes": int(recon_info["post_recon_unique_routes"]),  # type: ignore[arg-type]
            "context_shift_flags": decision.context_flags,
            "blast_radius_multiplier": blast_radius,
            "sequence_surprisal": round(seq_score.rolling_surprisal, 4),
            "sequence_surprisal_instant": round(seq_score.instant_surprisal, 4),
            "sequence_surprisal_zscore": round(seq_score.surprisal_zscore, 3),
            "window_resp_bytes": win_stats["win_resp_bytes"],
            "resp_bytes_ratio": round(
                (event.resp_bytes / max(baseline_mean_bytes, 1.0)) if baseline_events >= 10 else rel_byte_ratio, 2
            ),
            "requested_page_size": event.requested_page_size,
            "route_clean_p50_bytes": round(clean_p50_b, 1),
            "route_clean_p90_bytes": round(clean_p90_b, 1),
            "route_clean_p90_page_size": round(clean_p90_p, 1) if clean_p90_p is not None else None,
            "route_clean_samples": int(clean_b_n),
            "route_page_clean_samples": int(clean_p_n),
            "route_window_sec": int(round(self.store.window_ms / 1000.0)),
            "route_rel_byte_ratio": round(rel_byte_ratio, 2),
            "route_byte_vs_p50": round(event.resp_bytes / clean_p50_b, 2) if clean_p50_b > 0 else None,
            "route_byte_vs_p90": round(event.resp_bytes / clean_p90_b, 2) if clean_p90_b > 0 else None,
            "page_size_ratio": round(page_size_ratio, 2),
            "cited_event_id": event.event_id,
            "cited_method": event.method,
            "cited_route_template": event.route_template,
            "cited_status_code": event.status_code,
            "cited_resp_bytes": event.resp_bytes,
            "cited_client_ip": event.client_ip,
            "cited_user_agent": event.user_agent,
            "cited_timestamp_ms": now_ms,
            "baseline_seen_ips": [ip for ip, _ in actor.baseline_ips.most_common(12)],
            "baseline_seen_uas": [ua for ua, _ in actor.baseline_uas.most_common(8)],
            "sensitive_list_routes_window": max(win_stats["bulk_routes"], win_stats["non_onboarding_sens_routes"]),
            "freshly_provisioned": actor.freshly_provisioned,
            "probation_weight": probation_w,
            "verified_role": identity_decision.primary_verified_role,
            "verified_roles": list(identity_decision.roles),
            "onboarding_cohort_warm": svc.onboarding.is_warm(),
            "in_clean_onboarding_cohort": in_clean_onboarding,
            "window_4xx_count": win_stats["win_4xx"],
            "window_4xx_rate": round(win_stats["win_4xx"] / max(1, len(actor.window)), 4),
            "iat_speedup_ratio": round(decision.iat_speedup, 2),
            "session_suspicion": round(actor.suspicion, 2),
            "baseline_events": baseline_events,
            "window_events": len(actor.window),
            "logical_profile_id": actor.actor_id,
            "linked_tokens_count": len(actor.linked_tokens),
            "regimes_count": len(actor.regimes),
            "pyramid_detections": [
                {"kind": p.kind, "tier": p.tier_name, "bucket_key": p.bucket_key, "stats": p.stats}
                for p in pyramid_detections
            ],
        }

        return AlertEvent(
            schema_version="1.0",
            alert_id=f"alt_{uuid.uuid4().hex[:16]}",
            timestamp_ms=now_ms,
            service=event.service,
            actor_id=event.actor_id,
            peer_cluster=actor.peer_cluster,
            severity=decision.severity,
            risk_score=decision.risk_score,
            confidence=confidence,
            categories=decision.categories,
            summary=summary,
            signals=signals,
            sample_routes=sample_routes,
            recommended_hook_action=action,
        )

    def _compute_window_stats(
        self,
        actor: ActorState,
        svc: ServiceState,
        emp: ServiceEmpiricalModel,
        now_ms: int,
        baseline_events: int,
        baseline_mean_bytes: float,
    ) -> dict[str, object]:
        win_4xx = win_5xx = win_auth_err = win_resp_bytes = large_cnt = large_sum = 0
        unusual_bulk_pulls = unusual_bulk_bytes = 0
        rec_10s = rec_60s = rec_60s_4xx = rec_60s_5xx = rec_60s_auth = detail_reads = 0
        rec_10s_iats: list[float] = []
        bulk_routes: set[str] = set()
        non_onb_sens_routes: set[str] = set()
        sens_bytes = 0

        prev_ts: int | None = None
        for item in actor.window:
            is_4xx = 400 <= item.status_code < 500
            is_5xx = 500 <= item.status_code < 600
            is_auth = item.status_code in (401, 403)
            if is_4xx:
                win_4xx += 1
                if is_auth:
                    win_auth_err += 1
            elif is_5xx:
                win_5xx += 1
            win_resp_bytes += item.resp_bytes
            if emp.is_route_tail_large(
                item.route_template,
                item.resp_bytes,
                method=item.method,
                baseline_events=baseline_events,
                baseline_mean_bytes=baseline_mean_bytes,
            ):
                large_cnt += 1
                large_sum += item.resp_bytes
            if item.total_id_count > 0 and 200 <= item.status_code < 300:
                detail_reads += 1
            if item.is_sensitive_list_route:
                sens_bytes += item.resp_bytes
                if not svc.onboarding.is_normal_onboarding_route(
                    item.route_template, item.requested_page_size, item.resp_bytes
                ):
                    non_onb_sens_routes.add(item.route_template)
                if item.is_bulk_list_pull:
                    bulk_routes.add(item.route_template)
            if item.is_actor_route_unusual_bulk:
                unusual_bulk_pulls += 1
                unusual_bulk_bytes += item.resp_bytes
            age_ms = now_ms - item.timestamp_ms
            if age_ms <= 10_000:
                rec_10s += 1
                if prev_ts is not None and item.timestamp_ms >= prev_ts and (now_ms - prev_ts) <= 10_000:
                    rec_10s_iats.append((item.timestamp_ms - prev_ts) / 1000.0)
            if age_ms <= 60_000:
                rec_60s += 1
                if is_4xx:
                    rec_60s_4xx += 1
                elif is_5xx:
                    rec_60s_5xx += 1
                if is_auth:
                    rec_60s_auth += 1
            prev_ts = item.timestamp_ms

        tail = list(actor.window)[-15:]
        tail_4xx = sum(1 for x in tail if 400 <= x.status_code < 500)
        tail_5xx = sum(1 for x in tail if 500 <= x.status_code < 600)
        tail_auth = sum(1 for x in tail if x.status_code in (401, 403))
        win_len = len(actor.window)
        eff_4xx_rate = max(
            win_4xx / win_len if win_len else 0.0,
            tail_4xx / len(tail) if tail else 0.0,
            rec_60s_4xx / rec_60s if rec_60s else 0.0,
        )
        eff_5xx_rate = max(
            win_5xx / win_len if win_len else 0.0,
            tail_5xx / len(tail) if tail else 0.0,
            rec_60s_5xx / rec_60s if rec_60s else 0.0,
        )
        win_err = win_4xx + win_5xx
        tail_err = tail_4xx + tail_5xx
        rec_60s_err = rec_60s_4xx + rec_60s_5xx
        eff_err_rate = max(
            win_err / win_len if win_len else 0.0,
            tail_err / len(tail) if tail else 0.0,
            rec_60s_err / rec_60s if rec_60s else 0.0,
        )
        return {
            "win_4xx": win_4xx,
            "win_auth_err": win_auth_err,
            "max_4xx": max(win_4xx, tail_4xx, rec_60s_4xx),
            "max_auth_err": max(win_auth_err, tail_auth, rec_60s_auth),
            "eff_4xx_rate": eff_4xx_rate,
            "win_5xx": win_5xx,
            "max_5xx": max(win_5xx, tail_5xx, rec_60s_5xx),
            "eff_5xx_rate": eff_5xx_rate,
            "max_err": max(win_err, tail_err, rec_60s_err),
            "eff_err_rate": eff_err_rate,
            "win_resp_bytes": win_resp_bytes,
            "large_resp_count": large_cnt,
            "large_resp_bytes_sum": large_sum,
            "recent_10s_count": rec_10s,
            "recent_60s_count": rec_60s,
            "recent_median_iat": float(np.median(rec_10s_iats)) if len(rec_10s_iats) >= 5 else None,
            "zero_detail_reads": detail_reads == 0,
            "bulk_routes": len(bulk_routes),
            "non_onboarding_sens_routes": len(non_onb_sens_routes),
            "sens_bytes": sens_bytes,
            "unusual_bulk_pulls": unusual_bulk_pulls,
            "unusual_bulk_bytes": unusual_bulk_bytes,
        }

    def _update_onboarding_session(
        self,
        svc: ServiceState,
        actor: ActorState,
        event: TelemetryEvent,
        we: WindowEvent,
        alert_emitted: bool,
        had_foreign_idor: bool,
    ) -> None:
        sess = actor.pending_onboarding
        if sess is None or sess.finalized:
            return
        sess.event_count += 1
        if alert_emitted:
            sess.had_alert = True
        if had_foreign_idor:
            sess.had_foreign_idor = True
        if event.status_code in (401, 403):
            sess.had_auth_err = True
        if 200 <= event.status_code < 300 and not we.is_recon:
            sess.all_routes.add(event.route_template)
            if (event.timestamp_ms - sess.started_ms) <= 2_500 and len(sess.mount_routes) < 8:
                if event.route_template not in sess.mount_routes:
                    sess.mount_routes.append(event.route_template)
            if we.total_id_count > 0:
                sess.saw_detail = True
            elif we.is_sensitive_list_route and not sess.saw_detail:
                sess.list_pulls_before_detail += 1
            if event.requested_page_size is not None:
                sess.route_page_sizes[event.route_template] = max(
                    sess.route_page_sizes.get(event.route_template, 0), event.requested_page_size
                )
            sess.route_resp_bytes[event.route_template] = max(
                sess.route_resp_bytes.get(event.route_template, 0), event.resp_bytes
            )
        svc.onboarding.maybe_commit_session(sess, event.timestamp_ms, actor.last_risk_score)

    def list_actors(self, service: str | None = None, limit: int = 200) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        services = [service] if service else sorted(self.store.services.keys())
        for svc_name in services:
            svc = self.store.services.get(svc_name)
            if svc is None:
                continue
            for a in svc.actors.values():
                top_routes = [r for r, _ in a.baseline_route_counts.most_common(5)] or list(
                    dict.fromkeys(reversed(a.recent_routes))
                )[:5]
                verdict_info = self.profile_verdicts.get((a.service, a.actor_id))
                is_vet = a.is_veteran(a.last_seen_ms)
                prob_w = a.probation_weight(a.last_seen_ms)
                if a.actor_type == "anonymous":
                    trust_tier = "anonymous"
                elif is_vet:
                    trust_tier = "veteran"
                elif a.freshly_provisioned or prob_w > 0.0 or a.baseline_events < 25:
                    trust_tier = "probation"
                else:
                    trust_tier = "established"
                linked_toks = sorted(a.linked_tokens or {a.actor_id})
                rows.append(
                    {
                        "service": a.service,
                        "actor_id": a.actor_id,
                        "actor_type": a.actor_type,
                        "trust_tier": trust_tier,
                        "peer_cluster": a.peer_cluster,
                        "total_events": a.total_events,
                        "baseline_events": a.baseline_events,
                        "window_events": len(a.window),
                        "risk_score": round(a.last_risk_score, 2),
                        "evidence_bits": round(a.last_evidence_bits, 2),
                        "suspicion": round(a.suspicion, 2),
                        "alert_count": a.alert_count,
                        "self_vector_distance": round(a.self_vector_distance, 4),
                        "peer_vector_distance": round(a.peer_vector_distance, 4),
                        "rolling_markov_surprisal": round(a.rolling_markov_surprisal, 4),
                        "rolling_sequence_surprisal": round(a.rolling_seq_surprisal, 4),
                        "seen_ips_count": len(a.seen_ips),
                        "seen_ips": sorted(a.seen_ips)[:20],
                        "seen_uas_count": len(a.seen_uas),
                        "seen_uas": sorted(a.seen_uas)[:12],
                        "linked_tokens_count": len(linked_toks),
                        "linked_tokens": linked_toks,
                        "regimes_count": len(a.regimes),
                        "regimes": [
                            {
                                "index": idx + 1,
                                "label": (
                                    "High-cadence burst"
                                    if float(reg.centroid[4]) >= 0.45
                                    else (
                                        "Write-heavy workflow"
                                        if float(reg.centroid[5]) >= 0.35
                                        else "Steady read pattern"
                                    )
                                ),
                                "count": reg.count,
                                "last_seen_ms": reg.last_seen_ms,
                                "top_routes": top_routes[:3],
                            }
                            for idx, reg in enumerate(a.regimes)
                        ],
                        "is_veteran": is_vet,
                        "freshly_provisioned": a.freshly_provisioned,
                        "probation_weight": prob_w,
                        "verified_principal_id": a.verified_principal_id,
                        "principal_kind": a.principal_kind,
                        "credential_ids": sorted(a.credential_ids),
                        "session_ids": sorted(a.session_ids),
                        "heuristic_linked_tokens": sorted(a.heuristic_linked_tokens),
                        "verified_role": (
                            (a.last_verified_identity_summary["roles"][0] if a.last_verified_identity_summary.get("roles") else None)
                            if a.last_verified_identity_summary
                            else None
                        ),
                        "tenant_org_hash": (
                            a.last_verified_identity_summary.get("active_tenant")
                            if a.last_verified_identity_summary
                            else None
                        ),
                        "last_verified_identity": a.last_verified_identity_summary,
                        "verdict": verdict_info["verdict"] if verdict_info else None,
                        "last_seen_ms": a.last_seen_ms,
                        "top_routes": top_routes,
                        "feature_vector": vector_to_dict(a.window_vector),
                        "baseline_vector": vector_to_dict(a.baseline_vector),
                    }
                )
        rows.sort(key=lambda r: (float(r["risk_score"]), int(r["total_events"])), reverse=True)
        return rows[:limit]
