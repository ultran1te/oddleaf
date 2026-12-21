"""Tests for behavioral feature vectors and pure-NumPy peer-group clustering."""

from __future__ import annotations

import numpy as np

from oddleaf_engine.detector import BehavioralDetector
from oddleaf_engine.features import FEATURE_DIM, FEATURE_NAMES, vector_distance
from oddleaf_engine.schemas import ExtractedID

from .helpers import make_event


def test_peer_clustering_separates_behavioral_archetypes() -> None:
    det = BehavioralDetector()
    base_ts = 1_700_000_000_000

    # 3 rhythmic service bots: fixed 2s cadence, single route, tiny payload
    for idx in range(3):
        ts = base_ts
        for step in range(25):
            ts += 2000
            det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="svc",
                    actor_id=f"tok:bot_{idx}",
                    client_ip=f"10.0.1.{idx+1}",
                    user_agent="oddleaf-ci/1.0",
                    method="GET",
                    route_template="/api/v1/status",
                    resp_bytes=320,
                )
            )

    # 3 interactive humans: varied routes, occasional writes, 4-10s pacing, larger payloads
    human_routes = [
        "/api/v1/projects",
        "/api/v1/projects/{int}",
        "/api/v1/issues",
        "/api/v1/issues/{int}",
        "/api/v1/comments",
        "/api/v1/profile",
    ]
    rng = np.random.default_rng(7)
    for idx in range(3):
        ts = base_ts
        for step in range(25):
            ts += int(rng.integers(3000, 12000))
            route = human_routes[step % len(human_routes)]
            method = "POST" if route == "/api/v1/comments" else "GET"
            eids = (
                [ExtractedID(slot="path:3", value_hash=f"h_{idx}_{step % 2}", kind="int", numeric_value=step % 2 + 1)]
                if "{int}" in route
                else []
            )
            det.process_event(
                make_event(
                    timestamp_ms=ts,
                    service="svc",
                    actor_id=f"sess:human_{idx}",
                    actor_type="session",
                    client_ip=f"10.0.2.{idx+1}",
                    user_agent="Mozilla/5.0 Chrome/130",
                    method=method,
                    route_template=route,
                    extracted_ids=eids,
                    resp_bytes=12_000,
                )
            )

    clusters = det.clusters.all_clusters(service="svc")
    assert len(clusters) >= 2

    svc = det.store.get_service("svc")
    bot_clusters = {svc.actors[f"tok:bot_{i}"].peer_cluster for i in range(3)}
    human_clusters = {svc.actors[f"sess:human_{i}"].peer_cluster for i in range(3)}
    assert len(bot_clusters) == 1
    assert len(human_clusters) == 1
    assert bot_clusters != human_clusters

    for actor in svc.actors.values():
        assert actor.baseline_vector is not None
        assert actor.baseline_vector.shape == (FEATURE_DIM,)
        assert len(FEATURE_NAMES) == FEATURE_DIM


def test_vector_distance_properties() -> None:
    v1 = np.array([0.2, 0.3, 0.5, 0.1, 0.0, 0.1, 0.0, 0.0, 0.1, 0.1, 0.3, 0.4, 1.0])
    v2 = v1.copy()
    v3 = np.array([0.9, 0.9, 0.05, 0.8, 0.9, 0.8, 0.7, 0.1, 0.9, 0.95, 0.9, 1.0, 0.3])
    assert vector_distance(v1, v2) == 0.0
    assert vector_distance(v1, v3) > 1.0
