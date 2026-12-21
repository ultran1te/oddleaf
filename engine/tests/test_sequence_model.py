"""Tests for Layer-3 pure-NumPy self-supervised next-event sequence surprisal model."""

from __future__ import annotations

import time

from oddleaf_engine.sequence_model import ServiceSequenceModel

from .helpers import make_event


def test_sequence_model_learns_normal_and_flags_anomalous_sequence() -> None:
    model = ServiceSequenceModel(warmup_steps=30)
    normal_routes = [
        ("/api/v1/dashboard", "GET", 200, 2000),
        ("/api/v1/projects", "GET", 200, 3500),
        ("/api/v1/projects/{int}", "GET", 200, 1800),
        ("/api/v1/issues", "GET", 200, 2400),
    ]

    ts = 1_700_000_000_000
    early_surprisals: list[float] = []
    late_surprisals: list[float] = []

    for step in range(120):
        route, method, status, rbytes = normal_routes[step % len(normal_routes)]
        ts += 2000
        ev = make_event(
            timestamp_ms=ts,
            actor_id="tok:normal",
            method=method,
            route_template=route,
            status_code=status,
            resp_bytes=rbytes,
        )
        score, tok, h_prev = model.score_event("tok:normal", ev, dt_s=2.0, novel_id_count=0, total_id_count=1)
        model.commit_and_train("tok:normal", ev, tok, h_prev, score, train=True)
        if step < 12:
            early_surprisals.append(score.instant_surprisal)
        elif step >= 100:
            late_surprisals.append(score.instant_surprisal)

    assert model.train_steps == 120
    # Model learns the normal workflow and reduces surprisal substantially
    assert sum(late_surprisals) / len(late_surprisals) < sum(early_surprisals) / len(early_surprisals)

    # Now feed an anomalous attack sequence to a test actor
    attack_scores = []
    for i in range(6):
        ts += 50
        ev = make_event(
            timestamp_ms=ts,
            actor_id="tok:attacker",
            method="DELETE",
            route_template=f"/api/v1/admin/secret_dump_{i}",
            status_code=403,
            resp_bytes=600_000,
        )
        score, tok, h_prev = model.score_event("tok:attacker", ev, dt_s=0.05, novel_id_count=2, total_id_count=2)
        model.commit_and_train("tok:attacker", ev, tok, h_prev, score, train=False)
        attack_scores.append(score)

    assert attack_scores[-1].model_ready is True
    assert attack_scores[-1].surprisal_zscore > 3.0
    assert attack_scores[-1].rolling_surprisal > model.surprisal_mean + 3.0

    # A single-event branch switch on a normal actor should be smoothed by the rolling window
    ts += 2000
    ev_branch = make_event(
        timestamp_ms=ts,
        actor_id="tok:normal",
        method="GET",
        route_template="/api/v1/rare_benign_tab",
        status_code=200,
        resp_bytes=2000,
    )
    branch_score, _, _ = model.score_event("tok:normal", ev_branch, dt_s=2.0, novel_id_count=0, total_id_count=0)
    assert branch_score.rolling_surprisal < branch_score.instant_surprisal
    assert branch_score.surprisal_zscore < 4.5


def test_sequence_model_cpu_latency_under_1ms() -> None:
    model = ServiceSequenceModel()
    ev = make_event(route_template="/api/v1/items/{int}", resp_bytes=1200)
    # Warmup JIT/caches
    for i in range(20):
        score, tok, h_prev = model.score_event("tok:bench", ev, 1.0, 0, 1)
        model.commit_and_train("tok:bench", ev, tok, h_prev, score, train=True)

    n = 250
    t0 = time.perf_counter()
    for i in range(n):
        ev_i = make_event(route_template=f"/api/v1/route_{i % 20}", resp_bytes=1024 + i)
        score, tok, h_prev = model.score_event("tok:bench", ev_i, 0.5, 0, 1)
        model.commit_and_train("tok:bench", ev_i, tok, h_prev, score, train=True)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    avg_ms = elapsed_ms / n
    assert avg_ms < 1.0, f"Expected < 1.0 ms/event, got {avg_ms:.3f} ms"
