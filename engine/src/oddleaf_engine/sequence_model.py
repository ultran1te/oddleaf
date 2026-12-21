"""Layer-3 lightweight self-supervised next-event sequence surprisal model (pure NumPy).

Architecture:
- Tokenizes each TelemetryEvent into 6 factored discrete indices:
  (method, route_id, status_bucket, dt_bucket, size_bucket, id_novelty_bucket)
- Maintains a compact per-actor recurrent context vector h_t in R^24:
  h_t = tanh(0.55 * h_{t-1} + sum_f E_f[x_{t,f}])
- Predicts next event components via 6 factored linear softmax heads from h_{t-1}.
- Trains online via 1-step truncated BPTT / SGD strictly on non-anomalous events.
- Executes in < 0.2 ms per event on CPU with zero heavy ML runtime dependencies.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass

import numpy as np

from oddleaf_engine.schemas import TelemetryEvent

METHOD_MAP: dict[str, int] = {
    "GET": 0,
    "POST": 1,
    "PUT": 2,
    "PATCH": 3,
    "DELETE": 4,
}
NUM_METHODS = 6  # + OTHER
NUM_STATUS = 6  # 2xx, 3xx, 401/403, 404, 4xx_other, 5xx
NUM_DT = 5  # burst, fast, normal, slow, idle
NUM_SIZE = 5  # tiny, small, medium, large, huge
NUM_NOVELTY = 4  # none, seen, mixed, all_new

HEAD_WEIGHTS = (1.0, 0.65, 0.85, 0.50, 0.70, 0.70)


@dataclass(slots=True)
class EventTokens:
    route_id: int
    method_id: int
    status_id: int
    dt_id: int
    size_id: int
    novelty_id: int
    is_new_route: bool


@dataclass(slots=True)
class SequenceScore:
    instant_surprisal: float
    rolling_surprisal: float
    surprisal_zscore: float
    model_ready: bool
    train_steps: int


def _softmax_and_nll(logits: np.ndarray, target: int) -> tuple[np.ndarray, float]:
    max_val = float(np.max(logits))
    shifted = logits - max_val
    exp_x = np.exp(shifted)
    denom = float(np.sum(exp_x))
    probs = exp_x / denom
    p_t = max(float(probs[target]), 1e-9)
    return probs, -math.log(p_t)


def _bucket_status(code: int) -> int:
    if 200 <= code < 300:
        return 0
    if 300 <= code < 400:
        return 1
    if code in (401, 403):
        return 2
    if code == 404:
        return 3
    if 400 <= code < 500:
        return 4
    return 5


def _bucket_dt(dt_s: float | None) -> int:
    if dt_s is None or dt_s >= 30.0:
        return 4
    if dt_s < 0.2:
        return 0
    if dt_s < 1.0:
        return 1
    if dt_s < 5.0:
        return 2
    return 3


def _bucket_size(resp_bytes: int) -> int:
    if resp_bytes < 256:
        return 0
    if resp_bytes < 4096:
        return 1
    if resp_bytes < 65_536:
        return 2
    if resp_bytes < 524_288:
        return 3
    return 4


def _bucket_novelty(novel_count: int, total_count: int) -> int:
    if total_count <= 0:
        return 0
    if novel_count <= 0:
        return 1
    if novel_count < total_count:
        return 2
    return 3


class ServiceSequenceModel:
    """Self-supervised online factored neural next-event sequence model for one service."""

    def __init__(
        self,
        embed_dim: int = 24,
        max_routes: int = 512,
        learning_rate: float = 0.04,
        weight_decay: float = 1e-4,
        warmup_steps: int = 150,
        rolling_window: int = 5,
        seed: int = 1337,
    ) -> None:
        self.dim = embed_dim
        self.max_routes = max_routes
        self.lr = learning_rate
        self.wd = weight_decay
        self.warmup_steps = warmup_steps
        self.rolling_window = max(2, rolling_window)

        rng = np.random.default_rng(seed)
        scale = 0.15

        # Route vocabulary: index 0 is reserved for UNK / unseen route
        self.route_to_id: dict[str, int] = {}
        self.active_routes: int = 1  # starts with UNK only

        # Factored input embeddings
        self.E_route = rng.normal(0.0, scale, size=(max_routes, embed_dim))
        self.E_method = rng.normal(0.0, scale, size=(NUM_METHODS, embed_dim))
        self.E_status = rng.normal(0.0, scale, size=(NUM_STATUS, embed_dim))
        self.E_dt = rng.normal(0.0, scale, size=(NUM_DT, embed_dim))
        self.E_size = rng.normal(0.0, scale, size=(NUM_SIZE, embed_dim))
        self.E_nov = rng.normal(0.0, scale, size=(NUM_NOVELTY, embed_dim))

        # Factored output projection heads
        self.W_route = rng.normal(0.0, 0.08, size=(max_routes, embed_dim))
        self.b_route = np.zeros(max_routes, dtype=np.float64)
        # Mild negative bias on UNK so genuinely unseen routes produce clear surprisal
        self.b_route[0] = -1.2

        self.W_method = rng.normal(0.0, 0.08, size=(NUM_METHODS, embed_dim))
        self.b_method = np.zeros(NUM_METHODS, dtype=np.float64)

        self.W_status = rng.normal(0.0, 0.08, size=(NUM_STATUS, embed_dim))
        self.b_status = np.zeros(NUM_STATUS, dtype=np.float64)

        self.W_dt = rng.normal(0.0, 0.08, size=(NUM_DT, embed_dim))
        self.b_dt = np.zeros(NUM_DT, dtype=np.float64)

        self.W_size = rng.normal(0.0, 0.08, size=(NUM_SIZE, embed_dim))
        self.b_size = np.zeros(NUM_SIZE, dtype=np.float64)

        self.W_nov = rng.normal(0.0, 0.08, size=(NUM_NOVELTY, embed_dim))
        self.b_nov = np.zeros(NUM_NOVELTY, dtype=np.float64)

        # Per-actor recurrent context state, previous token, and rolling surprisal window
        self._actor_h: dict[str, np.ndarray] = {}
        self._actor_prev_tok: dict[str, EventTokens] = {}
        self._actor_recent_surprisals: dict[str, deque[float]] = {}
        self._actor_rolling: dict[str, float] = {}

        # Benign surprisal distribution stats (for calibrated z-score)
        self.train_steps: int = 0
        self.surprisal_mean: float = 4.0
        self.surprisal_var: float = 1.0
        self._warmup_samples: deque[float] = deque(maxlen=150)

    def tokenize(
        self,
        event: TelemetryEvent,
        dt_s: float | None,
        novel_id_count: int,
        total_id_count: int,
    ) -> EventTokens:
        rid = self.route_to_id.get(event.route_template)
        is_new = rid is None
        return EventTokens(
            route_id=0 if is_new else rid,
            method_id=METHOD_MAP.get(event.method.upper(), NUM_METHODS - 1),
            status_id=_bucket_status(event.status_code),
            dt_id=_bucket_dt(dt_s),
            size_id=_bucket_size(event.resp_bytes),
            novelty_id=_bucket_novelty(novel_id_count, total_id_count),
            is_new_route=is_new,
        )

    def _embed(self, tok: EventTokens) -> np.ndarray:
        return (
            self.E_route[tok.route_id]
            + self.E_method[tok.method_id]
            + self.E_status[tok.status_id]
            + self.E_dt[tok.dt_id]
            + self.E_size[tok.size_id]
            + self.E_nov[tok.novelty_id]
        )

    def score_event(
        self,
        actor_id: str,
        event: TelemetryEvent,
        dt_s: float | None,
        novel_id_count: int,
        total_id_count: int,
    ) -> tuple[SequenceScore, EventTokens, np.ndarray]:
        """Score next-event surprisal BEFORE updating model weights or actor hidden state.

        Returns (SequenceScore, EventTokens, h_prev) so commit_and_train can update
        hidden state and optionally run online SGD if the event is benign.
        """
        tok = self.tokenize(event, dt_s, novel_id_count, total_id_count)
        h_prev = self._actor_h.get(actor_id)
        if h_prev is None:
            h_prev = np.zeros(self.dim, dtype=np.float64)

        vr = max(2, self.active_routes)
        logits_r = self.W_route[:vr] @ h_prev + self.b_route[:vr]
        logits_m = self.W_method @ h_prev + self.b_method
        logits_s = self.W_status @ h_prev + self.b_status
        logits_d = self.W_dt @ h_prev + self.b_dt
        logits_z = self.W_size @ h_prev + self.b_size
        logits_n = self.W_nov @ h_prev + self.b_nov

        _, nll_r = _softmax_and_nll(logits_r, tok.route_id)
        _, nll_m = _softmax_and_nll(logits_m, tok.method_id)
        _, nll_s = _softmax_and_nll(logits_s, tok.status_id)
        _, nll_d = _softmax_and_nll(logits_d, tok.dt_id)
        _, nll_z = _softmax_and_nll(logits_z, tok.size_id)
        _, nll_n = _softmax_and_nll(logits_n, tok.novelty_id)

        # Extra penalty for a completely unseen route once model has matured
        if tok.is_new_route and self.train_steps >= self.warmup_steps:
            nll_r = max(nll_r, math.log(max(vr, 4)) + 1.0)

        w_r, w_m, w_s, w_d, w_z, w_n = HEAD_WEIGHTS
        instant = (
            w_r * nll_r
            + w_m * nll_m
            + w_s * nll_s
            + w_d * nll_d
            + w_z * nll_z
            + w_n * nll_n
        )

        # True rolling-window mean over last N events (prevents single-event branch spikes)
        recent = self._actor_recent_surprisals.get(actor_id)
        if recent:
            tail = list(recent)[-(self.rolling_window - 1) :]
            window_vals = tail + [instant]
        else:
            window_vals = [instant]
        rolling = sum(window_vals) / len(window_vals)

        ready = self.train_steps >= self.warmup_steps
        std = max(math.sqrt(max(self.surprisal_var, 1e-4)), 1.0)
        # Only report z-score once rolling window has >= 4 events to suppress single-event spikes
        zscore = (
            (rolling - self.surprisal_mean) / std
            if (ready and len(window_vals) >= min(4, self.rolling_window))
            else 0.0
        )

        score = SequenceScore(
            instant_surprisal=instant,
            rolling_surprisal=rolling,
            surprisal_zscore=zscore,
            model_ready=ready,
            train_steps=self.train_steps,
        )
        return score, tok, h_prev

    def commit_and_train(
        self,
        actor_id: str,
        event: TelemetryEvent,
        tok: EventTokens,
        h_prev: np.ndarray,
        score: SequenceScore,
        train: bool,
    ) -> None:
        """Advance actor recurrent state and run 1-step online SGD if train=True."""
        recent = self._actor_recent_surprisals.get(actor_id)
        if recent is None:
            recent = deque(maxlen=self.rolling_window)
            self._actor_recent_surprisals[actor_id] = recent
        recent.append(score.instant_surprisal)
        self._actor_rolling[actor_id] = score.rolling_surprisal

        # Register newly seen route only when training on benign traffic (or during warmup)
        if tok.is_new_route and (train or self.train_steps < self.warmup_steps):
            if event.route_template not in self.route_to_id:
                if self.active_routes < self.max_routes:
                    new_id = self.active_routes
                    self.route_to_id[event.route_template] = new_id
                    self.active_routes += 1
                    tok = EventTokens(
                        route_id=new_id,
                        method_id=tok.method_id,
                        status_id=tok.status_id,
                        dt_id=tok.dt_id,
                        size_id=tok.size_id,
                        novelty_id=tok.novelty_id,
                        is_new_route=False,
                    )

        if train:
            self._sgd_step(actor_id, tok, h_prev, score.instant_surprisal)

        # Advance per-actor recurrent hidden state h_t = tanh(0.55 * h_{t-1} + emb(x_t))
        h_next = np.tanh(0.55 * h_prev + self._embed(tok))
        self._actor_h[actor_id] = h_next
        self._actor_prev_tok[actor_id] = tok

    def _sgd_step(
        self,
        actor_id: str,
        tok: EventTokens,
        h_prev: np.ndarray,
        instant_surprisal: float,
    ) -> None:
        vr = max(2, self.active_routes)
        probs_r, _ = _softmax_and_nll(self.W_route[:vr] @ h_prev + self.b_route[:vr], tok.route_id)
        probs_m, _ = _softmax_and_nll(self.W_method @ h_prev + self.b_method, tok.method_id)
        probs_s, _ = _softmax_and_nll(self.W_status @ h_prev + self.b_status, tok.status_id)
        probs_d, _ = _softmax_and_nll(self.W_dt @ h_prev + self.b_dt, tok.dt_id)
        probs_z, _ = _softmax_and_nll(self.W_size @ h_prev + self.b_size, tok.size_id)
        probs_n, _ = _softmax_and_nll(self.W_nov @ h_prev + self.b_nov, tok.novelty_id)

        w_r, w_m, w_s, w_d, w_z, w_n = HEAD_WEIGHTS

        dr = probs_r
        dr[tok.route_id] -= 1.0
        dr *= w_r

        dm = probs_m
        dm[tok.method_id] -= 1.0
        dm *= w_m

        ds = probs_s
        ds[tok.status_id] -= 1.0
        ds *= w_s

        dd = probs_d
        dd[tok.dt_id] -= 1.0
        dd *= w_d

        dz = probs_z
        dz[tok.size_id] -= 1.0
        dz *= w_z

        dn = probs_n
        dn[tok.novelty_id] -= 1.0
        dn *= w_n

        # Accumulate gradient w.r.t. h_prev BEFORE updating head weights
        dh = (
            self.W_route[:vr].T @ dr
            + self.W_method.T @ dm
            + self.W_status.T @ ds
            + self.W_dt.T @ dd
            + self.W_size.T @ dz
            + self.W_nov.T @ dn
        )
        dh = np.clip(dh, -2.0, 2.0)

        lr = self.lr
        decay = 1.0 - lr * self.wd

        self.W_route[:vr] = self.W_route[:vr] * decay - lr * np.outer(dr, h_prev)
        self.b_route[:vr] -= lr * dr

        self.W_method = self.W_method * decay - lr * np.outer(dm, h_prev)
        self.b_method -= lr * dm

        self.W_status = self.W_status * decay - lr * np.outer(ds, h_prev)
        self.b_status -= lr * ds

        self.W_dt = self.W_dt * decay - lr * np.outer(dd, h_prev)
        self.b_dt -= lr * dd

        self.W_size = self.W_size * decay - lr * np.outer(dz, h_prev)
        self.b_size -= lr * dz

        self.W_nov = self.W_nov * decay - lr * np.outer(dn, h_prev)
        self.b_nov -= lr * dn

        # 1-step backprop into previous token's factored embeddings
        prev_tok = self._actor_prev_tok.get(actor_id)
        if prev_tok is not None:
            d_emb = dh * (1.0 - h_prev * h_prev)
            step = lr * 0.5 * d_emb
            self.E_route[prev_tok.route_id] = self.E_route[prev_tok.route_id] * decay - step
            self.E_method[prev_tok.method_id] = self.E_method[prev_tok.method_id] * decay - step
            self.E_status[prev_tok.status_id] = self.E_status[prev_tok.status_id] * decay - step
            self.E_dt[prev_tok.dt_id] = self.E_dt[prev_tok.dt_id] * decay - step
            self.E_size[prev_tok.size_id] = self.E_size[prev_tok.size_id] * decay - step
            self.E_nov[prev_tok.novelty_id] = self.E_nov[prev_tok.novelty_id] * decay - step

        self.train_steps += 1
        # Update normal surprisal distribution stats over a broad sample window
        if self.train_steps <= self.warmup_steps:
            self._warmup_samples.append(instant_surprisal)
            if len(self._warmup_samples) >= 20:
                samples = list(self._warmup_samples)[-100:]
                arr = np.asarray(samples, dtype=np.float64)
                self.surprisal_mean = float(np.mean(arr))
                self.surprisal_var = float(np.var(arr))
        else:
            alpha = 0.015
            delta = instant_surprisal - self.surprisal_mean
            self.surprisal_mean += alpha * delta
            self.surprisal_var = (1.0 - alpha) * self.surprisal_var + alpha * (delta * delta)


class SequenceModelManager:
    """Manages per-service Layer-3 sequence surprisal models."""

    def __init__(self) -> None:
        self._by_service: dict[str, ServiceSequenceModel] = {}

    def reset(self) -> None:
        self._by_service.clear()

    def get(self, service: str) -> ServiceSequenceModel:
        model = self._by_service.get(service)
        if model is None:
            model = ServiceSequenceModel()
            self._by_service[service] = model
        return model

    def total_train_steps(self) -> int:
        return sum(m.train_steps for m in self._by_service.values())
