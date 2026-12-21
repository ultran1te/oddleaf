"""High-throughput, constant-memory offline replay runner for Oddleaf TelemetryEvent NDJSON streams.

Streams plain or gzip-compressed NDJSON TelemetryEvent files line-by-line and feeds every event
through the exact unchanged `BehavioralDetector.process_event()` pipeline.

CLI usage:
    python -m oddleaf_engine.replay --input events.ndjson.gz \\
        --alerts-out alerts.ndjson --stats-out replay_stats.json
"""

from __future__ import annotations

import argparse
import gzip
import html as html_lib
import io
import json
import resource
import sys
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, TextIO

import httpx

import oddleaf_engine
from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.policy import load_policy
from oddleaf_engine.schemas import AlertEvent, TelemetryEvent

_GZIP_MAGIC = b"\x1f\x8b"
_IO_BUFFER_BYTES = 1024 * 1024  # 1 MiB buffered streaming I/O


def get_peak_rss_mb() -> float:
    """Return process peak resident set size in MiB (cross-platform macOS/Linux)."""
    ru_maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        # macOS reports ru_maxrss in bytes
        return ru_maxrss / (1024.0 * 1024.0)
    # Linux reports ru_maxrss in KiB
    return ru_maxrss / 1024.0


def collect_detector_stats(detector: BehavioralDetector) -> dict[str, Any]:
    """Collect a JSON-serializable summary of detector state matching `/v1/stats`."""
    get_stats_fn = getattr(detector, "get_stats", None)
    if callable(get_stats_fn):
        return dict(get_stats_fn())

    active_services = sorted(detector.store.services.keys())
    active_actors = sum(len(svc.actors) for svc in detector.store.services.values())
    clusters_count = len(detector.clusters.all_clusters())
    return {
        "events_processed": detector.events_processed,
        "events_ingested": detector.events_processed,
        "alerts_generated": detector.alerts_generated,
        "alerts_emitted": detector.alerts_generated,
        "alerts_by_severity": dict(detector.alerts_by_severity),
        "alerts_by_category": dict(detector.alerts_by_category),
        "active_services": len(active_services),
        "services": active_services,
        "active_actors": active_actors,
        "clusters_count": clusters_count,
        "sequence_model_steps": detector.seq_models.total_train_steps(),
        "avg_process_ms": round(detector.avg_process_ms, 4),
    }


def _open_ndjson_stream(path: Path) -> tuple[BinaryIO, BinaryIO, bool, int]:
    """Open plain or gzip NDJSON file for constant-memory line streaming.

    Returns (line_stream, raw_file_handle, is_gzip, file_size_bytes).
    Keeping `raw_file_handle` lets us inspect compressed byte offset via `raw_fh.tell()`
    for O(1) progress and ETA estimation even on `.ndjson.gz` files.
    """
    file_size = path.stat().st_size
    raw_fh = path.open("rb", buffering=_IO_BUFFER_BYTES)
    magic = raw_fh.read(2)
    raw_fh.seek(0)
    is_gzip = magic == _GZIP_MAGIC or (file_size == 0 and path.suffix.lower() == ".gz")
    if is_gzip and file_size > 0:
        gz_fh = gzip.GzipFile(fileobj=raw_fh, mode="rb")
        buffered: BinaryIO = io.BufferedReader(gz_fh, buffer_size=_IO_BUFFER_BYTES)  # type: ignore[assignment]
        return buffered, raw_fh, True, file_size
    return raw_fh, raw_fh, is_gzip, file_size


def _format_duration(seconds: float | None) -> str:
    if seconds is None or seconds < 0:
        return "n/a"
    if seconds < 60.0:
        return f"{seconds:.1f}s"
    mins, secs = divmod(seconds, 60.0)
    if mins < 60.0:
        return f"{int(mins)}m{secs:04.1f}s"
    hours, mins = divmod(mins, 60.0)
    return f"{int(hours)}h{int(mins):02d}m{secs:04.1f}s"


def _send_snapshot_to_engine(
    base_url: str,
    raw_event_lines: deque[bytes],
    batch_size: int = 200,
    reset_first: bool = False,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Push a bounded snapshot of raw JSON event lines to a running Oddleaf engine.

    Strictly post-replay and fail-open: never mutates or affects offline replay outputs.
    """
    url = base_url.rstrip("/")
    ingest_url = f"{url}/v1/ingest"
    batch_size = max(1, batch_size)
    events_sent = 0
    batches_sent = 0
    alerts_reported = 0

    try:
        with httpx.Client(timeout=timeout_s) as client:
            if reset_first:
                reset_resp = client.post(f"{url}/v1/reset")
                reset_resp.raise_for_status()

            batch: list[bytes] = []
            for raw_line in raw_event_lines:
                batch.append(raw_line)
                if len(batch) >= batch_size:
                    payload = b'{"events":[' + b",".join(batch) + b"]}"
                    resp = client.post(
                        ingest_url,
                        content=payload,
                        headers={"Content-Type": "application/json"},
                    )
                    resp.raise_for_status()
                    body = resp.json()
                    events_sent += int(body.get("accepted", len(batch)))
                    alerts_reported += int(body.get("alerts_emitted", 0))
                    batches_sent += 1
                    batch.clear()

            if batch:
                payload = b'{"events":[' + b",".join(batch) + b"]}"
                resp = client.post(
                    ingest_url,
                    content=payload,
                    headers={"Content-Type": "application/json"},
                )
                resp.raise_for_status()
                body = resp.json()
                events_sent += int(body.get("accepted", len(batch)))
                alerts_reported += int(body.get("alerts_emitted", 0))
                batches_sent += 1

        return {
            "url": url,
            "ok": True,
            "reset_first": reset_first,
            "events_sent": events_sent,
            "batches_sent": batches_sent,
            "engine_alerts_emitted": alerts_reported,
            "error": None,
        }
    except Exception as exc:
        return {
            "url": url,
            "ok": False,
            "reset_first": reset_first,
            "events_sent": events_sent,
            "batches_sent": batches_sent,
            "engine_alerts_emitted": alerts_reported,
            "error": str(exc),
        }


@dataclass(slots=True)
class ReplayProgress:
    events_processed: int
    alerts_emitted: int
    elapsed_s: float
    events_per_sec: float
    interval_events_per_sec: float
    progress_fraction: float | None
    eta_s: float | None
    peak_rss_mb: float


@dataclass(slots=True)
class ReplayConfig:
    input_path: Path
    alerts_out: Path | None = None
    stats_out: Path | None = None
    report_out: Path | None = None
    policy_path: Path | None = None
    export_priors_out: Path | None = None
    load_priors_in: Path | None = None
    limit: int | None = None
    progress_every: int = 50_000
    total_events: int | None = None
    snapshot_to_engine: str | None = None
    snapshot_max_events: int = 5_000
    snapshot_batch_size: int = 200
    snapshot_reset: bool = False
    quiet: bool = False
    detector_config: DetectorConfig | None = None


def _latency_quantiles(samples_ms: list[float]) -> dict[str, float]:
    if not samples_ms:
        return {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    s = sorted(samples_ms)
    n = len(s)
    return {
        "p50_ms": round(s[min(n - 1, int(0.50 * (n - 1)))], 4),
        "p95_ms": round(s[min(n - 1, int(0.95 * (n - 1)))], 4),
        "p99_ms": round(s[min(n - 1, int(0.99 * (n - 1)))], 4),
    }


def _suggest_oddleaf_yaml(detector: BehavioralDetector) -> dict[str, Any]:
    """Derive a zero-attack-surface starter `oddleaf.yaml` from observed traffic patterns."""
    nat_ips: list[str] = []
    seen_roles: Counter[str] = Counter()
    staff_candidates: list[dict[str, Any]] = []
    for svc in detector.store.services.values():
        for ip, actors in svc.ip_to_actors.items():
            auth_actors = [
                aid
                for aid in actors
                if (a := svc.actors.get(aid)) is not None and a.actor_type != "anonymous"
            ]
            if len(auth_actors) >= 3 and ip not in nat_ips:
                nat_ips.append(ip)
        for actor in svc.actors.values():
            obs_role = (
                (actor.last_verified_identity_summary["roles"][0] if actor.last_verified_identity_summary.get("roles") else None)
                if actor.last_verified_identity_summary
                else None
            )
            if obs_role:
                seen_roles[obs_role] += 1
            if actor.baseline_foreign_id_reads >= 4 or (
                actor.alert_count >= 5 and actor.baseline_4xx_count == 0 and actor.actor_type != "anonymous"
            ):
                staff_candidates.append(
                    {
                        "service": svc.service,
                        "actor_id": actor.actor_id,
                        "verified_role": obs_role,
                        "alerts": actor.alert_count,
                        "seen_ips": sorted(actor.seen_ips)[:3],
                    }
                )

    nat_ips = sorted(nat_ips)[:20]
    suggested_roles = [r for r, _ in seen_roles.most_common(5) if r in ("support", "sre", "staff", "account_manager", "ops")]
    yaml_lines = [
        "# Auto-suggested starter oddleaf.yaml (review before enabling in production)",
        "trusted_cidrs: []  # e.g. ['10.50.0.0/16']",
    ]
    if nat_ips:
        yaml_lines.append("known_nat_ips:")
        for ip in nat_ips:
            yaml_lines.append(f'  - "{ip}"')
    else:
        yaml_lines.append("known_nat_ips: []")
    if suggested_roles:
        yaml_lines.append("staff_roles:")
        for r in suggested_roles:
            yaml_lines.append(f'  - "{r}"')
    else:
        yaml_lines.append("staff_roles: []  # e.g. ['support', 'account_manager', 'sre']")

    return {
        "known_nat_ips": nat_ips,
        "suggested_staff_roles": suggested_roles,
        "staff_review_candidates": staff_candidates[:10],
        "yaml": "\n".join(yaml_lines) + "\n",
    }


def render_audit_report(
    summary: dict[str, Any],
    top_alerts: list[AlertEvent],
    suggestions: dict[str, Any],
    *,
    fmt: str = "md",
) -> str:
    """Render a crisp offline audit report in Markdown (`.md`) or self-contained HTML (`.html`)."""
    ev_n = int(summary.get("events_processed", 0))
    al_n = int(summary.get("alerts_emitted", 0))
    per_10k = round(10_000.0 * al_n / max(1, ev_n), 2)
    lat = summary.get("latency", {})
    det_stats = summary.get("detector_stats", {})
    by_sev = det_stats.get("alerts_by_severity", {})
    by_cat = det_stats.get("alerts_by_category", {})
    ver = getattr(oddleaf_engine, "__version__", "0.5.0")

    md_lines = [
        f"# Oddleaf v{ver} — Offline Log Audit Report",
        "",
        f"- **Input:** `{summary.get('input_path')}` ({ev_n:,} events across {summary.get('simulated_span_s', 0):.1f}s simulated span)",
        f"- **Alerts Emitted:** **{al_n:,}** (**{per_10k:.2f} alerts / 10k requests**)",
        f"- **By Severity:** `critical`={by_sev.get('critical', 0)}, `high`={by_sev.get('high', 0)}, `medium`={by_sev.get('medium', 0)}, `low`={by_sev.get('low', 0)}",
        f"- **Throughput & Latency:** {summary.get('events_per_sec', 0):,.1f} ev/s | p50={lat.get('p50_ms', 0):.3f}ms | p95={lat.get('p95_ms', 0):.3f}ms | p99={lat.get('p99_ms', 0):.3f}ms",
        f"- **Peak Memory:** {summary.get('peak_rss_mb', 0):.1f} MiB RSS",
        "",
        "## Alerts by Category",
        "",
    ]
    if by_cat:
        for cat, cnt in sorted(by_cat.items(), key=lambda kv: kv[1], reverse=True):
            md_lines.append(f"- `{cat}`: {cnt:,}")
    else:
        md_lines.append("- None (`0` alerts emitted).")

    md_lines.extend(["", "## Top Anomalies", ""])
    if top_alerts:
        md_lines.extend(
            [
                "| Severity | Risk | Evidence | Service | Actor | Categories | Summary |",
                "| :--- | :---: | :---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for al in top_alerts[:15]:
            bits = al.signals.get("evidence_bits", "-")
            cats = ", ".join(al.categories)
            summ = al.summary.replace("|", "\\|")[:140]
            md_lines.append(
                f"| `{al.severity}` | {al.risk_score:.1f} | {bits}b | `{al.service}` | `{al.actor_id}` | `{cats}` | {summ} |"
            )
    else:
        md_lines.append("No anomalies detected above threshold.")

    md_lines.extend(
        [
            "",
            "## Auto-Suggested `oddleaf.yaml` Starter Policy",
            "",
            "```yaml",
            suggestions["yaml"].rstrip("\n"),
            "```",
            "",
        ]
    )
    md_text = "\n".join(md_lines)

    if fmt != "html":
        return md_text

    esc_yaml = html_lib.escape(suggestions["yaml"])
    rows_html = "".join(
        f"<tr><td>{html_lib.escape(al.severity)}</td><td>{al.risk_score:.1f}</td>"
        f"<td>{html_lib.escape(str(al.signals.get('evidence_bits', '-')))}b</td>"
        f"<td>{html_lib.escape(al.service)}</td><td><code>{html_lib.escape(al.actor_id)}</code></td>"
        f"<td>{html_lib.escape(', '.join(al.categories))}</td>"
        f"<td>{html_lib.escape(al.summary)}</td></tr>"
        for al in top_alerts[:15]
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8" /><title>Oddleaf v{html_lib.escape(ver)} Offline Audit Report</title>
<style>body{{font-family:system-ui,sans-serif;background:#0b0f17;color:#e2e8f0;max-width:1100px;margin:2rem auto;padding:0 1rem;}}
h1,h2{{color:#f8fafc;}}table{{width:100%;border-collapse:collapse;margin:1rem 0;font-size:.9rem;}}
th,td{{border:1px solid #1e293b;padding:.5rem;text-align:left;}}th{{background:#111827;}}
pre{{background:#111827;padding:1rem;border-radius:6px;overflow-x:auto;border:1px solid #1e293b;}}
.kpi{{display:grid;grid-template-columns:repeat(4,1fr);gap:.75rem;margin:1rem 0;}}
.card{{background:#111827;border:1px solid #1e293b;border-radius:8px;padding:.75rem 1rem;}}
.val{{font-size:1.4rem;font-weight:700;color:#38bdf8;}}</style></head><body>
<h1>Oddleaf v{html_lib.escape(ver)} — Offline Log Audit Report</h1>
<p>Input: <code>{html_lib.escape(str(summary.get('input_path')))}</code></p>
<div class="kpi">
  <div class="card"><div>Events Analyzed</div><div class="val">{ev_n:,}</div></div>
  <div class="card"><div>Alerts / 10k Reqs</div><div class="val">{per_10k:.2f}</div></div>
  <div class="card"><div>Latency p50 / p99</div><div class="val">{lat.get('p50_ms', 0):.2f} / {lat.get('p99_ms', 0):.2f} ms</div></div>
  <div class="card"><div>Peak RSS</div><div class="val">{summary.get('peak_rss_mb', 0):.1f} MiB</div></div>
</div>
<h2>Top Anomalies ({al_n:,} total alerts)</h2>
<table><thead><tr><th>Severity</th><th>Risk</th><th>Bits</th><th>Service</th><th>Actor</th><th>Categories</th><th>Summary</th></tr></thead>
<tbody>{rows_html or '<tr><td colspan="7">No anomalies detected above threshold.</td></tr>'}</tbody></table>
<h2>Auto-Suggested <code>oddleaf.yaml</code></h2>
<pre>{esc_yaml}</pre>
</body></html>
"""


def replay_file(
    config: ReplayConfig,
    *,
    detector: BehavioralDetector | None = None,
    progress_callback: Callable[[ReplayProgress], None] | None = None,
    progress_stream: TextIO | None = None,
) -> dict[str, Any]:
    """Stream an NDJSON/NDJSON.GZ TelemetryEvent file through BehavioralDetector.

    Returns the complete replay summary dictionary (also written to `config.stats_out` if set).
    """
    input_path = Path(config.input_path)
    if not input_path.is_file():
        raise FileNotFoundError(f"Input telemetry file not found: {input_path}")

    if detector is not None:
        det = detector
        if config.load_priors_in is not None:
            det.load_priors(config.load_priors_in)
    else:
        det_cfg = config.detector_config or DetectorConfig()
        if config.policy_path is not None:
            det_cfg.policy = load_policy(config.policy_path)
        if config.load_priors_in is not None:
            det_cfg.priors_path = config.load_priors_in
        det = BehavioralDetector(config=det_cfg)
    validate_json = TelemetryEvent.model_validate_json
    process_event = det.process_event

    limit = config.limit
    if limit is not None and limit < 0:
        raise ValueError(f"--limit must be >= 0, got {limit}")

    progress_every = max(0, config.progress_every)
    err_stream = progress_stream if progress_stream is not None else sys.stderr

    snapshot_buffer: deque[bytes] | None = None
    if config.snapshot_to_engine:
        max_snap = config.snapshot_max_events if config.snapshot_max_events > 0 else None
        snapshot_buffer = deque(maxlen=max_snap)

    alerts_fh: TextIO | None = None
    if config.alerts_out is not None:
        alerts_out = Path(config.alerts_out)
        alerts_out.parent.mkdir(parents=True, exist_ok=True)
        alerts_fh = alerts_out.open("w", encoding="utf-8", buffering=_IO_BUFFER_BYTES)

    stream, raw_fh, is_gzip, file_size = _open_ndjson_stream(input_path)

    events_processed = 0
    alerts_emitted = 0
    out_of_order_events = 0
    first_ts_ms: int | None = None
    last_ts_ms: int | None = None
    max_ts_ms: int | None = None
    line_num = 0
    lat_samples_ms: list[float] = []
    top_alerts: list[AlertEvent] = []
    lat_sample_stride = 1

    t_start = time.perf_counter()
    last_prog_time = t_start
    last_prog_events = 0

    try:
        for raw_line in stream:
            line_num += 1
            if not raw_line or raw_line.isspace():
                continue
            if limit is not None and events_processed >= limit:
                break

            try:
                event = validate_json(raw_line)
            except Exception as exc:
                raise ValueError(
                    f"Failed to parse TelemetryEvent at {input_path}:{line_num}: {exc}"
                ) from exc

            if snapshot_buffer is not None:
                snapshot_buffer.append(raw_line.strip())

            ts_ms = event.timestamp_ms
            if first_ts_ms is None:
                first_ts_ms = ts_ms
                max_ts_ms = ts_ms
            else:
                if last_ts_ms is not None and ts_ms < last_ts_ms:
                    out_of_order_events += 1
                if max_ts_ms is not None and ts_ms > max_ts_ms:
                    max_ts_ms = ts_ms
            last_ts_ms = ts_ms

            if (events_processed % lat_sample_stride) == 0:
                t_ev0 = time.perf_counter()
                alert = process_event(event)
                lat_samples_ms.append((time.perf_counter() - t_ev0) * 1000.0)
                if len(lat_samples_ms) >= 16_384:
                    lat_samples_ms = lat_samples_ms[::2]
                    lat_sample_stride *= 2
            else:
                alert = process_event(event)
            events_processed += 1

            if alert is not None:
                alerts_emitted += 1
                if len(top_alerts) < 50:
                    top_alerts.append(alert)
                else:
                    min_idx = min(range(len(top_alerts)), key=lambda i: top_alerts[i].risk_score)
                    if alert.risk_score > top_alerts[min_idx].risk_score:
                        top_alerts[min_idx] = alert
                if alerts_fh is not None:
                    alerts_fh.write(alert.model_dump_json() + "\n")

            if progress_every > 0 and (events_processed % progress_every == 0):
                now = time.perf_counter()
                elapsed = max(now - t_start, 1e-9)
                interval_dt = max(now - last_prog_time, 1e-9)
                overall_eps = events_processed / elapsed
                interval_eps = (events_processed - last_prog_events) / interval_dt

                target_total: int | None = None
                if limit is not None and config.total_events is not None:
                    target_total = min(limit, config.total_events)
                elif limit is not None:
                    target_total = limit
                elif config.total_events is not None:
                    target_total = config.total_events

                frac: float | None = None
                eta_s: float | None = None
                if target_total is not None and target_total > 0:
                    frac = min(1.0, events_processed / target_total)
                    remaining = max(0, target_total - events_processed)
                    eta_s = remaining / overall_eps if overall_eps > 0 else None
                elif file_size > 0:
                    pos = raw_fh.tell()
                    if 0 < pos < file_size:
                        frac = pos / file_size
                        eta_s = elapsed * (1.0 - frac) / frac
                    elif pos >= file_size:
                        frac = 1.0
                        eta_s = 0.0

                peak_mb = get_peak_rss_mb()
                prog = ReplayProgress(
                    events_processed=events_processed,
                    alerts_emitted=alerts_emitted,
                    elapsed_s=elapsed,
                    events_per_sec=overall_eps,
                    interval_events_per_sec=interval_eps,
                    progress_fraction=frac,
                    eta_s=eta_s,
                    peak_rss_mb=peak_mb,
                )
                if progress_callback is not None:
                    progress_callback(prog)
                if not config.quiet:
                    pct_str = f" ({frac * 100.0:4.1f}%)" if frac is not None else ""
                    print(
                        f"[replay] events={events_processed:,}{pct_str} | "
                        f"rate={overall_eps:,.1f} ev/s (interval={interval_eps:,.1f} ev/s) | "
                        f"elapsed={_format_duration(elapsed)} | eta={_format_duration(eta_s)} | "
                        f"alerts={alerts_emitted:,} | peak_rss={peak_mb:.1f} MB",
                        file=err_stream,
                        flush=True,
                    )

                last_prog_time = now
                last_prog_events = events_processed
    finally:
        if stream is not raw_fh:
            stream.close()
        raw_fh.close()
        if alerts_fh is not None:
            alerts_fh.close()

    elapsed_s = max(time.perf_counter() - t_start, 1e-9)
    events_per_sec = events_processed / elapsed_s if events_processed > 0 else 0.0
    detect_elapsed_s = (det.avg_process_ms * det.events_processed) / 1000.0
    io_parse_elapsed_s = max(0.0, elapsed_s - detect_elapsed_s)
    projected_1m_s = (1_000_000.0 / events_per_sec) if events_per_sec > 0 else None
    peak_rss_mb = get_peak_rss_mb()

    simulated_span_s = (
        round((max_ts_ms - first_ts_ms) / 1000.0, 3)
        if (first_ts_ms is not None and max_ts_ms is not None)
        else 0.0
    )

    snapshot_summary: dict[str, Any] | None = None
    if config.snapshot_to_engine and snapshot_buffer is not None:
        snapshot_summary = _send_snapshot_to_engine(
            base_url=config.snapshot_to_engine,
            raw_event_lines=snapshot_buffer,
            batch_size=config.snapshot_batch_size,
            reset_first=config.snapshot_reset,
        )
        if not config.quiet:
            if snapshot_summary["ok"]:
                print(
                    f"[replay] snapshot -> {snapshot_summary['url']}: "
                    f"sent {snapshot_summary['events_sent']:,} events in "
                    f"{snapshot_summary['batches_sent']} batches",
                    file=err_stream,
                    flush=True,
                )
            else:
                print(
                    f"[replay] snapshot WARNING ({snapshot_summary['url']}): "
                    f"{snapshot_summary['error']}",
                    file=err_stream,
                    flush=True,
                )

    detector_stats = collect_detector_stats(det)
    latency_stats = _latency_quantiles(lat_samples_ms)
    alerts_per_10k = round(10_000.0 * alerts_emitted / max(1, events_processed), 2)
    suggestions = _suggest_oddleaf_yaml(det)
    top_alerts.sort(key=lambda a: (a.risk_score, float(a.signals.get("evidence_bits", 0.0) or 0.0)), reverse=True)
    priors_exported_path: str | None = None
    if config.export_priors_out is not None:
        det.export_priors(config.export_priors_out)
        priors_exported_path = str(config.export_priors_out)

    summary: dict[str, Any] = {
        "input_path": str(input_path),
        "input_compressed": is_gzip,
        "input_bytes": file_size,
        "alerts_out": str(config.alerts_out) if config.alerts_out is not None else None,
        "report_out": str(config.report_out) if config.report_out is not None else None,
        "priors_loaded": str(config.load_priors_in) if config.load_priors_in is not None else None,
        "priors_exported": priors_exported_path,
        "limit": limit,
        "enable_inverted_pyramid": bool(det.config.enable_inverted_pyramid),
        "events_processed": events_processed,
        "alerts_emitted": alerts_emitted,
        "alerts_per_10k_events": alerts_per_10k,
        "out_of_order_events": out_of_order_events,
        "first_event_ts_ms": first_ts_ms,
        "last_event_ts_ms": last_ts_ms,
        "simulated_span_s": simulated_span_s,
        "elapsed_s": round(elapsed_s, 4),
        "detect_elapsed_s": round(detect_elapsed_s, 4),
        "io_parse_elapsed_s": round(io_parse_elapsed_s, 4),
        "events_per_sec": round(events_per_sec, 2),
        "latency": latency_stats,
        "projected_1m_events_s": round(projected_1m_s, 2) if projected_1m_s is not None else None,
        "peak_rss_mb": round(peak_rss_mb, 2),
        "detector_stats": detector_stats,
        "suggested_policy": suggestions,
        "snapshot": snapshot_summary,
    }

    if config.stats_out is not None:
        stats_out = Path(config.stats_out)
        stats_out.parent.mkdir(parents=True, exist_ok=True)
        stats_out.write_text(json.dumps(summary, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    if config.report_out is not None:
        report_out = Path(config.report_out)
        report_out.parent.mkdir(parents=True, exist_ok=True)
        fmt = "html" if report_out.suffix.lower() in (".html", ".htm") else "md"
        report_out.write_text(
            render_audit_report(summary, top_alerts, suggestions, fmt=fmt),
            encoding="utf-8",
        )

    if not config.quiet:
        proj_str = _format_duration(projected_1m_s) if projected_1m_s is not None else "n/a"
        print(
            f"[replay] done: events={events_processed:,} | alerts={alerts_emitted:,} | "
            f"elapsed={_format_duration(elapsed_s)} | rate={events_per_sec:,.1f} ev/s | "
            f"proj_1M={proj_str} | peak_rss={peak_rss_mb:.1f} MB",
            file=err_stream,
            flush=True,
        )

    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m oddleaf_engine.replay",
        description=(
            "Stream plain or gzipped TelemetryEvent NDJSON files through the unchanged "
            "Oddleaf BehavioralDetector offline."
        ),
    )
    parser.add_argument(
        "input_file",
        nargs="?",
        type=Path,
        default=None,
        help="Path to input .ndjson or .ndjson.gz TelemetryEvent file.",
    )
    parser.add_argument(
        "-i",
        "--input",
        dest="input_flag",
        type=Path,
        default=None,
        help="Path to input .ndjson or .ndjson.gz TelemetryEvent file (alternative to positional).",
    )
    parser.add_argument(
        "--alerts-out",
        type=Path,
        default=None,
        help="Path to write emitted AlertEvents as NDJSON.",
    )
    parser.add_argument(
        "--stats-out",
        type=Path,
        default=None,
        help="Path to write replay summary statistics JSON.",
    )
    parser.add_argument(
        "--report",
        dest="report_out",
        type=Path,
        default=None,
        help="Path to write public-release offline audit report (.md or .html) with starter oddleaf.yaml.",
    )
    parser.add_argument(
        "--policy",
        dest="policy_path",
        type=Path,
        default=None,
        help="Optional static oddleaf.yaml deployment policy file.",
    )
    parser.add_argument(
        "--export-priors",
        dest="export_priors_out",
        type=Path,
        default=None,
        help="Export learned per-service Log-MAD, Markov, onboarding & calibration priors JSON.",
    )
    parser.add_argument(
        "--load-priors",
        dest="load_priors_in",
        type=Path,
        default=None,
        help="Bootstrap detector from a previously exported priors JSON file.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum number of telemetry events to replay (useful for quick smoke runs).",
    )
    parser.add_argument(
        "--progress-every",
        type=int,
        default=50_000,
        help="Emit progress metrics every N events (default: 50000; 0 disables).",
    )
    parser.add_argument(
        "--total-events",
        type=int,
        default=None,
        help="Optional known total event count for exact progress %% and ETA.",
    )
    parser.add_argument(
        "--snapshot-to-engine",
        type=str,
        default=None,
        help="Optional running engine base URL (e.g. http://localhost:8000) to push a post-replay snapshot.",
    )
    parser.add_argument(
        "--snapshot-max-events",
        type=int,
        default=5_000,
        help="Maximum recent events to include when snapshotting to a live engine (default: 5000; 0=all).",
    )
    parser.add_argument(
        "--snapshot-batch-size",
        type=int,
        default=200,
        help="Batch size for POST /v1/ingest snapshot calls (default: 200).",
    )
    parser.add_argument(
        "--snapshot-reset",
        action="store_true",
        help="Call POST /v1/reset on the target engine before sending the snapshot.",
    )
    parser.add_argument(
        "--disable-inverted-pyramid",
        action="store_true",
        help="Disable the v0.2.0 Inverted Behavior Map CUSUM Pyramid (for profiles-only ablation).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress progress output to stderr.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.input_file is not None and args.input_flag is not None:
        parser.error("Specify input path either positionally or via --input, not both.")
    input_path = args.input_flag if args.input_flag is not None else args.input_file
    if input_path is None:
        parser.error("Input NDJSON file path is required (positional or --input).")

    cfg = ReplayConfig(
        input_path=input_path,
        alerts_out=args.alerts_out,
        stats_out=args.stats_out,
        report_out=args.report_out,
        policy_path=args.policy_path,
        export_priors_out=args.export_priors_out,
        load_priors_in=args.load_priors_in,
        limit=args.limit,
        progress_every=args.progress_every,
        total_events=args.total_events,
        snapshot_to_engine=args.snapshot_to_engine,
        snapshot_max_events=args.snapshot_max_events,
        snapshot_batch_size=args.snapshot_batch_size,
        snapshot_reset=args.snapshot_reset,
        quiet=args.quiet,
        detector_config=DetectorConfig(
            enable_inverted_pyramid=not args.disable_inverted_pyramid,
        ),
    )
    replay_file(cfg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
