"""Tests for the offline streaming replay runner (`oddleaf_engine.replay`).

Proves:
- 100% behavioral parity between `replay.py` (plain `.ndjson` and `.ndjson.gz`),
  direct `BehavioralDetector.process_event()`, and `POST /v1/ingest`
  (identical alert count, categories, severities, risk scores, confidence, and signals).
- Streaming plain and gzipped NDJSON, `--limit`, progress reporting, summary JSON,
  CLI entrypoint (`python -m oddleaf_engine.replay`), and non-interfering `--snapshot-to-engine`.
"""

from __future__ import annotations

import gzip
import io
import json
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

import httpx
import pytest

from tests.helpers import make_event
from oddleaf_engine.api import create_app
from oddleaf_engine.detector import BehavioralDetector
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.replay import ReplayConfig, ReplayProgress, main, replay_file
from oddleaf_engine.schemas import AlertEvent, ExtractedID, TelemetryEvent


def _build_mixed_workload() -> list[TelemetryEvent]:
    """Generate a realistic multi-actor, multi-service stream with benign traffic + diverse attacks."""
    events: list[TelemetryEvent] = []
    ts = 1_710_000_000_000

    # 1. Establish 5 distinct benign actors across two services so peer clustering & L3 warmup engage
    benign_specs = [
        ("gitea", "tok:alice", "10.0.1.10", "Mozilla/5.0 Alice", "hdr:alice", ["/api/v1/user/repos", "/api/v1/repos/{str}/{str}/issues", "/api/v1/repos/{str}/{str}/commits"], 1800, 2200),
        ("gitea", "tok:bob", "10.0.1.11", "Mozilla/5.0 Bob", "hdr:bob", ["/api/v1/user/repos", "/api/v1/repos/{str}/{str}/pulls", "/api/v1/notifications"], 1900, 1600),
        ("gitea", "tok:ci_bot", "10.0.2.20", "CI-Runner/2.0", "hdr:cibot", ["/api/v1/repos/{str}/{str}/commits", "/api/v1/repos/{str}/{str}/statuses"], 2500, 900),
        ("gitea", "tok:writer", "10.0.1.12", "Mozilla/5.0 Carol", "hdr:carol", ["/api/v1/repos/{str}/{str}/issues", "/api/v1/repos/{str}/{str}/issues/{int}"], 2100, 1400),
        ("pocketbase", "tok:pb_user1", "10.0.3.30", "AppClient/1.4", "hdr:pb1", ["/api/collections/records/records", "/api/collections/records/records/{id}"], 2000, 2400),
    ]

    # Seed owned private IDs for alice and bob so later IDOR hits fire
    for owner, ip, ua, hdr, id_base in [
        ("tok:alice", "10.0.1.10", "Mozilla/5.0 Alice", "hdr:alice", 100),
        ("tok:bob", "10.0.1.11", "Mozilla/5.0 Bob", "hdr:bob", 200),
    ]:
        for offset in range(6):
            val = id_base + offset
            ts += 2_000
            events.append(
                make_event(
                    timestamp_ms=ts,
                    service="gitea",
                    actor_id=owner,
                    client_ip=ip,
                    user_agent=ua,
                    header_fingerprint=hdr,
                    route_template="/api/v1/private/docs/{int}",
                    extracted_ids=[
                        ExtractedID(
                            slot="path:4",
                            value_hash=f"h_{val}",
                            kind="int",
                            numeric_value=val,
                        )
                    ],
                    resp_bytes=1800,
                )
            )

    # Interleaved benign warmup traffic
    for step in range(24):
        for svc, aid, ip, ua, hdr, routes, step_ms, resp_b in benign_specs:
            ts += step_ms
            route = routes[step % len(routes)]
            method = "POST" if (aid == "tok:writer" and step % 3 == 0) else "GET"
            eids = []
            if "{int}" in route:
                eids = [ExtractedID(slot="path:5", value_hash=f"own_{aid}_{step % 3}", kind="int", numeric_value=10 + (step % 3))]
            elif "{id}" in route:
                eids = [ExtractedID(slot="path:4", value_hash=f"pb_{step % 3}", kind="slug")]
            events.append(
                make_event(
                    timestamp_ms=ts,
                    service=svc,
                    actor_id=aid,
                    client_ip=ip,
                    user_agent=ua,
                    header_fingerprint=hdr,
                    method=method,
                    route_template=route,
                    extracted_ids=eids,
                    resp_bytes=resp_b,
                )
            )

    # 2. Attack A: Step-0 recon + sequential ID enumeration + cross-actor IDOR
    ts += 1_500
    events.append(
        make_event(
            timestamp_ms=ts,
            service="gitea",
            actor_id="anon:recon_ip",
            actor_type="anonymous",
            client_ip="203.0.113.55",
            user_agent="python-requests/2.32",
            header_fingerprint="hdr:pyreq",
            route_template="/swagger.v1.json",
            is_doc_or_recon_path=True,
            resp_bytes=45_000,
        )
    )
    for i, probe_route in enumerate(
        [
            "/api/v1/admin/users",
            "/api/v1/repos/{str}/{str}/keys",
            "/api/v1/private/docs/{int}",
        ]
    ):
        ts += 600
        events.append(
            make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id="anon:recon_ip",
                actor_type="anonymous",
                client_ip="203.0.113.55",
                user_agent="python-requests/2.32",
                header_fingerprint="hdr:pyreq",
                route_template=probe_route,
                status_code=403 if i == 0 else 200,
                resp_bytes=1200,
            )
        )

    # Sequential ID scraping + cross-actor IDOR across alice & bob's owned IDs
    for idx in range(100, 109):
        ts += 400
        events.append(
            make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id="tok:scraper",
                client_ip="198.51.100.77",
                user_agent="curl/8.4.0",
                header_fingerprint="hdr:curl",
                route_template="/api/v1/private/docs/{int}",
                extracted_ids=[
                    ExtractedID(
                        slot="path:4",
                        value_hash=f"h_{idx}",
                        kind="int",
                        numeric_value=idx,
                    )
                ],
                resp_bytes=3200,
            )
        )

    # 3. Attack B: Stolen token context shift + bulk exfiltration on tok:alice
    for i in range(4):
        ts += 800
        events.append(
            make_event(
                timestamp_ms=ts,
                service="gitea",
                actor_id="tok:alice",
                client_ip="185.220.101.9",
                user_agent="Go-http-client/2.0",
                header_fingerprint="hdr:stolen_go",
                tls_fingerprint="tls:9999",
                route_template="/api/v1/admin/export",
                resp_bytes=250_000,
            )
        )

    # 4. Attack C: 404/403 error probing on pocketbase
    for i in range(9):
        ts += 300
        events.append(
            make_event(
                timestamp_ms=ts,
                service="pocketbase",
                actor_id="tok:pb_prober",
                client_ip="198.51.100.88",
                user_agent="ffuf/2.1",
                header_fingerprint="hdr:ffuf",
                route_template=f"/api/collections/secret_{i}/records",
                status_code=403 if i % 2 == 0 else 404,
                resp_bytes=220,
            )
        )

    return events


def _alert_signature(alert: AlertEvent) -> dict[str, Any]:
    """Canonical behavioral comparison view excluding random alert_id and live wall-clock resolved_at_ms."""
    sigs = json.loads(json.dumps(alert.signals))
    if isinstance(sigs.get("identity_decision"), dict):
        sigs["identity_decision"].pop("resolved_at_ms", None)
    return {
        "schema_version": alert.schema_version,
        "timestamp_ms": alert.timestamp_ms,
        "service": alert.service,
        "actor_id": alert.actor_id,
        "peer_cluster": alert.peer_cluster,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "confidence": alert.confidence,
        "categories": alert.categories,
        "summary": alert.summary,
        "signals": sigs,
        "sample_routes": alert.sample_routes,
        "recommended_hook_action": alert.recommended_hook_action,
    }


def _write_ndjson(path: Path, events: list[TelemetryEvent], *, compress: bool = False) -> None:
    if compress:
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            for ev in events:
                fh.write(ev.model_dump_json() + "\n")
    else:
        with path.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(ev.model_dump_json() + "\n")


def _read_alerts(path: Path) -> list[AlertEvent]:
    alerts: list[AlertEvent] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                alerts.append(AlertEvent.model_validate_json(line))
    return alerts


@pytest.mark.asyncio
async def test_replay_100pct_behavioral_parity_vs_detector_and_http_ingest(tmp_path: Path) -> None:
    """Prove exact 100% parity across direct BehavioralDetector, POST /v1/ingest,
    plain .ndjson replay, and .ndjson.gz replay.
    """
    events = _build_mixed_workload()

    # Path 1: Direct BehavioralDetector().process_event()
    direct_det = BehavioralDetector()
    direct_alerts: list[AlertEvent] = []
    for ev in events:
        alert = direct_det.process_event(ev)
        if alert is not None:
            direct_alerts.append(alert)
    assert len(direct_alerts) >= 4, "Mixed workload should trigger multiple diverse alerts"

    # Path 2: Live FastAPI POST /v1/ingest (batched, identical to collector wire path)
    api_det = BehavioralDetector()
    api_log = tmp_path / "api_alerts.ndjson"
    api_emitter = AlertEmitter(log_path=api_log, webhook_urls=[], log_to_stdout=False)
    app = create_app(auth_mode="dev-local", detector=api_det, emitter=api_emitter)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        batch_size = 25
        for i in range(0, len(events), batch_size):
            batch = events[i : i + batch_size]
            resp = await client.post(
                "/v1/ingest",
                json={"events": [e.model_dump(mode="json") for e in batch]},
            )
            assert resp.status_code == 200
            assert resp.json()["accepted"] == len(batch)
        api_stats = (await client.get("/v1/stats")).json()

    api_alerts = _read_alerts(api_log)

    # Path 3: replay.py on plain .ndjson (with blank lines interspersed to verify skipping)
    plain_in = tmp_path / "events.ndjson"
    with plain_in.open("w", encoding="utf-8") as fh:
        for idx, ev in enumerate(events):
            fh.write(ev.model_dump_json() + "\n")
            if idx % 17 == 0:
                fh.write("\n   \n")

    plain_alerts_path = tmp_path / "plain_alerts.ndjson"
    plain_stats_path = tmp_path / "plain_stats.json"
    plain_summary = replay_file(
        ReplayConfig(
            input_path=plain_in,
            alerts_out=plain_alerts_path,
            stats_out=plain_stats_path,
            progress_every=50,
            quiet=True,
        )
    )
    plain_alerts = _read_alerts(plain_alerts_path)

    # Path 4: replay.py on gzipped .ndjson.gz
    gz_in = tmp_path / "events.ndjson.gz"
    _write_ndjson(gz_in, events, compress=True)
    gz_alerts_path = tmp_path / "gz_alerts.ndjson"
    gz_stats_path = tmp_path / "gz_stats.json"
    gz_summary = replay_file(
        ReplayConfig(
            input_path=gz_in,
            alerts_out=gz_alerts_path,
            stats_out=gz_stats_path,
            progress_every=50,
            quiet=True,
        )
    )
    gz_alerts = _read_alerts(gz_alerts_path)

    # Assert 100% identical alerts across all 4 execution paths
    direct_sigs = [_alert_signature(a) for a in direct_alerts]
    api_sigs = [_alert_signature(a) for a in api_alerts]
    plain_sigs = [_alert_signature(a) for a in plain_alerts]
    gz_sigs = [_alert_signature(a) for a in gz_alerts]

    assert len(api_sigs) == len(direct_sigs)
    assert len(plain_sigs) == len(direct_sigs)
    assert len(gz_sigs) == len(direct_sigs)

    assert api_sigs == direct_sigs
    assert plain_sigs == direct_sigs
    assert gz_sigs == direct_sigs

    # Verify stats JSON written and matches detector/API stats
    written_stats = json.loads(gz_stats_path.read_text(encoding="utf-8"))
    assert written_stats == gz_summary
    assert gz_summary["input_compressed"] is True
    assert plain_summary["input_compressed"] is False
    assert gz_summary["events_processed"] == len(events)
    assert gz_summary["alerts_emitted"] == len(direct_alerts)
    assert gz_summary["out_of_order_events"] == 0
    assert gz_summary["events_per_sec"] > 0
    assert gz_summary["projected_1m_events_s"] > 0
    assert gz_summary["peak_rss_mb"] > 0

    for key in (
        "events_ingested",
        "alerts_emitted",
        "alerts_by_severity",
        "alerts_by_category",
        "active_services",
        "services",
        "active_actors",
        "clusters_count",
        "sequence_model_steps",
    ):
        assert plain_summary["detector_stats"][key] == api_stats[key]
        assert gz_summary["detector_stats"][key] == api_stats[key]


def test_replay_limit_and_gzip_magic_detection(tmp_path: Path) -> None:
    """Verify `--limit N` stops cleanly at N events and gzip magic bytes work regardless of suffix."""
    events = _build_mixed_workload()
    # Save gzip data under a non-.gz filename to prove magic-byte detection works
    gz_path = tmp_path / "compressed_stream.bin"
    _write_ndjson(gz_path, events, compress=True)

    limit = 60
    alerts_out = tmp_path / "sub" / "limited_alerts.ndjson"
    stats_out = tmp_path / "sub" / "limited_stats.json"

    progress_events: list[ReplayProgress] = []
    err_buf = io.StringIO()
    summary = replay_file(
        ReplayConfig(
            input_path=gz_path,
            alerts_out=alerts_out,
            stats_out=stats_out,
            limit=limit,
            progress_every=20,
            quiet=False,
        ),
        progress_callback=progress_events.append,
        progress_stream=err_buf,
    )

    # Compare against direct detector on first `limit` events
    direct_det = BehavioralDetector()
    direct_alerts = [a for ev in events[:limit] if (a := direct_det.process_event(ev)) is not None]
    replay_alerts = _read_alerts(alerts_out)

    assert summary["input_compressed"] is True
    assert summary["events_processed"] == limit
    assert summary["limit"] == limit
    assert [_alert_signature(a) for a in replay_alerts] == [_alert_signature(a) for a in direct_alerts]

    # Progress fired at 20, 40, 60
    assert [p.events_processed for p in progress_events] == [20, 40, 60]
    assert progress_events[-1].progress_fraction == pytest.approx(1.0)
    assert progress_events[-1].eta_s == pytest.approx(0.0)
    assert "[replay] done:" in err_buf.getvalue()


def test_replay_cli_module_entrypoint_and_positional_or_flag_input(tmp_path: Path) -> None:
    """Verify `python -m oddleaf_engine.replay` works end-to-end with `--input` and positional path."""
    events = _build_mixed_workload()[:50]
    in_path = tmp_path / "smoke.ndjson.gz"
    _write_ndjson(in_path, events, compress=True)

    alerts_out = tmp_path / "cli_alerts.ndjson"
    stats_out = tmp_path / "cli_stats.json"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "oddleaf_engine.replay",
            "--input",
            str(in_path),
            "--alerts-out",
            str(alerts_out),
            "--stats-out",
            str(stats_out),
            "--limit",
            "40",
            "--progress-every",
            "20",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[replay] events=20" in proc.stderr
    assert "[replay] done:" in proc.stderr

    stats = json.loads(stats_out.read_text(encoding="utf-8"))
    assert stats["events_processed"] == 40
    assert stats["input_compressed"] is True

    # Also test positional input via main()
    pos_stats = tmp_path / "pos_stats.json"
    rc = main([str(in_path), "--stats-out", str(pos_stats), "--limit", "15", "--quiet"])
    assert rc == 0
    assert json.loads(pos_stats.read_text(encoding="utf-8"))["events_processed"] == 15


def test_replay_snapshot_to_engine_does_not_change_replay_output(tmp_path: Path) -> None:
    """Verify `--snapshot-to-engine` forwards events to `/v1/ingest` without changing replay output,
    and fails open cleanly when the engine is unreachable.
    """
    events = _build_mixed_workload()
    in_path = tmp_path / "workload.ndjson"
    _write_ndjson(in_path, events, compress=False)

    # Baseline replay without snapshot
    base_alerts_path = tmp_path / "base_alerts.ndjson"
    base_summary = replay_file(
        ReplayConfig(input_path=in_path, alerts_out=base_alerts_path, quiet=True)
    )
    base_sigs = [_alert_signature(a) for a in _read_alerts(base_alerts_path)]

    # Local HTTP server emulating `/v1/reset` + `/v1/ingest` backed by a fresh BehavioralDetector
    live_det = BehavioralDetector()
    reset_calls: list[int] = []

    class _MockEngineHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/v1/reset":
                live_det.reset()
                reset_calls.append(1)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status":"reset"}')
                return
            if self.path == "/v1/ingest":
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                batch_events = [TelemetryEvent.model_validate(raw) for raw in payload["events"]]
                alert_ids: list[str] = []
                for ev in batch_events:
                    al = live_det.process_event(ev)
                    if al is not None:
                        alert_ids.append(al.alert_id)
                resp_body = json.dumps(
                    {
                        "accepted": len(batch_events),
                        "alerts_emitted": len(alert_ids),
                        "alert_ids": alert_ids,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(resp_body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _MockEngineHandler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        snap_alerts_path = tmp_path / "snap_alerts.ndjson"
        snap_summary = replay_file(
            ReplayConfig(
                input_path=in_path,
                alerts_out=snap_alerts_path,
                snapshot_to_engine=f"http://127.0.0.1:{port}",
                snapshot_max_events=500,
                snapshot_batch_size=40,
                snapshot_reset=True,
                quiet=True,
            )
        )
    finally:
        server.shutdown()
        server.server_close()

    snap_sigs = [_alert_signature(a) for a in _read_alerts(snap_alerts_path)]
    assert snap_sigs == base_sigs
    assert snap_summary["alerts_emitted"] == base_summary["alerts_emitted"]
    assert snap_summary["snapshot"]["ok"] is True
    assert snap_summary["snapshot"]["events_sent"] == len(events)
    assert len(reset_calls) == 1
    assert live_det.events_processed == len(events)

    # Unreachable engine URL must fail open and still produce identical alerts
    fail_alerts_path = tmp_path / "fail_alerts.ndjson"
    fail_summary = replay_file(
        ReplayConfig(
            input_path=in_path,
            alerts_out=fail_alerts_path,
            snapshot_to_engine="http://127.0.0.1:1",
            snapshot_max_events=20,
            quiet=True,
        )
    )
    assert [_alert_signature(a) for a in _read_alerts(fail_alerts_path)] == base_sigs
    assert fail_summary["snapshot"]["ok"] is False
    assert fail_summary["snapshot"]["error"]


def test_replay_empty_file_and_out_of_order_and_invalid_json(tmp_path: Path) -> None:
    """Verify edge cases: empty file, out-of-order timestamp count, and malformed JSON error."""
    empty_path = tmp_path / "empty.ndjson"
    empty_path.write_text("", encoding="utf-8")
    empty_alerts = tmp_path / "empty_alerts.ndjson"
    empty_summary = replay_file(
        ReplayConfig(input_path=empty_path, alerts_out=empty_alerts, quiet=True)
    )
    assert empty_summary["events_processed"] == 0
    assert empty_summary["alerts_emitted"] == 0
    assert empty_alerts.read_text(encoding="utf-8") == ""

    # Out-of-order event detection
    e1 = make_event(timestamp_ms=1_710_000_010_000)
    e2 = make_event(timestamp_ms=1_710_000_005_000)
    ooo_path = tmp_path / "ooo.ndjson"
    _write_ndjson(ooo_path, [e1, e2])
    ooo_summary = replay_file(ReplayConfig(input_path=ooo_path, quiet=True))
    assert ooo_summary["events_processed"] == 2
    assert ooo_summary["out_of_order_events"] == 1

    # Malformed line raises clear ValueError with line number
    bad_path = tmp_path / "bad.ndjson"
    bad_path.write_text(e1.model_dump_json() + "\n{not valid json}\n", encoding="utf-8")
    with pytest.raises(ValueError, match=":2:"):
        replay_file(ReplayConfig(input_path=bad_path, quiet=True))
