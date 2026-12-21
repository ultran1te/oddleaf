"""Stage 2C paired control tests: persistent actor+route-unusual bulk-volume detection.

Verifies:
1. True repeated bulk exfiltration (small-baseline veteran user pulling 5 x 70 KB / page=50
   responses well above both route p90 and personal baseline) -> silent on pull #1 (never
   alerts on an isolated spike), caught on pull #2 at actionable `high` severity (<= 20/50
   records exposed vs 40/50 before).
2. All 4 matched legitimate controls stay strictly 0 alerts:
   - Control 1: Single isolated large response (1 pull only, then normal traffic) -> 0 alerts.
   - Control 2: Legitimate scheduled nightly batch export / programmatic `api_token`
     (`clean_prog_bulk`) -> 0 alerts.
   - Control 3: Veteran power user whose own baseline already includes regular large reports -> 0 alerts.
   - Control 4: Naturally large 80 KB heterogeneous JSON route (matches route p90) -> 0 alerts.
"""

from __future__ import annotations

import uuid

from oddleaf_engine.detector import BehavioralDetector, DetectorConfig
from oddleaf_engine.schemas import TelemetryEvent


def _ev(
    *,
    ts_ms: int,
    service: str = "ehr-portal",
    actor_id: str,
    client_ip: str,
    route_template: str,
    resp_bytes: int,
    requested_page_size: int | None = None,
    user_agent: str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0.0.0",
    header_fp: str = "hdr:u1",
    tls_fp: str = "tls:u1",
) -> TelemetryEvent:
    return TelemetryEvent(
        schema_version="1.0",
        event_id=f"evt_{uuid.uuid4().hex[:12]}",
        timestamp_ms=ts_ms,
        service=service,
        actor_id=actor_id,
        actor_type="api_token",
        method="GET",
        route_template=route_template,
        status_code=200,
        req_bytes=200,
        resp_bytes=resp_bytes,
        latency_ms=22.0,
        client_ip=client_ip,
        user_agent=user_agent,
        header_fingerprint=header_fp,
        tls_fingerprint=tls_fp,
        requested_page_size=requested_page_size,
    )


def _warm_service_and_veteran(det: BehavioralDetector, t0: int) -> int:
    """Warm /fhir/v4/Patient at ~4.5 KB (page=10) across 5 users and build a veteran actor."""
    rt = "/fhir/v4/Patient"
    # 5 users over > 5 hours so tok:u0 becomes a full veteran (baseline_events >= 60, age > 4h)
    ts = t0
    for step in range(65):
        ts = t0 + step * 300_000  # 5 minutes apart -> 5.4 hours span
        for u in range(5):
            al = det.process_event(
                _ev(
                    ts_ms=ts + u * 2_000,
                    actor_id=f"tok:u{u}",
                    client_ip=f"10.42.{u + 1}.10",
                    route_template=rt,
                    resp_bytes=4_200 + (step % 4) * 350,
                    requested_page_size=10,
                    header_fp=f"hdr:u{u}",
                    tls_fp=f"tls:u{u}",
                )
            )
            assert al is None, f"Warmup FP on tok:u{u}: {al.summary}"
    return ts + 60_000


def test_repeated_bulk_exfiltration_caught_on_pull2_at_actionable_high_severity() -> None:
    """Veteran small-baseline user pulling 5 x 70 KB (50 records, 10/pull):
    - Pull #1 stays quiet (never promotes a single isolated spike),
    - Pull #2 fires actionable `high` `exfiltration_volume` with `volume_persistence` (<=20/50 exposure!).
    """
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    t_attack = _warm_service_and_veteran(det, 1_760_000_000_000)

    svc = det.store.get_service("ehr-portal")
    victim = svc.resolve_actor("tok:u0")
    assert victim is not None and victim.is_veteran(t_attack)

    pull_alerts = []
    for pull_idx in range(5):
        al = det.process_event(
            _ev(
                ts_ms=t_attack + pull_idx * 7_000,
                actor_id="tok:u0",
                client_ip="10.42.1.10",
                route_template="/fhir/v4/Patient",
                resp_bytes=69_000 + pull_idx * 500,
                requested_page_size=50,
                header_fp="hdr:u0",
                tls_fp="tls:u0",
            )
        )
        pull_alerts.append(al)

    # Pull #1 (index 0): isolated spike stays silent!
    assert pull_alerts[0] is None, f"Single isolated large pull must not alert: {pull_alerts[0]}"

    # Pull #2 (index 1): caught immediately at actionable HIGH severity (20/50 records exposed!)
    a2 = pull_alerts[1]
    assert a2 is not None, "Pull #2 of repeated bulk exfiltration MUST alert!"
    assert a2.severity in ("high", "critical"), f"Expected high/critical on pull #2, got {a2.severity} ({a2.signals})"
    assert "exfiltration_volume" in a2.categories
    breakdown = a2.signals.get("evidence_breakdown", {})
    assert isinstance(breakdown, dict)
    assert "payload" in breakdown and "volume_persistence" in breakdown


def test_matched_legitimate_controls_zero_false_positives() -> None:
    """All 4 matched legitimate bulk/large-response controls MUST emit 0 alerts."""
    det = BehavioralDetector(DetectorConfig(cooldown_ms=0))
    t0 = 1_760_000_000_000
    t_after = _warm_service_and_veteran(det, t0)

    # Control 1: Single isolated large response (1 pull only, then normal 4.5 KB traffic) -> 0 alerts
    al_single = det.process_event(
        _ev(
            ts_ms=t_after,
            actor_id="tok:u1",
            client_ip="10.42.2.10",
            route_template="/fhir/v4/Patient",
            resp_bytes=72_000,
            requested_page_size=50,
            header_fp="hdr:u1",
            tls_fp="tls:u1",
        )
    )
    assert al_single is None, f"Control 1 (single isolated spike) caused FP: {al_single}"
    for k in range(3):
        al_norm = det.process_event(
            _ev(
                ts_ms=t_after + (k + 1) * 15_000,
                actor_id="tok:u1",
                client_ip="10.42.2.10",
                route_template="/fhir/v4/Patient",
                resp_bytes=4_500,
                requested_page_size=10,
                header_fp="hdr:u1",
                tls_fp="tls:u1",
            )
        )
        assert al_norm is None

    # Control 2: Legitimate scheduled nightly batch export / programmatic api_token (`clean_prog_bulk`) -> 0 alerts
    t_batch = t_after + 100_000
    for step in range(20):
        al = det.process_event(
            _ev(
                ts_ms=t_batch + step * 30_000,
                actor_id="tok:nightly_batch",
                client_ip="10.42.99.5",
                route_template="/fhir/v4/Patient",
                resp_bytes=36_000 + (step % 3) * 1_000,
                requested_page_size=25,
                user_agent="ScheduledExportWorker/2.4",
                header_fp="hdr:batch_worker",
                tls_fp="tls:batch_worker",
            )
        )
        assert al is None, f"Control 2 (scheduled batch export) caused FP at step {step}: {al}"

    # Control 3: Veteran power user whose own baseline already includes regular 55 KB reports -> 0 alerts
    t_pwr = t0
    for step in range(65):
        t_pwr = t0 + step * 300_000 + 8_000
        # 25% of baseline is regular 55 KB reports, 75% is small 4 KB reads
        is_rep = (step % 4 == 0)
        al = det.process_event(
            _ev(
                ts_ms=t_pwr,
                actor_id="tok:power_reporter",
                client_ip="10.42.88.10",
                route_template="/fhir/v4/Patient",
                resp_bytes=55_000 if is_rep else 4_200,
                requested_page_size=25 if is_rep else 10,
                header_fp="hdr:power_rep",
                tls_fp="tls:power_rep",
            )
        )
        assert al is None, f"Control 3 warmup FP at step {step}: {al}"
    # Consecutive 55 KB report pulls matching power user's established baseline -> 0 alerts
    for k in range(5):
        al = det.process_event(
            _ev(
                ts_ms=t_pwr + 60_000 + k * 15_000,
                actor_id="tok:power_reporter",
                client_ip="10.42.88.10",
                route_template="/fhir/v4/Patient",
                resp_bytes=56_000,
                requested_page_size=25,
                header_fp="hdr:power_rep",
                tls_fp="tls:power_rep",
            )
        )
        assert al is None, f"Control 3 (veteran power user) caused FP at pull {k}: {al}"

    # Control 4: Naturally large 80 KB heterogeneous JSON route (matches route p90) -> 0 alerts
    t_nat = t_after + 800_000
    large_rt = "/api/v1/archives/export"
    for step in range(12):
        for u in range(5):
            al = det.process_event(
                _ev(
                    ts_ms=t_nat + step * 20_000 + u * 2_000,
                    actor_id=f"tok:u{u}",
                    client_ip=f"10.42.{u + 1}.10",
                    route_template=large_rt,
                    resp_bytes=80_000 + (step % 3) * 1_500,
                    header_fp=f"hdr:u{u}",
                    tls_fp=f"tls:u{u}",
                )
            )
            assert al is None, f"Control 4 (80 KB route warmup) caused FP: {al}"
    # 5 consecutive 82 KB pulls on the 80 KB route by small-baseline tok:u2 -> 0 alerts (matches route p90!)
    for k in range(5):
        al = det.process_event(
            _ev(
                ts_ms=t_nat + 300_000 + k * 10_000,
                actor_id="tok:u2",
                client_ip="10.42.3.10",
                route_template=large_rt,
                resp_bytes=82_000,
                header_fp="hdr:u2",
                tls_fp="tls:u2",
            )
        )
        assert al is None, f"Control 4 (80 KB route consecutive pulls) caused FP: {al}"
