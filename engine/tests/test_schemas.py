"""Schema contract validation tests against contracts/*.schema.json."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from oddleaf_engine.schemas import AlertEvent, ExtractedID, TelemetryEvent

CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "contracts"


def test_telemetry_event_valid_and_uppercase_method() -> None:
    ev = TelemetryEvent(
        schema_version="1.0",
        event_id="ev-001",
        timestamp_ms=1700000000000,
        service="gitea",
        actor_id="tok:0123456789abcdef",
        actor_type="api_token",
        client_ip="10.0.1.5",
        user_agent="oddleaf-ci/1.0",
        method="get",
        route_template="/api/v1/repos/{str}/{str}/issues/{int}",
        extracted_ids=[
            ExtractedID(slot="path:5", value_hash="h_42", kind="int", numeric_value=42)
        ],
        status_code=200,
        latency_ms=12.4,
        req_bytes=120,
        resp_bytes=2048,
    )
    assert ev.method == "GET"
    assert ev.is_doc_or_recon_path is False


def test_telemetry_event_rejects_bad_version_and_bounds() -> None:
    with pytest.raises(ValidationError):
        TelemetryEvent(
            schema_version="2.0",  # type: ignore[arg-type]
            event_id="ev-bad",
            timestamp_ms=1700000000000,
            service="gitea",
            actor_id="tok:abc",
            actor_type="api_token",
            client_ip="10.0.0.1",
            method="GET",
            route_template="/api/v1/user",
            status_code=200,
            latency_ms=1.0,
            req_bytes=0,
            resp_bytes=0,
        )

    with pytest.raises(ValidationError):
        TelemetryEvent(
            schema_version="1.0",
            event_id="ev-bad-status",
            timestamp_ms=1700000000000,
            service="gitea",
            actor_id="tok:abc",
            actor_type="api_token",
            client_ip="10.0.0.1",
            method="GET",
            route_template="/api/v1/user",
            status_code=700,
            latency_ms=1.0,
            req_bytes=0,
            resp_bytes=0,
        )


def test_alert_event_matches_contract_schema() -> None:
    schema_path = CONTRACTS_DIR / "alert_event.schema.json"
    contract = json.loads(schema_path.read_text(encoding="utf-8"))

    alert = AlertEvent(
        schema_version="1.0",
        alert_id="alt_123456",
        timestamp_ms=1700000000000,
        service="pocketbase",
        actor_id="tok:abcdef",
        peer_cluster="cluster-0 (steady-client)",
        severity="high",
        risk_score=82.5,
        confidence=0.91,
        categories=["idor_cross_actor", "id_enumeration"],
        summary="Actor probed cross-actor records.",
        signals={"cross_actor_id_hits": 4, "blast_radius_multiplier": 1.22},
        sample_routes=["/api/collections/{str}/records/{id}"],
        recommended_hook_action="shadow_sandbox",
    )
    dumped = alert.model_dump(mode="json")

    for req_field in contract["required"]:
        assert req_field in dumped

    assert dumped["severity"] in contract["properties"]["severity"]["enum"]
    assert dumped["recommended_hook_action"] in contract["properties"]["recommended_hook_action"]["enum"]
    allowed_cats = set(contract["properties"]["categories"]["items"]["enum"])
    assert set(dumped["categories"]).issubset(allowed_cats)
