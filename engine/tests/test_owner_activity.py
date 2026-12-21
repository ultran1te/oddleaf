"""Exercise the shipped demo against the application, without network delivery."""

import json
import runpy
import time
from pathlib import Path

from fastapi.testclient import TestClient

from oddleaf_engine.api import create_app
from oddleaf_engine.detector import BehavioralDetector
from oddleaf_engine.emitter import AlertEmitter
from oddleaf_engine.introspection import owner_activity
from oddleaf_engine.repository import StateRepository

ROOT = Path(__file__).resolve().parents[2]


def test_invoice_investigation(tmp_path, monkeypatch):
    monkeypatch.setenv("ODDLEAF_TRACE_DIR", str(tmp_path / "trace"))
    demo = runpy.run_path(str(ROOT / "sandbox/demo/mira.py"))
    names = json.loads((ROOT / "console/demo/directory.json").read_text())
    principal = next(k for k, v in names.items() if v == "Mira Chen")
    history, burst = demo["events"](
        int(time.time() * 1000), "tok:0123456789abcdef", principal
    )
    detector = BehavioralDetector()
    app = create_app(
        auth_mode="dev-local",
        detector=detector,
        repository=StateRepository(db_path=tmp_path / "state.db"),
        emitter=AlertEmitter(log_path=tmp_path / "alerts.ndjson", webhook_urls=[]),
    )
    with TestClient(
        app, base_url="http://127.0.0.1", client=("127.0.0.1", 1234)
    ) as api:
        headers = demo["register"](api)

        def ingest(batch):
            return (
                api.post("/v1/ingest", headers=headers, json={"events": batch})
                .raise_for_status()
                .json()["alert_ids"]
            )

        assert ingest(history) == []
        low, medium = ingest(burst)
        for index, alert_id in [(5, low), (11, medium)]:
            url = f"/v1/alerts/{alert_id}/context"
            ctx = api.get(url).raise_for_status().json()
            assert ctx["cited_event_id"] == burst[index]["event_id"]
            assert ctx["owner_activity"] == {
                "owners": 12,
                "span_ms": 30000,
                "previous": [1] * 10,
            }
            rows = ctx["related_requests"]["items"]
            assert (
                len(rows)
                == len({names[r["resource_owner_tenant"]] for r in rows})
                == 12
            )
            assert names[rows[0]["resource_owner_tenant"]] == "Pine Studio"
            assert names[rows[-1]["resource_owner_tenant"]] == "Field Supply"
            assert rows[index]["relation"] == "this_alert"
            scoped = api.get(
                url,
                headers={
                    "X-Oddleaf-Allowed-Tenants": rows[-1]["resource_owner_tenant"]
                },
            )
            assert scoped.raise_for_status().json()["owner_activity"] is None

        # No comparison without a verified anchor, corroborated ownership and successful access.
        cited = rows[-1]["event_id"]
        assert owner_activity(rows, "missing", detector) is None
        for change in (
            {"resource_owner_tenant": None},
            {"status_code": 403},
            {"timestamp_ms": 1},
        ):
            assert (
                owner_activity([rows[0], {**rows[-1], **change}], cited, detector)
                is None
            )
        assert owner_activity([rows[-1], rows[-1]], cited, detector) is None
