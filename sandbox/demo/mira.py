"""Replay fictional application telemetry in the isolated Compose demo.

This acts as a registered application collector. It sends requests through the
normal ingestion contract, never creates alerts or writes detector state.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import time
from pathlib import Path

import httpx

from oddleaf_engine.identity_trust import derive_session_id, derive_tenant_id

SERVICE = "invoices-demo"
SOURCE = "demo-invoices"
COLLECTOR = "demo-app"
SINK = "http://webhook-sink:8099"
# Public, fictional IDs only. Never use this sample namespace for a deployment.
DIRECTORY = ("oddleaf-fictional-directory", "demo", SOURCE)


def register(api: httpx.Client) -> dict[str, str]:
    """Register an application source and issue a fresh token for this replay."""
    if not any(
        s["id"] == SOURCE
        for s in api.get("/v1/identity/sources").raise_for_status().json()["sources"]
    ):
        api.post(
            "/v1/identity/sources",
            json={
                "id": SOURCE,
                "name": "Synthetic invoice application",
                "source_kind": "app_middleware",
                "services": [SERVICE],
                "trust_domain": "demo",
                "mode": "active",
                "config": {
                    "verifier": {"peerRef": "demo-app-peer", "binding": "side_channel"},
                    "mapping": {
                        "roles": [{"namespace": SERVICE, "pointer": "/principal/roles"}]
                    },
                },
            },
        ).raise_for_status()
    token = secrets.token_hex(32)
    api.post(
        "/v1/identity/collectors",
        json={
            "collector_id": COLLECTOR,
            "name": "Synthetic app collector",
            "token": token,
            "allowed_source_ids": [SOURCE],
            "allowed_services": [SERVICE],
            "allowed_trust_domains": ["demo"],
        },
    ).raise_for_status()

    return {"X-Oddleaf-Collector-ID": COLLECTOR, "Authorization": f"Bearer {token}"}


def configure_inbox(api: httpx.Client) -> None:
    """Keep synthetic alerts inside the Compose network."""
    rules = api.get("/v1/triggers").raise_for_status().json()["triggers"]
    inboxes = api.get("/v1/connectors").raise_for_status().json()["connectors"]
    for rule in rules:
        if rule["enabled"] and str(rule["when"].get("service") or "").strip() in (
            "",
            "*",
            SERVICE,
        ):
            if rule["connector_ids"] != ["demo-inbox"]:
                raise SystemExit(
                    "A delivery rule could forward synthetic alerts. Use a clean sandbox."
                )
        if rule["id"] == "demo-rule" and (
            not rule["enabled"]
            or rule["when"] != {"service": SERVICE, "target_mode": "internal_review"}
        ):
            raise SystemExit(
                "The demo rule has changed. Check Delivery or use a clean sandbox."
            )
    for dest in inboxes:
        if dest["id"] == "demo-inbox" and (
            not dest["enabled"]
            or dest["kind"] != "webhook"
            or dest["url"] != SINK + "/webhook"
        ):
            raise SystemExit(
                "The local demo destination has changed. Check Delivery or use a clean sandbox."
            )

    # Only authorize the current sandbox sink address. Never enable a subnet.
    cidr = socket.gethostbyname("webhook-sink") + "/32"
    allowed = (
        api.get("/v1/policy/rbac").raise_for_status().json()["connector_allowed_cidrs"]
    )
    if cidr not in allowed:
        api.put(
            "/v1/policy/rbac", json={"connector_allowed_cidrs": [*allowed, cidr]}
        ).raise_for_status()
    if not any(c["id"] == "demo-inbox" for c in inboxes):
        api.post(
            "/v1/connectors",
            json={
                "id": "demo-inbox",
                "name": "Demo inbox",
                "kind": "webhook",
                "url": SINK + "/webhook",
                "hmac_secret": secrets.token_hex(32),
            },
        ).raise_for_status()
    if not any(t["id"] == "demo-rule" for t in rules):
        api.post(
            "/v1/triggers",
            json={
                "id": "demo-rule",
                "name": "Invoice investigation",
                "when": {"service": SERVICE, "target_mode": "internal_review"},
                "connector_ids": ["demo-inbox"],
            },
        ).raise_for_status()


def events(now: int, actor: str, principal: str) -> tuple[list[dict], list[dict]]:
    office = derive_tenant_id(*DIRECTORY, "support")

    def view(ts: int, session: int, customer: int, invoice: int) -> dict:
        owner = derive_tenant_id(*DIRECTORY, str(customer))
        return {
            "schema_version": "1.0",
            "event_id": "evt-demo-" + secrets.token_hex(10),
            "timestamp_ms": ts,
            "service": SERVICE,
            "actor_id": actor,
            "actor_type": "api_token",
            "client_ip": "192.0.2.17",
            "method": "GET",
            "route_template": "/invoices/{int}",
            "extracted_ids": [
                {
                    "slot": "path:1",
                    "kind": "int",
                    "numeric_value": invoice,
                    "value_hash": f"demo_{invoice}",
                }
            ],
            "status_code": 200,
            "latency_ms": 14 + invoice % 11,
            "req_bytes": 140,
            "resp_bytes": 2300 + invoice % 113,
            "identity_evidence": {
                "schema_version": "oddleaf.identity.v1",
                "origin": {
                    "collector_id": COLLECTOR,
                    "source_id": SOURCE,
                    "service": SERVICE,
                    "mapping_revision": 1,
                    "policy_revision": 0,
                    "capture_time_ms": ts,
                    "verification_time_ms": ts,
                    "source_kind": "app_middleware",
                    "trust_domain": "demo",
                },
                "principal": {
                    "principal_id": principal,
                    "principal_kind": "human",
                    "issuer_or_namespace": SOURCE,
                },
                "credential": {
                    "credential_id": actor,
                    "presented_kind": "gateway_session",
                    "session_id": derive_session_id(*DIRECTORY, f"{actor}-{session}"),
                },
                "role_evidence": {
                    "roles": ["support"],
                    "status": "present",
                    "sources": [
                        {
                            "namespace": SERVICE,
                            "pointer": "/principal/roles",
                            "roles": ["support"],
                            "freshness_ms": ts,
                            "max_age_ms": 12 * 3600_000,
                            "status": "present",
                        }
                    ],
                },
                "tenant_evidence": {
                    "active_tenant": office,
                    "memberships": [office],
                    "active_tenant_source": "/context/active_tenant",
                    "resource_owner_tenant": owner,
                    "resource_owner_source": "/invoice/owner",
                    "status": "present",
                },
                "decision": {
                    "authentication_confirmed": True,
                    "policy_eligible": True,
                    "authority_used": "app_middleware",
                    "reason_codes": ["verified_app_middleware"],
                    "expires_at_ms": ts + 12 * 3600_000,
                    "policy_effect": "eligible",
                },
            },
        }

    # Ten previous sessions, one customer and three unrelated invoices in each.
    history = [
        view(now - hour * 3600_000 + delay, hour, hour, hour * 100 + number)
        for hour in range(10, 0, -1)
        for delay, number in [(0, 42), (13_000, 12), (30_000, 79)]
    ]
    # The current session walks consecutive IDs. Each belongs to a different customer.
    burst = [
        view(now - 30_000 + round(i * 30_000 / 11), 0, i, 2048 + i) for i in range(12)
    ]
    return history, burst


def show_link(alert_id: str) -> None:
    print(
        f"Investigate Mira Chen at http://127.0.0.1:8000/?view=alerts&state=all&alert={alert_id}"
    )


def main() -> None:
    if (
        os.getenv("ODDLEAF_SANDBOX") != "1"
        or os.getenv("ODDLEAF_AUTH_MODE") != "dev-local"
    ):
        raise SystemExit("Run make demo in the local Oddleaf sandbox.")
    directory = json.loads(Path("/fixtures/directory.json").read_text())
    principal = next(key for key, name in directory.items() if name == "Mira Chen")
    with httpx.Client(
        base_url="http://127.0.0.1:8000", trust_env=False, timeout=15
    ) as api:
        recent = (
            api.get("/v1/events", params={"service": SERVICE})
            .raise_for_status()
            .json()["events"]
        )
        for alert in recent:
            if alert["signals"].get("principal_id") != principal:
                continue
            context = (
                api.get(f"/v1/alerts/{alert['alert_id']}/context")
                .raise_for_status()
                .json()
            )
            if context.get("owner_activity"):
                print("Using the existing demo. No new requests or notifications.")
                show_link(alert["alert_id"])
                return

        configure_inbox(api)
        headers = register(api)
        history, burst = events(
            int(time.time() * 1000), "tok:" + secrets.token_hex(8), principal
        )
        for batch in (history, burst):
            result = api.post("/v1/ingest", headers=headers, json={"events": batch})
            result.raise_for_status()
            print(
                f"{len(batch)} synthetic requests · {len(result.json()['alert_ids'])} alerts"
            )
            if batch is history and result.json()["alert_ids"]:
                raise SystemExit(
                    "Unexpected alert during the history replay. Inspect Alerts."
                )
        ids = result.json()["alert_ids"]
        if not ids:
            raise SystemExit("No alert for the invoice sequence. Check Coverage.")
        show_link(ids[-1])
        for _ in range(40):
            receipts = (
                api.get(SINK + "/webhooks?limit=20")
                .raise_for_status()
                .json()["webhooks"]
            )
            received = {
                payload["data"].get("alert_id")
                for item in receipts
                if isinstance(payload := item.get("payload"), dict)
                and payload.get("trigger_id") == "demo-rule"
                and isinstance(payload.get("data"), dict)
            }
            if received.issuperset(ids):
                print("All alerts received by the local demo inbox.")
                return
            time.sleep(0.2)
        raise SystemExit("No local webhook receipt. Inspect Delivery → History.")


if __name__ == "__main__":
    main()
