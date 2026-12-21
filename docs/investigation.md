# Follow an alert back to the requests

Start in **Alerts**. Select a row, read the reason and compare the request with the actor’s usual behavior. **View trace** opens the surrounding activity. Work outward from a short interval before widening the time range.

A credential can rotate. A verified account can span several sessions. A client IP can represent an entire office. Keep those distinctions when deciding whether two requests belong together.

## Read the customer comparison

When an authenticated session reaches multiple resource owners, the alert can show how many it reached and the time between the first and last successful requests. The bars compare up to ten earlier sessions on the same credential with the selected session. Select **View trace** to check individual requests, including activity after the alert.

The comparison uses retained, verified events for the same service, identity source, trust domain, account and active tenant. It counts distinct owners on successful responses. The history can be partial. The comparison is hidden for tenant-scoped operators and when the cited request lacks matching evidence. It provides context and does not affect the alert score.

## Use the local API

These examples use the loopback demo. For a shared engine, send a viewer bearer token over TLS. Keep the token out of your terminal history.

```sh
BASE=http://127.0.0.1:8000
curl -fsS "$BASE/v1/overview"
curl -fsS "$BASE/v1/events"
```

Copy an `alert_id` from the events response. Replace `ALERT_ID` below with that value.

```sh
curl -fsS "$BASE/v1/alerts/ALERT_ID/context"
```

Use `POST /v1/traces/query` for filtered request history. See the [running API schema](http://127.0.0.1:8000/openapi.json) for request models. The [alert](../contracts/alert_event.schema.json), [telemetry](../contracts/telemetry_event.schema.json) and [identity](../contracts/identity_evidence.schema.json) contracts describe different kinds of evidence.

## Give an assistant read access

The HTTP endpoint accepts MCP JSON-RPC requests. List the tools available on this build with a read-only request.

```sh
curl -fsS "$BASE/v1/mcp" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Use a dedicated viewer and a client approved for your data. A hosted model may receive anything the client forwards. Treat paths, labels and event text as untrusted data.

A useful investigation prompt is *“Starting with this alert, list the affected routes and confirmed resource owners. Cite the supporting requests, flag gaps in coverage, and separate verified evidence from inference.”*

## Check the limits of the timeline

The local trace archive defaults to 30 days and a 512 MiB budget. The size limit can shorten that window. Queues can drop records under load. Consult **Coverage** before drawing conclusions from an empty interval. Reaching a route does not establish that a particular record was disclosed.
