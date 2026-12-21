<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/oddleaf.png">
  <img alt="Oddleaf · Behavioral alerts for APIs. One account moves from one tenant to twelve." src="docs/assets/oddleaf.gif" width="100%">
</picture>

# Oddleaf

**An API token can be valid and still be in the wrong hands.**

A support account usually reads invoices for one customer. Today it reads invoices for twelve. Every request returns `200 OK`. Which customers were affected? Has this account ever done that before?

Oddleaf watches API traffic on your infrastructure, learns how accounts and routes usually behave, and alerts you when that pattern changes. Open an alert to see the requests behind it, follow the actor across routes, and decide what to do next.

The default integration reads a copy of access metadata from Envoy. **Oddleaf never decides whether a request is allowed.** Your team owns the response.

[Try the demo](#try-the-demo) · [Connect a gateway](examples/identity/README.md) · [Set up Keycloak](docs/keycloak.md) · [Run it safely](docs/operations.md) · [Evaluate detection quality](docs/evaluation.md)

## Try the demo

You need Docker with Compose v2, Git, Make and curl. The demo runs on your machine with synthetic requests. No accounts, API keys or hosted services are required.

```sh
git clone https://github.com/ultran1te/oddleaf.git
cd oddleaf
make up
make demo
```

Open [Oddleaf](http://127.0.0.1:8000/) and select **Alerts → Sequential ID scanning**. Give the collector a few seconds to flush the batch.

1. **Read the evidence.** Eight requests walk through consecutive invoice IDs. Every response succeeds.
2. **Select View trace.** Check the surrounding requests. A batch export and an unauthorized scan can look alike.
3. **Check the account.** It says *Unresolved*. The demo sends traffic metadata alone. [Add a verified identity source](docs/keycloak.md) to connect activity to a person or service.

![Oddleaf alert showing the eight successful invoice requests, their timing, and the missing identity evidence](docs/assets/investigation.png)

Run `make down` to stop the stack. Demo data stays in Docker volumes. For a fresh start, run `docker compose -f sandbox/docker-compose.yml down --volumes`. This deletes the demo data.

If you already run a service on port 8000, 8080, 8099 or 9091, [check the demo setup](docs/operations.md#local-demo) before starting.

## Where it fits

| You want to… | Start here |
| --- | --- |
| Try existing access logs without touching live traffic | [Offline replay](docs/evaluation.md#replay-a-log-locally) |
| Investigate requests across sessions | [Verified identity](docs/identity.md) |
| Send a reviewed class of alerts to your own system | [Delivery rules](docs/operations.md#delivery) |
| Build your own investigation workflow | [HTTP API and MCP](docs/investigation.md) |
| Run the tests or contribute a fix | [Development guide](CONTRIBUTING.md) |

**Testing preview.** Evaluate one service first. Oddleaf can miss activity when requests are dropped, a route is poorly represented, or identity evidence is missing. Treat an alert as a lead for investigation.

[Apache 2.0](LICENSE) · [Security policy](SECURITY.md) · [Brand assets](docs/brand.md)
