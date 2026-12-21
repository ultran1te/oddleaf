<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/oddleaf.png">
  <img alt="Oddleaf flags a change in account activity. Mira usually opens invoices for one customer. When she opens invoices for twelve customers in 30 seconds, her team gets an alert and a timeline." src="docs/assets/oddleaf.gif" width="100%">
</picture>

# Oddleaf

**Self-hosted behavioral alerts for web apps and APIs.**

Mira works in support. She usually opens invoices for one customer at a time. Today her account reaches twelve customers in 30 seconds. Every request returns `200 OK`. Which customers were affected? Has this account ever done that before?

Oddleaf learns what normal activity looks like from the HTTP request metadata your proxy sends. When an account or route breaks its usual pattern, Oddleaf alerts your team. Open the alert to see what changed and follow the requests across your application.

The default integration reads Envoy access logs and skips common static assets and health checks. **Oddleaf never decides whether a request is allowed.** Your team owns the response.

[Try the demo](#try-the-demo) · [Deploy Oddleaf](docs/deploy.md) · [Dashboard sign-in](docs/authentication.md) · [Connect a gateway](examples/identity/README.md) · [Configuration](docs/configuration.md)

## Run it on your infrastructure

For a single Docker host, start with [Docker Compose](docs/docker.md). We also provide guides for [Linux servers and VMs](docs/linux.md), [Kubernetes](docs/kubernetes.md) and [Helm](docs/helm.md). Each runs one engine instance with persistent storage.

Sign in with a local account or your OpenID Connect provider. [Operator sign-in](docs/authentication.md) controls access to Oddleaf. [Application identity](docs/identity.md) connects observed requests to users and services.

**Upgrading an existing engine?** The default engine now requires sign-in even on localhost. [Check your credentials and prepare the first administrator](docs/authentication.md#upgrade-an-existing-engine) before restarting.

## Try the demo

You need Docker with Compose v2, Git and Make. The demo grants automatic admin access on a trusted local machine. Use synthetic data only. No accounts, API keys or hosted services are required.

```sh
git clone https://github.com/ultran1te/oddleaf.git
cd oddleaf
make up
make demo
```

Follow the link printed by `make demo`, or open [Alerts](http://127.0.0.1:8000/?view=alerts) and select the **Medium** alert for Mira Chen.

1. **What triggered it?** The account requested consecutive invoice IDs. Oddleaf raised a low alert on the sixth request and a medium alert on the twelfth.
2. **Who was affected?** Read the Customer column. All twelve requests succeeded, from Pine Studio to Field Supply. The local **Demo inbox** received both alerts.
3. **Was this normal?** Select **View trace** to explore all 42 requests. In each of the ten earlier sessions, Mira's account reached just one customer.

![Mira’s alert shows twelve customers in 30 seconds, a comparison with ten earlier sessions and the requests behind both alerts](docs/assets/investigation.png)

The demo uses a fictional application to send identity and invoice ownership alongside request metadata. That extra evidence explains the scope of the alert. Proxy logs alone generally can’t tell you who owns an invoice. [Try the proxy-only example](docs/operations.md#local-demo) to compare.

Run `make down` to stop the stack. Demo data stays in Docker volumes. For a fresh start, run `docker compose -f sandbox/docker-compose.yml down --volumes`. This deletes the demo data.

If you already run a service on port 8000, 8080, 8099 or 9091, [check the demo setup](docs/operations.md#local-demo) before starting.

## Where it fits

| You want to… | Start here |
| --- | --- |
| Connect Keycloak to a monitored API | [Keycloak identity mapping](docs/keycloak.md) |
| Operate a shared installation | [Operations](docs/operations.md) and [security policy](SECURITY.md) |
| Check signal quality on your own traffic | [Evaluation guide](docs/evaluation.md) |
| Try existing access logs without touching live traffic | [Offline replay](docs/evaluation.md#replay-a-log-locally) |
| Investigate requests across sessions | [Verified identity](docs/identity.md) |
| Send a reviewed class of alerts to your own system | [Delivery rules](docs/operations.md#delivery) |
| Build your own investigation workflow | [HTTP API and MCP](docs/investigation.md) |
| Run the tests or contribute a fix | [Development guide](CONTRIBUTING.md) |

**Testing preview.** Evaluate one service first. Oddleaf can miss activity when requests are dropped, a route is poorly represented, or identity evidence is missing. Treat an alert as a lead for investigation.

[Apache 2.0](LICENSE) · [Security policy](SECURITY.md) · [Brand assets](docs/brand.md)
