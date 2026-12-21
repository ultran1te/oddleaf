# Work on Oddleaf

A useful issue explains what you expected, what happened and how to reproduce it with synthetic data. Include the commit and component. For a suspected security issue, use [private disclosure](SECURITY.md).

## Find your way around

- [collector](collector/) normalizes access records and verifies identity evidence in Go.
- [contracts](contracts/) defines event formats and cross-language identity test vectors.
- [engine](engine/) learns behavior, stores investigation history and emits alerts.
- [console](console/) is the TypeScript and React client.
- [sandbox](sandbox/) runs the local Envoy demo.

## Run the checks

Use Go 1.27.5 or later, Python 3.13 with uv, Node.js 24 with npm, and Make. Run from the repository root.

```sh
make test
```

This runs Go tests with race detection, the Python suite and a type-checked console build. For quick iterations, use `make test-collector`, `make test-engine` or `make console`.

For identity or gateway changes, use Docker, OpenSSL and a Unix-like shell.

```sh
make identity-e2e
```

The suite runs real Keycloak, Envoy, NGINX, Traefik and Caddy containers with temporary credentials and local ports. It checks identity continuity, rejection paths, tenant routing, restart behavior and privacy. The first run downloads images. Test output stays under `.test-output/`.

For operator sign-in, run `make operator-e2e` with Docker and OpenSSL. This starts a disposable TLS-enabled Keycloak realm. During console development set `ODDLEAF_PUBLIC_URL=http://127.0.0.1:5173` on the engine for the Vite proxy. Use a private data directory and the [operator CLI](docs/authentication.md#local-accounts).

For deployment changes run `make test-deploy` with Helm 3 and Docker Compose v2. Regenerate the standalone manifest with `helm template oddleaf deploy/helm/oddleaf > deploy/kubernetes/oddleaf.yaml`.

## Submit a change

Keep the change small. Include a regression test and update the relevant guide. If you change a wire format, cover both producer and consumer. Keep the passive integration independent of enforcement. Avoid customer data, secrets and local environment files in patches, screenshots and reports.

Contributions are licensed under [Apache 2.0](LICENSE).
