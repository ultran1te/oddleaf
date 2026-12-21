# Install Oddleaf

Pick the host you already operate. Start with a private console and a single source of traffic. The [demo](../README.md#try-the-demo) uses fictional customers and automatic admin access. Keep it separate from live workloads.

| Host | Guide | What you run |
| --- | --- | --- |
| One Docker host | [Docker Compose](docker.md) | Two containers and a named volume |
| Linux VM or physical server | [Linux and systemd](linux.md) | Two services under separate Unix accounts |
| Kubernetes with kubectl | [Kubernetes](kubernetes.md) | A checked-in manifest, two Secrets and one volume claim |
| Kubernetes with Helm | [Helm](helm.md) | A configurable chart using the same workload |

Use **one engine process and one replica**. SQLite, the live detector, active login transactions and browser sessions belong to that instance. Restarts interrupt monitoring and require a new sign-in. The collector can drop telemetry during an outage. Plan for that gap. These templates provide a single-node installation.

## Start from a reviewed checkout

Use the same checkout for the engine, collector, console and deployment files. The containers are built locally. No public image registry or chart repository is assumed.

```sh
git clone https://github.com/ultran1te/oddleaf.git
cd oddleaf
git rev-parse HEAD
```

The guides use OpenSSL to generate independent random values. `deploy/init.sh` creates a private directory and refuses to overwrite it. Keep copies in a secret manager. Anyone who can read the setup code before the first login can take administrative control. The engine refuses an unconfigured first login.

## First sign-in

1. Keep the first connection on loopback, an SSH tunnel or `kubectl port-forward`. Open **http://127.0.0.1:8000** exactly. Changing the hostname changes the browser origin.
2. Read the setup code on the deployment machine in a private terminal. Submit it with a username and a passphrase of at least 15 characters. The first account is an administrator.
3. Sign out, sign back in and check **Settings → Console access**. Remove `ODDLEAF_SETUP_CODE` from the live configuration and its source. Each guide shows how to reload. An existing account makes bootstrap unavailable even if the code remains.
4. Before sharing access, use a dedicated HTTPS hostname, set `ODDLEAF_PUBLIC_URL` to its exact origin, and [configure sign-in](authentication.md). Keep origin checks intact. Restrict the backend and its storage to the deployment network. Use a separate host for untrusted web content.

## Connect traffic

Start with Envoy HTTP Access Log Service (ALS). Keep your existing loggers. Append the following logger to the HTTP connection manager's `access_log` list and add the cluster to `static_resources.clusters`. On Linux and Compose the example assumes Envoy runs on the same host. In another container, loopback refers to that container. Use a private network and mTLS between hosts.

```yaml
# HTTP connection manager
access_log:
  - name: envoy.access_loggers.http_grpc
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.grpc.v3.HttpGrpcAccessLogConfig
      common_config:
        log_name: orders-api
        transport_api_version: V3
        grpc_service:
          envoy_grpc:
            cluster_name: oddleaf_collector
```

```yaml
# static_resources
clusters:
  - name: oddleaf_collector
    type: STATIC
    connect_timeout: 1s
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config:
          http2_protocol_options: {}
    load_assignment:
      cluster_name: oddleaf_collector
      endpoints:
        - lb_endpoints:
            - endpoint:
                address:
                  socket_address: {address: 127.0.0.1, port_value: 9090}
```

For a remote collector, use the [mTLS ALS example](../examples/identity/envoy/envoy-jwt-metadata.yaml) and configure the collector certificate, key and client CA. Set the expected server identity in Envoy. Avoid forwarding secrets, raw cookies or tokens. Other gateways can supply [trusted application evidence](../examples/identity/README.md) through an adapter. Only Envoy ALS is wired into these deployment templates.

## Prove the installation works

- Check `GET /readyz` and expect `db_ok` to be true. A fresh private browser should show sign-in. An unauthenticated `GET /v1/events` should return `401`.
- Send a few ordinary requests to a dynamic application route and check **Coverage**. Verify the service, recent request time and count. Health probes and common static assets may be skipped. Check collector metrics for drops and engine errors.
- Configure one internal destination under **Delivery**, send a test and verify receipt. Add a rule for the service you just saw. Decide separately who should act on alerts.
- If account attribution matters, [connect a verified identity source](identity.md). Signing in to the console does not identify application traffic.

## Update or recover

Stop writes and back up the whole engine data directory or take a consistent volume snapshot. Keep the configuration, salts and trace key with your protected backups. Record the image digests or Git revision. Upgrade one instance at a time, then repeat the checks above. To roll back, restore the matching data snapshot and build together. Treat the database, traces and exported logs as sensitive. Monitor disk space and rotate the alert log independently of trace retention.

See [all runtime settings](configuration.md) and [operator recovery](authentication.md#recover-or-remove-access).
