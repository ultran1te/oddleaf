# Kubernetes with kubectl

This guide runs the engine and collector in one pod. It uses a persistent volume and a ClusterIP Service. Default access is via port forwarding. The collector listens on pod loopback until you enable a secured ALS listener. Use [Helm](helm.md) for custom settings or render a manifest once and manage it with kubectl.

You need a working kubectl context, a namespace where you can deploy a workload and create Secrets, a default storage class that supports SQLite on a single writable filesystem, and two container images reachable by the nodes. Check the context and storage class before continuing.

## Before sharing a cluster

The sample assumes a dedicated namespace. Choose immutable image digests for shared installations and set resource limits after measuring representative traffic. Restrict port 8000 to the trusted console gateway and port 9090 to your Envoy clients using a NetworkPolicy enforced by your cluster. The chart does not know your ingress labels or network topology. Keep the collector metrics listener private.

## 1. Prepare images

Run from the repository root. These commands build images locally. Change the tags for your registry and use an immutable version for shared installations. Push only to a registry you control. Build for the node architecture.

```sh
kubectl config current-context
kubectl get storageclass
docker build -t oddleaf-engine:local -f engine/Dockerfile .
docker build -t oddleaf-collector:local collector
```

For a local kind cluster, run `kind load docker-image oddleaf-engine:local oddleaf-collector:local --name YOUR_CLUSTER`. For a registry, tag both images, push them, then replace both `image:` fields in a private copy of [the manifest](../deploy/kubernetes/oddleaf.yaml). Set `imagePullSecrets` on the pod when required. Never embed registry credentials in image names.

## 2. Prepare the namespace and credentials

Use a dedicated namespace. Skip namespace creation if it exists. Keep secret files outside source control. Only run the generator for a **new** deployment. The two files use `KEY=value` lines. Kubernetes treats quote marks in env files as data, so keep JSON unquoted.

```sh
kubectl create namespace oddleaf
./deploy/init.sh
kubectl -n oddleaf create secret generic oddleaf-engine --from-env-file=deploy/private/engine.env
kubectl -n oddleaf create secret generic oddleaf-collector --from-env-file=deploy/private/collector.env
```

Restrict Secret access, pod execution and port forwarding. Enable encryption at rest on the cluster. Anyone able to start pods using these Secrets can obtain their contents. See [Kubernetes Secrets](https://kubernetes.io/docs/concepts/configuration/secret/).

## 3. Apply the workload

Use the edited path if you changed image names. Review `publicUrl`, storage and image settings before installation. Default storage is 10 GiB.

```sh
kubectl -n oddleaf apply -f deploy/kubernetes/oddleaf.yaml
kubectl -n oddleaf rollout status deployment/oddleaf
kubectl -n oddleaf get pods,pvc
```

Expect one pod showing **2/2 Ready** and a bound claim. A pending claim usually means there is no matching volume. For a pod that cannot start, use `kubectl -n oddleaf describe pod -l app.kubernetes.io/instance=oddleaf` and read each container's logs.

## 4. Sign in and retire the setup code

```sh
kubectl -n oddleaf port-forward service/oddleaf 8000:8000
```

Keep the tunnel running. In another private terminal display `sed -n 's/^ODDLEAF_SETUP_CODE=//p' deploy/private/engine.env` and [complete first sign-in](deploy.md#first-sign-in). Remove the setup line from that file. Remove the key from the live Secret and restart.

```sh
kubectl -n oddleaf patch secret oddleaf-engine --type=json -p='[{"op":"remove","path":"/data/ODDLEAF_SETUP_CODE"}]'
kubectl -n oddleaf rollout restart deployment/oddleaf
kubectl -n oddleaf rollout status deployment/oddleaf
kubectl -n oddleaf exec deployment/oddleaf -c engine -- /app/.venv/bin/oddleaf-operators list
```

Restart the tunnel after pod replacement. Your account should still exist. Ask the cluster administrator to restrict access to the Service through NetworkPolicy. For shared access, use an HTTPS ingress, set the engine's `ODDLEAF_PUBLIC_URL` to the exact browser origin, and disable proxy buffering for `/v1/stream`. Keep ingestion and administrative endpoints private.

## 5. Send traffic from Envoy

The default manifest leaves ALS on loopback. To receive logs from another pod, issue a server certificate valid for `oddleaf.oddleaf.svc`, a matching key and a CA bundle dedicated to trusted Envoy clients. Supply a client certificate and key to Envoy separately. Never mount the server key on the proxy.

```sh
kubectl -n oddleaf create secret generic oddleaf-als \
  --from-file=tls.crt=server.crt --from-file=tls.key=server.key --from-file=ca.crt=client-ca.crt
```

To apply without Helm, set the collector's `ODDLEAF_GRPC_ADDR` to `:9090`, mount Secret `oddleaf-als` at `/tls` read-only and set the three [gRPC TLS keys](configuration.md#collector) to `/tls/tls.crt`, `/tls/tls.key` and `/tls/ca.crt`. Add Service port `{name: als, port: 9090, targetPort: 9090}`. Apply the edited manifest again. The [Helm guide](helm.md#receive-envoy-logs) renders these changes automatically.

Point [Envoy](deploy.md#connect-traffic) at `oddleaf.oddleaf.svc:9090` using HTTP/2, DNS discovery, client TLS and verification of the collector's CA and DNS identity. Check collector health with `kubectl -n oddleaf exec deployment/oddleaf -c collector -- wget -qO- http://127.0.0.1:9091/metrics`.

## Upgrade and stop

Use a new image tag, apply the new manifest and wait for rollout. A Recreate deployment intentionally stops the old pod before attaching its volume to a replacement. [Back up the volume](deploy.md#update-or-recover) first. To uninstall the workload while keeping its data, run `kubectl -n oddleaf delete deployment/oddleaf service/oddleaf`. Deleting the entire manifest or namespace can delete the volume claim.
