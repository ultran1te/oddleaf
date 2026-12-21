# Install with Helm

Use the local [Oddleaf chart](../deploy/helm/oddleaf/Chart.yaml) with Helm 3 and a working Kubernetes context. Complete [Kubernetes steps 1 and 2](kubernetes.md#1-prepare-images) to build and distribute images and create the two Secrets. Skip the kubectl workload installation. Use one deployment method per release.

## Check and install

```sh
helm lint deploy/helm/oddleaf
helm show values deploy/helm/oddleaf
helm upgrade --install oddleaf deploy/helm/oddleaf --namespace oddleaf --wait --timeout 5m
kubectl -n oddleaf get pods,pvc
```

The defaults use locally loaded images and a private port-forward. With a registry, supply `-f your-values.yaml` on every install and upgrade. Put these settings in that file after replacing the example image locations.

```yaml
engineImage: registry.example.org/security/oddleaf-engine:YOUR_VERSION
collectorImage: registry.example.org/security/oddleaf-collector:YOUR_VERSION
imagePullSecrets:
  - name: registry-credentials
storage:
  size: 20Gi
```

[Create the administrator and retire the setup code](kubernetes.md#4-sign-in-and-retire-the-setup-code). The release name is also the Service and Deployment name. If you choose a different release name, update the commands and TLS hostname.

## Receive Envoy logs

Create the [mTLS Secret](kubernetes.md#5-send-traffic-from-envoy) first. Add the following to the same values file.

```yaml
als:
  enabled: true
  tlsSecret: oddleaf-als
```

```sh
helm upgrade oddleaf deploy/helm/oddleaf -n oddleaf -f your-values.yaml --wait
```

With `als.enabled` the collector requires an authenticated client certificate. A missing Secret name stops the render. Verify the [traffic path](deploy.md#prove-the-installation-works).

## Values

| Key | Default | Purpose |
| --- | --- | --- |
| `engineImage`, `collectorImage` | `oddleaf-engine:local`, `oddleaf-collector:local` | Full images including tag or digest |
| `pullPolicy` | `IfNotPresent` | Also accepts `Always` or `Never` |
| `imagePullSecrets` | `[]` | Pod registry credentials as a list of name objects |
| `engineSecret`, `collectorSecret` | `oddleaf-engine`, `oddleaf-collector` | Existing env Secrets, created outside Helm |
| `publicUrl` | `http://127.0.0.1:8000` | Exact browser origin. Configure an HTTPS ingress separately for shared access |
| `storage.size` | `10Gi` | New claim size |
| `storage.className` | empty | Use the default storage class or name a compatible class |
| `storage.existingClaim` | empty | Mount an existing claim instead of creating one |
| `als.enabled`, `als.tlsSecret` | `false`, empty | Enable port 9090 and mount the required mTLS Secret |
| `engineResources.requests` | Requests 100m CPU and 256Mi memory | Kubernetes resource requests and optional limits |
| `collectorResources.requests` | Requests 50m CPU and 64Mi memory | Same structure for the sidecar |

Use the [runtime reference](configuration.md) for env Secret keys. Explicit pod variables take precedence over `envFrom`. Restart the deployment after changing either Secret. Keep credentials out of values, command history and release metadata.

## Roll back or remove

Back up first. Use `helm history oddleaf -n oddleaf` and `helm rollback oddleaf REVISION -n oddleaf --wait` for a compatible prior version. Helm does not restore data or external Secrets. `helm uninstall oddleaf -n oddleaf` retains the chart-created claim through a keep annotation. Verify it with `kubectl -n oddleaf get pvc`. Reinstall using `storage.existingClaim: oddleaf-state` to reuse it.

The standalone manifest is generated with `helm template oddleaf deploy/helm/oddleaf`. [Helm install reference](https://helm.sh/docs/helm/helm_install/).
