# Docker Compose

Use this on a single Docker host with the Compose v2 plugin, OpenSSL and a checkout of Oddleaf. Run from the repository root. Check that local ports 8000 and 9090 are free.

## 1. Build and start

```sh
./deploy/init.sh
docker compose -f deploy/compose.yaml config --quiet
docker compose -f deploy/compose.yaml up -d --build --wait
docker compose -f deploy/compose.yaml ps
curl -fsS http://127.0.0.1:8000/readyz
```

Both containers should be healthy. The dashboard and Envoy receiver bind to host loopback. The collector sends batches across the Compose network. Its metrics stay inside the container. The engine stores SQLite, traces, checkpoints and alerts on the `state` volume.

## 2. Create the administrator

For a remote host, run `ssh -N -L 8000:127.0.0.1:8000 user@host` on your workstation. On the Docker host, display the one-time code privately.

```sh
sed -n 's/^ODDLEAF_SETUP_CODE=//p' deploy/private/engine.env
```

[Complete first sign-in](deploy.md#first-sign-in). Remove the setup line from `deploy/private/engine.env`, keep the other secrets and recreate the engine.

```sh
docker compose -f deploy/compose.yaml up -d --force-recreate --wait engine
docker compose -f deploy/compose.yaml exec engine /app/.venv/bin/oddleaf-operators list
```

## 3. Connect and maintain

[Send traffic from Envoy](deploy.md#connect-traffic) to `127.0.0.1:9090`. Check `docker compose -f deploy/compose.yaml exec collector wget -qO- http://127.0.0.1:9091/metrics`.

Set additional engine or collector keys in the corresponding `deploy/private/*.env` file. Quote JSON with single quotes in Compose env files. For shared access, set `ODDLEAF_PUBLIC_URL=https://oddleaf.example.org` in `deploy/.env` and reverse proxy that origin to the loopback port. The Compose file sets the public URL and other explicit `environment` keys ahead of the service env file. Change `ODDLEAF_HOST_PORT` and `ODDLEAF_ALS_PORT` in `deploy/.env` to move published ports. Adjust the public URL if the browser port changes. Repeat the build command to apply changes.

Docker administrators can inspect container environment variables. Keep access to the daemon restricted. Avoid printing expanded Compose configuration in logs. See [Compose environment files](https://docs.docker.com/compose/how-tos/environment-variables/set-environment-variables/).

Use `docker compose -f deploy/compose.yaml logs --tail 50 engine collector` to troubleshoot. Stop with `docker compose -f deploy/compose.yaml down`. The volume survives. Adding `--volumes` destroys it.
