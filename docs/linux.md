# Linux on a physical host or VM

Use a systemd host with Git, curl, OpenSSL, Go 1.27.5 or compatible, Node 24, npm, uv and Python 3.13. Install Python system-wide where the service account can read it. These instructions assume Debian-style `useradd` and a trusted checkout in `/opt/oddleaf`. Run the build as an unprivileged deployer with write access there.

## 1. Build in the final location

```sh
cd /opt/oddleaf
(cd console && npm ci && npm run build)
(cd engine && uv sync --python /usr/bin/python3.13 --frozen --no-dev --no-editable)
(cd collector && go build -trimpath -o bin/oddleaf-collector ./cmd/oddleaf-collector)
```

The two service users need read and execute access to the build, never write access. Avoid a virtual environment pointing into a private home directory. The units use `ProtectHome=yes`.

## 2. Create service accounts and credentials

On a new installation run these commands once. Each service gets its own state directory under `/var/lib`.

```sh
sudo useradd --system --user-group --home-dir /var/lib/oddleaf-engine --shell /usr/sbin/nologin oddleaf-engine
sudo useradd --system --user-group --home-dir /var/lib/oddleaf-collector --shell /usr/sbin/nologin oddleaf-collector
sudo ./deploy/init.sh /etc/oddleaf
sudo install -m 644 deploy/systemd/oddleaf-*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now oddleaf-engine oddleaf-collector
curl -fsS http://127.0.0.1:8000/readyz
curl -fsS http://127.0.0.1:9091/healthz
```

## 3. Create your first administrator

On your workstation forward `ssh -N -L 8000:127.0.0.1:8000 user@host`. On the host, run `sudo sed -n 's/^ODDLEAF_SETUP_CODE=//p' /etc/oddleaf/engine.env` privately. [Complete first sign-in](deploy.md#first-sign-in), then remove the setup line with `sudoedit /etc/oddleaf/engine.env` and run `sudo systemctl restart oddleaf-engine`.

To manage accounts on the host, use the same DB path as the engine.

```sh
sudo -u oddleaf-engine env ODDLEAF_DB_PATH=/var/lib/oddleaf-engine/state.db /opt/oddleaf/engine/.venv/bin/oddleaf-operators list
```

## 4. Connect and operate

Point [local Envoy](deploy.md#connect-traffic) at `127.0.0.1:9090`. Review `curl -fsS http://127.0.0.1:9091/metrics`. For user access beyond the tunnel, terminate HTTPS on this host and set `ODDLEAF_PUBLIC_URL` in `/etc/oddleaf/engine.env`.

Edit the corresponding service env file to override [settings](configuration.md). Restart the changed service. Troubleshoot with `sudo journalctl -u oddleaf-engine -u oddleaf-collector -n 80`. Before upgrades, stop the services, back up their state and configuration, rebuild in place and restart. Preserve existing secrets.
