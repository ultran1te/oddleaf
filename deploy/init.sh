#!/bin/sh
# Create a new credential directory atomically. Never overwrite a live installation.
set -eu
umask 077
dest=${1:-deploy/private}
command -v openssl >/dev/null
mkdir "$dest" || { echo "Choose a new directory. Keep existing secrets for upgrades." >&2; exit 1; }
ingest=$(openssl rand -hex 32)
setup=$(openssl rand -hex 32)
trace=$(openssl rand -hex 32)
salt=$(openssl rand -hex 32)
cat >"$dest/engine.env" <<EOF
ODDLEAF_SETUP_CODE=$setup
ODDLEAF_INGEST_TOKEN=$ingest
ODDLEAF_TRACE_HMAC_KEY=$trace
EOF
cat >"$dest/collector.env" <<EOF
ODDLEAF_COLLECTOR_TOKEN=$ingest
ODDLEAF_HASH_SALT=$salt
EOF
echo "Created $dest/engine.env and $dest/collector.env. Keep both private."
