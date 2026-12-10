#!/usr/bin/env bash
# Stage the versioned authentik/ directory under /srv/apps/ard-authentik/ops.
set -euo pipefail
umask 077
app=/srv/apps/ard-authentik
cd "$app"
[[ "$(id -u)" != 0 && "$(stat -c '%u' "$app")" == "$(id -u)" ]]
chmod 0700 .
install -d -m 0700 config data/postgres data/authentik "$HOME/.config/systemd/user"

# Choose and record the eventual HTTPS name before bootstrap. This only sets
# the application base URL and does not create DNS or a public listener.
if [[ ! -s config/base-url ]]; then
  echo 'Set config/base-url to the intended HTTPS origin before installing.' >&2
  exit 2
fi
base="$(cat config/base-url)"
[[ "$base" =~ ^https://[a-z0-9.-]+$ ]]
[[ -s config/image ]] || install -m 0600 ops/image config/image
image="$(cat config/image)"
[[ "$image" =~ ^ghcr\.io/goauthentik/server@sha256:[a-f0-9]{64}$ ]]
podman image exists "$image" || podman pull "$image"

if [[ ! -s config/postgres.env ]]; then
  if [[ -s data/postgres/PG_VERSION ]]; then exit 1; fi
  printf 'POSTGRES_USER=authentik\nPOSTGRES_DB=authentik\nPOSTGRES_HOST_AUTH_METHOD=scram-sha-256\nPOSTGRES_PASSWORD=%s\n' \
    "$(openssl rand -hex 32)" > config/postgres.env
fi
if [[ ! -s config/authentik.env ]]; then
  if [[ -s data/postgres/PG_VERSION ]]; then exit 1; fi
  pgpass="$(sed -n 's/^POSTGRES_PASSWORD=//p' config/postgres.env)"
  [[ "$pgpass" =~ ^[0-9a-f]{64}$ ]]
  printf 'AUTHENTIK_SECRET_KEY=%s\nAUTHENTIK_POSTGRESQL__HOST=10.89.30.10\nAUTHENTIK_POSTGRESQL__NAME=authentik\nAUTHENTIK_POSTGRESQL__USER=authentik\nAUTHENTIK_POSTGRESQL__PASSWORD=%s\nAUTHENTIK_WEB__BASE_URL=%s\nAUTHENTIK_DISABLE_STARTUP_ANALYTICS=true\n' \
    "$(openssl rand -hex 48)" "$pgpass" "$base" > config/authentik.env
fi

if [[ ! -s data/postgres/PG_VERSION && ! -s config/bootstrap.env ]]; then
  [[ ! -e config/bootstrap.env ]] || exit 1
  ops/bootstrap.sh
fi
pg_image=docker.io/library/postgres:17-bookworm@sha256:c7a16500f728a9c09731e772f228ee7a29615585e8019772f05b620522f62d03
podman image exists "$pg_image" || podman pull "$pg_image"
podman network exists ard-authentik || podman network create --internal --subnet 10.89.30.0/24 ard-authentik >/dev/null
podman network exists ard-authentik-egress || podman network create ard-authentik-egress >/dev/null
for unit in "$app"/ops/systemd/*.service; do
  ln -sfn "$unit" "$HOME/.config/systemd/user/${unit##*/}"
done
systemctl --user daemon-reload
systemctl --user enable --now ard-authentik-db.service ard-authentik-worker.service ard-authentik-server.service
