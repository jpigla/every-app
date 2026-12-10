#!/usr/bin/env bash
# Run as the unprivileged deployment user from the staged source tree.
set -euo pipefail
umask 077
app=/srv/apps/ard-toolbox
cd "$app/src"
[[ "$(id -u)" != 0 && "$(stat -c '%u' "$app")" == "$(id -u)" ]]
chmod 0700 "$app"
install -d -m 0700 "$app/config/gateway" "$app/data/postgres" "$app/backups"
install -d "$HOME/.config/systemd/user"

[[ -s "$app/config/gateway/postgres-password" ]] ||
  openssl rand -hex 32 > "$app/config/gateway/postgres-password"
[[ -s "$app/config/postgres-admin-password" ]] ||
  openssl rand -hex 32 > "$app/config/postgres-admin-password"
[[ -s "$app/config/gateway/identity.pem" ]] ||
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
    -out "$app/config/gateway/identity.pem" 2>/dev/null
openssl pkey -in "$app/config/gateway/identity.pem" -pubout -out "$app/config/identity-public.pem"
[[ -e "$app/config/gateway/apps.json" ]] || printf '[]\n' > "$app/config/gateway/apps.json"
[[ -e "$app/config/gateway.env" ]] || printf 'PORTAL_HOST=ard.jpigla.de\n' > "$app/config/gateway.env"
touch "$app/config/app-networks"
for spec in "ard-toolbox-db-admin:postgres-admin-password" "ard-toolbox-db-portal:gateway/postgres-password"; do
  name=${spec%%:*}; file=${spec#*:}
  podman secret exists "$name" || podman secret create "$name" "$app/config/$file" >/dev/null
done
podman network exists ard-toolbox-db || podman network create --internal --subnet 10.89.0.0/24 ard-toolbox-db >/dev/null
podman network exists ard-toolbox-egress || podman network create ard-toolbox-egress >/dev/null

podman pull docker.io/library/postgres:17-bookworm@sha256:c7a16500f728a9c09731e772f228ee7a29615585e8019772f05b620522f62d03
podman build --ignorefile deploy/hetzner/Containerfile.dockerignore -f deploy/hetzner/Containerfile -t localhost/ard-toolbox:candidate .
if podman image exists localhost/ard-toolbox:active; then
  printf '%s\n' "Candidate gebaut. Aktives Image wurde nicht ersetzt." >&2
else
  podman tag localhost/ard-toolbox:candidate localhost/ard-toolbox:active
fi
for unit in deploy/hetzner/ops/systemd/*; do
  ln -sfn "$app/src/$unit" "$HOME/.config/systemd/user/${unit##*/}"
done
systemctl --user daemon-reload
systemctl --user enable --now ard-toolbox-db.service ard-toolbox.service
