#!/usr/bin/env bash
set -euo pipefail
app=/srv/apps/ard-authentik
cd "$app"
common=(--rm --replace --pull=never --security-opt no-new-privileges)
case "${1:-}" in
  db)
    exec podman run "${common[@]}" --name ard-authentik-db \
      --network ard-authentik:ip=10.89.30.10 \
      --userns=keep-id:uid=999,gid=999 --user 999:999 \
      --env-file config/postgres.env \
      --volume "$app/data/postgres:/var/lib/postgresql/data" \
      docker.io/library/postgres:17-bookworm@sha256:c7a16500f728a9c09731e772f228ee7a29615585e8019772f05b620522f62d03
    ;;
  server|worker)
    role=$1
    image="$(cat config/image)"
    args=()
    if [[ "$role" == server ]]; then
      args+=(--publish 127.0.0.1:18444:9000)
    elif [[ -s config/bootstrap.env ]]; then
      args+=(--env-file config/bootstrap.env)
    fi
    exec podman run "${common[@]}" --name "ard-authentik-$role" \
      --network ard-authentik --network ard-authentik-egress \
      --userns=keep-id:uid=1000,gid=1000 --user 1000:1000 \
      --cap-drop=ALL --env-file config/authentik.env \
      --volume "$app/data/authentik:/data" "${args[@]}" "$image" "$role"
    ;;
  *) exit 2 ;;
esac
