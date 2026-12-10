#!/usr/bin/env bash
set -euo pipefail
app=/srv/apps/ard-toolbox
networks=(--network ard-toolbox-db --network ard-toolbox-egress)
while IFS= read -r name; do
  [[ -z "$name" ]] && continue
  [[ "$name" =~ ^ard-app-[a-z0-9][a-z0-9-]*$ ]] || exit 1
  networks+=(--network "$name")
done < "$app/config/app-networks"
exec podman run --rm --replace --pull=never --name ard-toolbox \
  "${networks[@]}" --publish 127.0.0.1:18442:8080 \
  --read-only --cap-drop=ALL --security-opt no-new-privileges \
  --env-file "$app/config/gateway.env" \
  --volume "$app/config/gateway:/run/portal:ro" \
  localhost/ard-toolbox:active
