#!/usr/bin/env bash
set -euo pipefail
umask 077
cd /srv/apps/ard-toolbox
recipient_file=${ARD_AGE_RECIPIENTS:-config/age-recipients}
[[ -s "$recipient_file" ]]
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
stage="$(mktemp -d "backups/.stage-${stamp}-XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
final="backups/${stage##*/.stage-}"
podman exec ard-toolbox-db pg_dump -U postgres -Fc portal | age -R "$recipient_file" -o "$stage/portal.dump.age"
tar -cf - config | age -R "$recipient_file" -o "$stage/config.tar.age"
podman image inspect localhost/ard-toolbox:active --format '{{.Id}}' > "$stage/gateway-image-id"
(cd "$stage" && sha256sum -- portal.dump.age config.tar.age gateway-image-id > SHA256SUMS)
mv -- "$stage" "$final"
printf '%s\n' "$final"
