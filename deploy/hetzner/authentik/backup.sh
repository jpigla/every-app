#!/usr/bin/env bash
# Produces a PostgreSQL snapshot and encrypted app files, with no plaintext dump.
set -euo pipefail
umask 077
cd /srv/apps/ard-authentik
recipient_file=${ARD_AGE_RECIPIENTS:-config/age-recipients}
[[ -s "$recipient_file" ]]
mkdir -p backups
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
stage="$(mktemp -d "backups/.stage-${stamp}-XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
final="backups/${stage##*/.stage-}"
podman exec ard-authentik-db pg_dump -U authentik -Fc authentik |
  age -R "$recipient_file" -o "$stage/authentik.dump.age"
tar -cf - config data/authentik |
  age -R "$recipient_file" -o "$stage/site-files.tar.age"
podman inspect ard-authentik-server --format '{{.Image}}' > "$stage/authentik-image-id"
(cd "$stage" && sha256sum -- authentik.dump.age site-files.tar.age authentik-image-id > SHA256SUMS)
mv -- "$stage" "$final"
printf '%s\n' "$final"
