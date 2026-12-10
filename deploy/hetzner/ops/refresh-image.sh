#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "${ARD_TOOLBOX_ROOT:-/srv/apps/ard-toolbox}"
exec 9>data/deploy.lock
flock -n 9
case "${1:-}" in
  "") [[ -s config/enable-auto-deploy ]] || exit 0 ;;
  --once) ;;
  *) exit 2 ;;
esac
image="${ARD_TOOLBOX_IMAGE:-ghcr.io/jpigla/every-app-hetzner:main}"
local_image=localhost/ard-toolbox:active
pull_options=(pull)
if [[ -f config/registry-auth.json ]]; then
  pull_options+=(--authfile "$PWD/config/registry-auth.json")
fi
if [[ -n "${ARD_TOOLBOX_CERT_DIR:-}" ]]; then
  pull_options+=(--cert-dir "$ARD_TOOLBOX_CERT_DIR")
fi
podman "${pull_options[@]}" "$image"
new="$(podman image inspect "$image" --format '{{.Id}}')"
previous="$(podman image inspect "$local_image" --format '{{.Id}}')"
[[ "$new" != "$previous" ]] || exit 0
if [[ -z "${1:-}" && -f data/rejected-image ]] && [[ "$new" == "$(cat data/rejected-image)" ]]; then
  echo 'Skipping previously rejected image; use --once for an intentional retry.' >&2
  exit 0
fi
# Keep the previous image and require an encrypted pre-deploy backup.
src/deploy/hetzner/ops/backup.sh
podman tag "$previous" localhost/ard-toolbox:rollback
podman tag "$new" "$local_image"
healthy() {
  curl --fail --silent --show-error --retry 8 --retry-connrefused --retry-delay 2 \
    --max-time 3 http://127.0.0.1:18442/health
}
if systemctl --user restart ard-toolbox.service && healthy; then
  rm -f -- data/rejected-image
  exit 0
fi
# Do not restart the same known-bad digest on every timer tick.
printf '%s\n' "$new" > data/rejected-image
podman tag "$previous" "$local_image"
if systemctl --user restart ard-toolbox.service && healthy; then
  echo 'Previous image restored and healthy.' >&2
else
  echo 'Rollback healthcheck failed.' >&2
fi
exit 1
