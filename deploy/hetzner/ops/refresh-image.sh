#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "${ARD_TOOLBOX_ROOT:-/srv/apps/ard-toolbox}"
exec 9>data/deploy.lock
flock -n 9
mode=${1:-}
[[ $# -le 1 ]] || exit 2
case "$mode" in
  "") [[ -s config/enable-auto-deploy ]] || exit 0 ;;
  --once|--rollback|--check-image) ;;
  *) exit 2 ;;
esac
image="${ARD_TOOLBOX_IMAGE:-ghcr.io/jpigla/every-app-hetzner:main}"
local_image=localhost/ard-toolbox:active
rollback_image=localhost/ard-toolbox:rollback
healthy() {
  curl --fail --silent --show-error --retry 8 --retry-connrefused --retry-delay 2 \
    --max-time 3 http://127.0.0.1:18442/health
}
if [[ "$mode" == --rollback ]]; then
  previous="$(podman image inspect "$rollback_image" --format '{{.Id}}')"
  current="$(podman image inspect "$local_image" --format '{{.Id}}')"
  [[ -n "$previous" && -n "$current" && "$previous" != "$current" ]] || {
    echo 'No distinct rollback image available.' >&2
    exit 1
  }
  src/deploy/hetzner/ops/backup.sh
  # The same lock gates timer and operator actions. Pause automatic rollouts
  # even if the historical candidate fails and we must return to current.
  if [[ -s config/enable-auto-deploy ]]; then
    mv -- config/enable-auto-deploy config/auto-deploy-paused
  fi
  printf '%s\n' "$current" > data/rejected-image
  podman tag "$previous" "$local_image"
  if systemctl --user restart ard-toolbox.service && healthy; then
    echo 'Rollback image restored. Automatic rollout remains paused.' >&2
    exit 0
  fi
  podman tag "$current" "$local_image"
  if systemctl --user restart ard-toolbox.service && healthy; then
    echo 'Rollback failed; current image restored. Automatic rollout remains paused.' >&2
  else
    echo 'Rollback failed and the current image is unhealthy. Automatic rollout remains paused.' >&2
  fi
  exit 1
fi

if [[ "$mode" == --check-image ]] &&
   [[ ! "$image" =~ ^ghcr\.io/jpigla/every-app-hetzner@sha256:[0-9a-f]{64}$ || -z "${ARD_EXPECTED_REVISION:-}" ]]; then
  echo 'Image verification requires a GHCR manifest digest and the full release commit.' >&2
  exit 2
fi
if [[ -n "${ARD_EXPECTED_REVISION:-}" ]] &&
   [[ ( "$mode" != --once && "$mode" != --check-image ) || ! "$ARD_EXPECTED_REVISION" =~ ^[0-9a-f]{40}$ ]]; then
  echo 'Expected revision must be the full Git SHA in --once or --check-image mode.' >&2
  exit 2
fi
pull_options=(pull)
if [[ -f config/registry-auth.json ]]; then
  pull_options+=(--authfile "$PWD/config/registry-auth.json")
fi
if [[ -n "${ARD_TOOLBOX_CERT_DIR:-}" ]]; then
  pull_options+=(--cert-dir "$ARD_TOOLBOX_CERT_DIR")
fi
podman "${pull_options[@]}" "$image"
if [[ -n "${ARD_EXPECTED_REVISION:-}" ]]; then
  revision="$(podman image inspect "$image" --format '{{index .Labels "org.opencontainers.image.revision"}}')"
  [[ "$revision" == "$ARD_EXPECTED_REVISION" ]] || { echo 'OCI revision does not match the reviewed release.' >&2; exit 1; }
fi
if [[ "$mode" == --check-image ]]; then
  printf 'Verified pull and OCI revision %s (%s). No service was changed.\n' "$ARD_EXPECTED_REVISION" "$image"
  exit 0
fi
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
