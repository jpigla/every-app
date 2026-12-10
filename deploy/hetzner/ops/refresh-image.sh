#!/usr/bin/env bash
set -euo pipefail
cd "${ARD_TOOLBOX_ROOT:-/srv/apps/ard-toolbox}"
exec 9>data/deploy.lock
flock -n 9
[[ -s config/enable-auto-deploy ]] || exit 0
image=ghcr.io/jpigla/every-app-hetzner:main
local_image=localhost/ard-toolbox:active
podman pull "$image"
new="$(podman image inspect "$image" --format '{{.Id}}')"
previous="$(podman image inspect "$local_image" --format '{{.Id}}')"
[[ "$new" != "$previous" ]] || exit 0
# Keep the previous image and require an encrypted pre-deploy backup.
src/deploy/hetzner/ops/backup.sh
podman tag "$previous" localhost/ard-toolbox:rollback
podman tag "$new" "$local_image"
if systemctl --user restart ard-toolbox.service && curl --fail --silent --show-error \
  --retry 8 --retry-connrefused --retry-delay 2 --max-time 3 http://127.0.0.1:18442/health; then
  exit 0
fi
podman tag "$previous" "$local_image"
systemctl --user restart ard-toolbox.service
exit 1
