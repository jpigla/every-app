#!/usr/bin/env bash
# Publish, verify and retain only complete, age-encrypted snapshots.
set -euo pipefail
export LC_ALL=C
umask 077
action=${1:?expected run or check}
app=${2:?expected app name}
root=${ARD_BACKUP_ROOT:-/srv/apps}
case "$app" in
  ard-toolbox)
    producer=src/deploy/hetzner/ops/backup.sh
    artifacts=(portal.dump.age config.tar.age gateway-image-id)
    ;;
  ard-authentik)
    producer=ops/backup.sh
    artifacts=(authentik.dump.age site-files.tar.age authentik-image-id)
    ;;
  *) exit 2 ;;
esac
cd "$root/$app"
install -d -m 0700 backups
cd backups
exec 9>.backup.lock
flock -w 120 9
failed() {
  printf 'Backup %s: %s\n' "$app" "$*" >&2
  exit 1
}
verify() (
  cd "$1"
  for file in "${artifacts[@]}"; do [[ -s "$file" ]] || exit 1; done
  # Compare exactly the expected filenames, without following paths from a manifest.
  sha256sum -- "${artifacts[@]}" | cmp -s -- SHA256SUMS -
)
shopt -s nullglob
snapshots() {
  local dir
  for dir in [0-9]*; do
    if [[ -d "$dir" && ! -L "$dir" &&
          "$dir" =~ ^[0-9]{8}T[0-9]{6}Z-[a-zA-Z0-9]{6}$ ]]; then
      printf '%s\n' "$dir"
    fi
  done
  return 0
}

case "$action" in
  run)
    published=$("../$producer")
    name=${published#backups/}
    [[ "$published" == "backups/$name" &&
       "$name" =~ ^[0-9]{8}T[0-9]{6}Z-[a-zA-Z0-9]{6}$ ]] || failed 'unexpected snapshot path'
    verify "$name" || failed "snapshot $name failed verification"
    mapfile -t all < <(snapshots)
    # Keep the new snapshot and the latest verified fallback even if the server
    # was down for longer than the retention interval.
    fallback=
    for ((i=${#all[@]}-1; i>=0; i--)); do
      dir=${all[i]}
      if [[ "$dir" != "$name" ]] && verify "$dir"; then fallback=$dir; break; fi
    done
    cutoff=$(( $(date +%s) - 14 * 86400 ))
    for dir in "${all[@]}"; do
      if [[ "$dir" != "$name" && "$dir" != "$fallback" ]] &&
         (( $(stat -c %Y -- "$dir") < cutoff )); then
        rm -r -- "$dir"
      fi
    done
    printf 'Backup %s: verified %s\n' "$app" "$name"
    ;;
  check)
    mapfile -t all < <(snapshots)
    (( ${#all[@]} > 0 )) || failed 'no completed snapshot'
    name=${all[-1]}
    verify "$name" || failed "latest snapshot $name failed verification"
    age=$(( $(date +%s) - $(stat -c %Y -- "$name") ))
    (( age >= 0 && age <= 30 * 3600 )) || failed "latest snapshot $name outside 30-hour freshness window"
    printf 'Backup %s: %s verified, age %ss\n' "$app" "$name" "$age"
    ;;
  *) exit 2 ;;
esac
