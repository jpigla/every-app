#!/usr/bin/env bash
# Linux test for retention and failure detection. No live services are touched.
set -euo pipefail
export ARD_BACKUP_ROOT
ARD_BACKUP_ROOT=$(mktemp -d)
trap 'rm -rf -- "$ARD_BACKUP_ROOT"' EXIT
script=$(cd "$(dirname "$0")/../ops" && pwd)/backup-scheduled.sh
app="$ARD_BACKUP_ROOT/ard-toolbox"
mkdir -p "$app/"{src/deploy/hetzner/ops,backups}
cd "$app"
cat > src/deploy/hetzner/ops/backup.sh <<'PRODUCER'
#!/usr/bin/env bash
set -eu
cd "$ARD_BACKUP_ROOT/ard-toolbox/backups"
name=20400103T000000Z-a1aaaa
mkdir "$name"
cd "$name"
printf x | tee portal.dump.age config.tar.age gateway-image-id >/dev/null
sha256sum portal.dump.age config.tar.age gateway-image-id > SHA256SUMS
printf 'backups/%s\n' "$name"
PRODUCER
chmod +x src/deploy/hetzner/ops/backup.sh
expect_failure() {
  local message=$1 output
  if output=$("$script" check ard-toolbox 2>&1) || [[ "$output" != *"$message"* ]]; then
    printf 'Expected %s. Got %s\n' "$message" "$output" >&2
    exit 1
  fi
}
expect_failure 'no completed snapshot'
for dir in 20400101T000000Z-a1aaaa 20400102T000000Z-a1aaaa; do
  mkdir "backups/$dir"
  (
    cd "backups/$dir"
    printf x | tee portal.dump.age config.tar.age gateway-image-id >/dev/null
    sha256sum portal.dump.age config.tar.age gateway-image-id > SHA256SUMS
    touch -d '16 days ago' .
  )
done
expect_failure 'outside 30-hour freshness window'
"$script" run ard-toolbox
test ! -e backups/20400101T000000Z-a1aaaa
test -d backups/20400102T000000Z-a1aaaa
"$script" check ard-toolbox
printf changed >> backups/20400103T000000Z-a1aaaa/config.tar.age
expect_failure 'failed verification'
printf 'Missing, stale, retention, fallback, healthy and tamper cases passed.\n'
