#!/usr/bin/env bash
# Restore only into a NEW database in the existing cluster, not over live state.
set -euo pipefail
[[ $# == 3 && "$3" =~ ^portal_restore_[a-z0-9_]+$ ]] || {
  echo "Usage: $0 <portal.dump.age> <age-identity> <portal_restore_name>" >&2; exit 2;
}
podman exec ard-toolbox-db createdb -U postgres -O portal "$3"
age -d -i "$2" "$1" | podman exec -i ard-toolbox-db pg_restore -U postgres \
  --role=portal --no-owner --no-acl --exit-on-error --single-transaction -d "$3"
# Feed SQL verbatim. Keep sanitization atomic on both older and current dumps.
podman exec -i ard-toolbox-db psql -U postgres -d "$3" -v ON_ERROR_STOP=1 -f - \
  < "$(dirname "$0")/sanitize-restored.sql"
