#!/usr/bin/env bash
set -euo pipefail
for ((attempt=0; attempt<50; attempt++)); do
  if podman exec ard-authentik-db pg_isready -h 127.0.0.1 -U authentik -d authentik >/dev/null 2>&1; then
    exit 0
  fi
  sleep 1
done
exit 1
