#!/usr/bin/env bash
# Stage the first local administrator with the pinned image's Django hasher.
set -euo pipefail
umask 077
cd /srv/apps/ard-authentik
[[ ! -s data/postgres/PG_VERSION ]]
[[ ! -e config/bootstrap.env ]] || exit 0
[[ -s config/bootstrap-password ]] || openssl rand -hex 32 > config/bootstrap-password
hash=$(podman run --rm -i --network none --entrypoint /ak-root/.venv/bin/python "$(cat config/image)" -c '
from django.conf import settings
settings.configure()
from django.contrib.auth.hashers import PBKDF2PasswordHasher
hasher = PBKDF2PasswordHasher()
print(hasher.encode(input(), hasher.salt()))
' < config/bootstrap-password)
[[ "$hash" == 'pbkdf2_sha256$'* ]]
printf 'AUTHENTIK_BOOTSTRAP_PASSWORD_HASH=%s\n' "$hash" > config/bootstrap.env
