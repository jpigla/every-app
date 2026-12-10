#!/usr/bin/env bash
set -euo pipefail
export ARD_PORTAL_PASSWORD="$(cat /run/secrets/portal-password)"
psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres <<'SQL'
\getenv portal_password ARD_PORTAL_PASSWORD
CREATE ROLE portal LOGIN PASSWORD :'portal_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE portal OWNER portal;
REVOKE ALL ON DATABASE portal FROM PUBLIC;
SQL
