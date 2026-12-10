#!/usr/bin/env bash
# Run as the authenticated Hetzner service account. No browser/agent token
# confers this operator authority. All values use psql literal interpolation.
set -euo pipefail

usage() {
  cat >&2 <<'HELP'
workspace-admin.sh status
workspace-admin.sh owner-bootstrap <issuer> <subject>
workspace-admin.sh usage-reconcile <issuer> openseo <YYYY-MM> <verified-extra-USD-micros> <receipt-uuid>
workspace-admin.sh member-add|member-enable|member-disable <issuer> <subject>
workspace-admin.sh app-grant|app-revoke <issuer> <subject> <app-id>
workspace-admin.sh group-add|group-remove <issuer> <subject> <group>
workspace-admin.sh group-grant|group-revoke <group> <app-id>
HELP
  exit 2
}
slug() { [[ "$1" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; }
member() { [[ "$1" =~ ^https://[a-zA-Z0-9.-]+(/[a-zA-Z0-9_.-]+)*/?$ && ${#2} -le 256 && "$2" =~ ^[a-zA-Z0-9_.:@-]+$ ]]; }
sql() {
  podman exec -i ard-toolbox-db psql -X -U postgres -d portal -v ON_ERROR_STOP=1 "$@"
}
action=${1:-}
case "$action" in
  status)
    [[ $# == 1 ]] || usage
    sql <<'SQL'
SELECT issuer, subject, enabled FROM members ORDER BY issuer,subject;
SELECT issuer, subject, app_id FROM app_grants ORDER BY issuer,subject,app_id;
SELECT issuer, subject, group_name FROM group_members ORDER BY issuer,subject,group_name;
SELECT group_name, app_id FROM group_grants ORDER BY group_name,app_id;
SQL
    ;;
  owner-bootstrap)
    [[ $# == 3 ]] && member "$2" "$3" || usage
    result=$(sql -qAt -v issuer="$2" -v subject="$3" <<'SQL'
SELECT bootstrap_workspace_owner(:'issuer', :'subject');
SQL
)
    [[ "$result" == t ]] || { echo "An active owner already exists or member is inactive or unknown" >&2; exit 1; }
    printf 'Workspace owner bootstrapped
'
    ;;
  usage-reconcile)
    [[ $# == 6 ]] && member "$2" "$3" && [[ "$3" == openseo && "$4" =~ ^[0-9]{4}-(0[1-9]|1[0-2])$ &&
      "$5" =~ ^[0-9]{1,13}$ && "$6" =~ ^[0-9a-fA-F-]{36}$ ]] || usage
    result=$(sql -qAt -v issuer="$2" -v app="$3" -v month="$4" -v micros="$5" -v receipt="$6" <<'SQL'
SELECT reconcile_workspace_provider_usage(:'issuer', :'app', :'month', :'micros', :'receipt');
SQL
)
    [[ "$result" == t ]] || { echo "Invalid adjustment, conflicting receipt or provider call still in progress" >&2; exit 1; }
    printf '%s\n' 'Provider usage reconciled'
    ;;
  member-add|member-enable|member-disable)
    [[ $# == 3 ]] && member "$2" "$3" || usage
    if [[ "$action" == member-add ]]; then
      sql -v issuer="$2" -v subject="$3" <<'SQL'
INSERT INTO members (issuer, subject) VALUES (:'issuer', :'subject') ON CONFLICT DO NOTHING;
SQL
    else
      [[ "$action" == member-enable ]] && enabled=true || enabled=false
      result=$(sql -qAt -v issuer="$2" -v subject="$3" -v enabled="$enabled" <<'SQL'
BEGIN;
SELECT pg_advisory_xact_lock(704289330543) AS lock \gset
UPDATE members m SET enabled=:'enabled' WHERE issuer=:'issuer' AND subject=:'subject'
  AND (:'enabled'::boolean OR NOT EXISTS (
    SELECT 1 FROM group_members g WHERE (g.issuer,g.subject)=(m.issuer,m.subject) AND g.group_name='workspace-owner'
  )) RETURNING enabled;
COMMIT;
SQL
)
      [[ "$result" == t || "$result" == f ]] || { echo "Member not found or an active owner must hand off before deactivation" >&2; exit 1; }
      printf 'Member enabled: %s\n' "$enabled"
    fi
    ;;
  app-grant|app-revoke|group-add|group-remove)
    [[ $# == 4 ]] && member "$2" "$3" && slug "$4" || usage
    case "$action" in
      app-grant)
        sql -v issuer="$2" -v subject="$3" -v id="$4" <<'SQL'
INSERT INTO app_grants VALUES (:'id', :'issuer', :'subject') ON CONFLICT DO NOTHING;
SQL
        ;;
      app-revoke)
        sql -v issuer="$2" -v subject="$3" -v id="$4" <<'SQL'
DELETE FROM app_grants WHERE app_id=:'id' AND issuer=:'issuer' AND subject=:'subject';
SQL
        ;;
      group-add)
        [[ "$4" != workspace-owner ]] || usage
        sql -v issuer="$2" -v subject="$3" -v id="$4" <<'SQL'
INSERT INTO group_members VALUES (:'issuer', :'subject', :'id') ON CONFLICT DO NOTHING;
SQL
        ;;
      group-remove)
        [[ "$4" != workspace-owner ]] || usage
        sql -v issuer="$2" -v subject="$3" -v id="$4" <<'SQL'
DELETE FROM group_members WHERE group_name=:'id' AND issuer=:'issuer' AND subject=:'subject';
SQL
        ;;
    esac
    ;;
  group-grant|group-revoke)
    [[ $# == 3 ]] && slug "$2" && slug "$3" || usage
    if [[ "$action" == group-grant ]]; then
      sql -v group="$2" -v app="$3" <<'SQL'
INSERT INTO group_grants VALUES (:'app', :'group') ON CONFLICT DO NOTHING;
SQL
    else
      sql -v group="$2" -v app="$3" <<'SQL'
DELETE FROM group_grants WHERE app_id=:'app' AND group_name=:'group';
SQL
    fi
    ;;
  *) usage ;;
esac
