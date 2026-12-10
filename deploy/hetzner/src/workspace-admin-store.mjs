import { WORKSPACE_LOCK } from "./workspace-policy.mjs";
import { writeBudget } from "./provider-budget.mjs";
import { makeInvite } from "./workspace-invites.mjs";
import { randomUUID } from "node:crypto";

export class WorkspaceRefusal extends Error {}

const refuse = (message) => { throw new WorkspaceRefusal(message); };
const one = (result) => result.rows[0];
const auditWrite = (db, { issuer, subject }, type, target, activity = {}) => db.query(
  `INSERT INTO workspace_admin_audit (issuer,actor,event_type,target,decision,outcome,risk,app_id)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
  [issuer, subject, type, target, activity.decision, activity.outcome, activity.risk, activity.appId],
);

// Identifiers are configured member ids or verified emails. Ambiguous email is
// not a selector, even if one of its accounts happens to be disabled.
async function findMember(db, issuer, ref) {
  const { rows } = await db.query(
    `SELECT subject, enabled FROM members WHERE issuer=$1 AND
     (subject=$2 OR lower(verified_email)=lower($2)) ORDER BY (subject=$2) DESC LIMIT 2`,
    [issuer, ref],
  );
  if (rows[0]?.subject === ref || rows.length === 1) return rows[0];
  return null;
}

async function listChange(args, key, resolve) {
  if ((args[key] === undefined && args.add === undefined && args.remove === undefined) ||
      (args[key] !== undefined && (args.add !== undefined || args.remove !== undefined))) {
    refuse(`Use ${key} or add/remove, not both.`);
  }
  async function ids(values) {
    return [...new Set(await Promise.all(values.map(resolve)))];
  }
  const add = await ids(args[key] ?? args.add ?? []);
  const remove = await ids(args.remove ?? []);
  if (remove.some((id) => add.includes(id))) refuse("An item cannot be both added and removed.");
  return { replace: args[key] !== undefined, add, remove };
}

async function groupFor(db, issuer, ref) {
  const saved = one(await db.query(`SELECT id,name,description FROM workspace_groups
    WHERE issuer=$1 AND (id=$2 OR lower(name)=lower($2)) ORDER BY (id=$2) DESC LIMIT 1`, [issuer, ref]));
  if (saved) return saved;
  // Do not expose a generated group id from any other issuer through its
  // group_grants row. Protected operator-defined groups remain read-only.
  if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(ref)) refuse("Unknown group.");
  const legacy = await db.query(`SELECT 1 FROM group_members WHERE issuer=$1 AND group_name=$2
    UNION SELECT 1 FROM group_grants WHERE group_name=$2 LIMIT 1`, [issuer, ref]);
  if (!legacy.rowCount) refuse("Unknown group.");
  return { id: ref, name: ref, managedExternally: true };
}

const memberAccess = async (db, issuer, app, group) => (await db.query(`
  WITH grants AS (
    SELECT m.subject AS id,m.verified_email AS email,m.enabled,
      (ag.subject IS NOT NULL) AS "hasAccess",
      EXISTS (SELECT 1 FROM group_members gm WHERE (gm.issuer,gm.subject)=(m.issuer,m.subject)
        AND gm.group_name=$3) AS "appAdminGroup",
      ARRAY(SELECT gm.group_name FROM group_members gm JOIN group_grants gg USING (group_name)
        WHERE gm.issuer=m.issuer AND gm.subject=m.subject AND gg.app_id=$2 ORDER BY gm.group_name LIMIT 250) AS "viaGroups"
    FROM members m LEFT JOIN app_grants ag ON ag.app_id=$2 AND (ag.issuer,ag.subject)=(m.issuer,m.subject)
    WHERE m.issuer=$1 ORDER BY m.subject LIMIT 250
  ) SELECT id,email,enabled,"hasAccess","viaGroups",
    enabled AND ("hasAccess" OR cardinality("viaGroups")>0) AS "effectiveAccess",
    enabled AND ("hasAccess" OR cardinality("viaGroups")>0) AND "appAdminGroup" AS admin
  FROM grants ORDER BY id`, [issuer, app, group])).rows;

async function pageAudit(db, issuer, args, activity) {
  const since = args.since === undefined ? null : Date.parse(args.since);
  if (Number.isNaN(since)) refuse("Invalid since date.");
  const ref = activity ? args.user : args.actor;
  const actor = ref ? (await findMember(db, issuer, ref))?.subject ?? ref : null;
  const cursor = args.before;
  if (cursor && !/^[1-9][0-9]{0,17}$/.test(cursor.id)) refuse("Invalid cursor.");
  const type = activity ? "tool.*" : (args.type ?? null);
  const limit = args.limit ?? 25;
  const { rows } = await db.query(`
    SELECT id::text, at_ms::float8 AS time, actor, event_type AS type, target, decision, outcome, risk, app_id AS "appId"
    FROM workspace_admin_audit WHERE issuer=$1 AND
    ($2::text IS NULL OR actor=$2) AND ($3::bigint IS NULL OR at_ms >= $3) AND
    ($4::bigint IS NULL OR (at_ms,id) < ($4,$5::bigint)) AND
    (CASE WHEN $6::text IS NULL THEN event_type NOT LIKE 'tool.%'
          WHEN right($6,1)='*' THEN starts_with(event_type,left($6,-1)) ELSE event_type=$6 END) AND
    ($7::text IS NULL OR app_id=$7) AND ($8::text IS NULL OR decision=$8) AND ($9::text IS NULL OR risk=$9)
    ORDER BY at_ms DESC,id DESC LIMIT $10`,
  [issuer, actor, since, cursor?.createdAt ?? cursor?.time ?? null, cursor?.id, type,
    args.app, args.decision, args.risk, limit + 1]);
  const events = rows.slice(0, limit);
  const last = events.at(-1);
  const nextBefore = rows.length > limit ? { [activity ? "createdAt" : "time"]: last.time, id: last.id } : null;
  return activity
    ? { calls: events.map(({ time, target, ...event }) => ({ ...event, createdAt: time, tool: target })), nextBefore }
    : { events, nextBefore };
}

export function workspaceAdminStore(pool) {
  return {
    findMember: (issuer, user) => findMember(pool, issuer, user),
    activity(member, { appId, tool, decision, outcome, risk }) {
      return auditWrite(pool, member, "tool.call", tool ?? null, {
        appId: appId ?? "everyapp", decision, outcome, risk,
      });
    },
    audit: (member, args, activity) => pageAudit(pool, member.issuer, args, activity),
    access: ({ issuer }, app, adminGroup) => memberAccess(pool, issuer, app, adminGroup),
    async groupMembers({ issuer }, ref) {
      const group = await groupFor(pool, issuer, ref);
      const { rows } = await pool.query(`SELECT m.subject AS id, m.verified_email AS email,
        (gm.subject IS NOT NULL) AS member FROM members m
        LEFT JOIN group_members gm ON (gm.issuer,gm.subject)=(m.issuer,m.subject) AND gm.group_name=$2
        WHERE m.issuer=$1 ORDER BY m.subject LIMIT 250`, [issuer, group.id]);
      return { group, members: rows };
    },
    async groupApps({ issuer }, ref, apps) {
      const group = await groupFor(pool, issuer, ref);
      const { rows } = await pool.query("SELECT app_id FROM group_grants WHERE group_name=$1", [group.id]);
      const allowed = new Set(rows.map(({ app_id }) => app_id));
      return { group, apps: apps.map((id) => ({ id, hasAccess: allowed.has(id) })) };
    },
    async googleConnections({ issuer, subject }, all) {
      return (await pool.query(`SELECT g.connection_id AS id,g.subject,g.issuer
        FROM openseo_google_grants g JOIN members m USING (issuer,subject)
        WHERE g.issuer=$1 AND m.enabled AND (g.subject=$2 OR $3)
        ORDER BY g.subject LIMIT 100`, [issuer, subject, all])).rows;
    },
    async disconnectGoogle(member, { connection, user }) {
      const { issuer, subject } = member;
      const db = await pool.connect();
      try {
        await db.query("BEGIN");
        await db.query("SELECT pg_advisory_xact_lock($1)", [WORKSPACE_LOCK]);
        const target = user ? (await findMember(db, issuer, user))?.subject : subject;
        if (!target) refuse("Unknown or ambiguous workspace member.");
        const needsAdmin = target !== subject || Boolean(user);
        const actor = await db.query(`SELECT 1 FROM members WHERE issuer=$1 AND subject=$2 AND enabled FOR UPDATE`, [issuer, subject]);
        if (!actor.rowCount || (needsAdmin && !(await db.query(`SELECT 1 FROM group_members
          WHERE issuer=$1 AND subject=$2 AND group_name IN ('workspace-admin','workspace-owner') FOR SHARE`, [issuer, subject])).rowCount)) {
          refuse("Workspace access denied.");
        }
        if (target !== subject) await db.query("SELECT 1 FROM members WHERE issuer=$1 AND subject=$2 FOR UPDATE", [issuer, target]);
        const deleted = await db.query(`DELETE FROM openseo_google_grants WHERE issuer=$1 AND subject=$2
          AND ($3::text IS NULL OR connection_id::text=$3) RETURNING connection_id`, [issuer, target, connection]);
        if (!deleted.rowCount) refuse("Unknown Google connection.");
        await db.query("DELETE FROM openseo_google_attempts WHERE issuer=$1 AND subject=$2", [issuer, target]);
        await auditWrite(db, member, "provider.disconnected", deleted.rows[0].connection_id);
        await db.query("COMMIT");
        return { connection: deleted.rows[0].connection_id, disconnected: true, revoked: false };
      } catch (error) {
        await db.query("ROLLBACK");
        throw error;
      } finally { db.release(); }
    },
    async change(member, action, args, knownApps) {
      const { issuer, subject } = member;
      const db = await pool.connect();
      let target;
      try {
        await db.query("BEGIN");
        await db.query("SELECT pg_advisory_xact_lock($1)", [WORKSPACE_LOCK]);
        const actor = await db.query(`SELECT gm.group_name FROM members m JOIN group_members gm USING (issuer,subject)
          WHERE issuer=$1 AND subject=$2 AND m.enabled AND gm.group_name IN ('workspace-admin','workspace-owner')
          FOR SHARE OF m,gm`, [issuer, subject]);
        if (!actor.rowCount) refuse("Workspace access denied.");
        const owner = actor.rows.some(({ group_name }) => group_name === "workspace-owner");
        const resolveUser = async (ref) => {
          const user = await findMember(db, issuer, ref);
          if (!user) refuse("Unknown or ambiguous workspace member.");
          return user.subject;
        };
        const resolveApp = (id) => {
          if (!knownApps.includes(id)) refuse("Unknown workspace app.");
          return id;
        };
        let result;
        if (action === "app_cap" || action === "cap_default") {
          target = action === "app_cap" ? resolveApp(args.app) : "";
          if (target && target !== "openseo") refuse("This app does not use a metered provider on this gateway.");
          result = await writeBudget(db,issuer,target,args);
          if (!result) refuse("Invalid cap. Supply whole cents, null or an explicit app override.");
        } else if (action === "invite") {
          const role = args.role ?? "member";
          if (role === "admin" && !owner) refuse("Only an owner can invite an admin.");
          const invitation = await makeInvite(db, member, args.email, role);
          if (!invitation) refuse("Invalid email, conflicting invitation or member, or invitation limit reached.");
          target = invitation.id;
          result = { invitation, mailed: false };
        } else if (action === "uninvite") {
          const removed = await db.query(`DELETE FROM workspace_invites
            WHERE issuer=$1 AND (id::text=$2 OR email=lower($2)) AND ($3 OR role='member') RETURNING id`,
          [issuer, args.invitation, owner]);
          if (!removed.rowCount) refuse("Invitation not found or not permitted.");
          target = removed.rows[0].id;
        } else if (action === "app_access_set") {
          target = resolveApp(args.app);
          const change = await listChange(args, "users", resolveUser);
          if (change.replace) await db.query("DELETE FROM app_grants WHERE issuer=$1 AND app_id=$2", [issuer, target]);
          await db.query("DELETE FROM app_grants WHERE issuer=$1 AND app_id=$2 AND subject=ANY($3)",
            [issuer, target, change.remove]);
          await db.query("INSERT INTO app_grants SELECT $2,$1,unnest($3::text[]) ON CONFLICT DO NOTHING",
            [issuer, target, change.add]);
        } else if (action === "deactivate" || action === "reactivate" || action === "remove" || action === "role") {
          target = await resolveUser(args.user);
          if (target === subject) refuse("Cannot manage your own membership.");
          const locked = await db.query("SELECT enabled FROM members WHERE issuer=$1 AND subject=$2 FOR UPDATE", [issuer, target]);
          if (!locked.rowCount) refuse("Unknown workspace member.");
          const roles = (await db.query(`SELECT group_name FROM group_members
            WHERE issuer=$1 AND subject=$2 AND group_name IN ('workspace-admin','workspace-owner') FOR UPDATE`, [issuer, target])).rows;
          if ((roles.length && !owner) || (action === "deactivate" &&
              roles.some(({ group_name }) => group_name === "workspace-owner"))) refuse("Privileged membership cannot be changed here.");
          if (action === "role") {
            if (!owner || !locked.rows[0].enabled || !["owner","admin","member"].includes(args.role)) {
              refuse("Only an owner can change an active member's role.");
            }
            await db.query(`DELETE FROM group_members WHERE issuer=$1 AND subject=$2
              AND group_name IN ('workspace-admin','workspace-owner')`, [issuer,target]);
            if (args.role !== "member") await db.query("INSERT INTO group_members VALUES ($1,$2,$3)",
              [issuer,target,"workspace-" + args.role]);
            await db.query("SELECT purge_workspace_member_credentials($1,$2)", [issuer,target]);
          } else if (action === "remove" && args.confirm === true) {
            await db.query("DELETE FROM members WHERE issuer=$1 AND subject=$2", [issuer, target]);
          } else if (action === "deactivate" || action === "reactivate") {
            await db.query("UPDATE members SET enabled=$3 WHERE issuer=$1 AND subject=$2", [issuer, target, action === "reactivate"]);
          } else refuse("Member removal requires confirmation.");
        } else if (action === "group_create" || action === "group_set") {
          const old = action === "group_set" ? await groupFor(db, issuer, args.group) : null;
          if (old?.managedExternally) refuse("Operator-managed groups cannot be changed here.");
          const name = (args.name ?? old?.name)?.trim();
          if (!name || name.startsWith("grp_") || /[\p{Cc}\p{Cf}]/u.test(name)) refuse("Invalid group name.");
          const occupied = await db.query(`SELECT 1 FROM group_members WHERE lower(group_name)=lower($1)
            UNION SELECT 1 FROM group_grants WHERE lower(group_name)=lower($1)
            UNION SELECT 1 FROM workspace_groups WHERE issuer=$2 AND lower(name)=lower($1) AND id<>$3`,
          [name, issuer, old?.id ?? ""]);
          if (occupied.rowCount || ["workspace-admin", "workspace-owner", "openseo-admin"].includes(name.toLowerCase())) refuse("Group name is already in use.");
          target = old?.id ?? "grp_" + randomUUID();
          await db.query(`INSERT INTO workspace_groups VALUES ($1,$2,$3,$4)
            ON CONFLICT (id) DO UPDATE SET name=excluded.name,description=excluded.description`,
          [target, issuer, name, args.description ?? old?.description ?? ""]);
        } else {
          const group = await groupFor(db, issuer, args.group);
          if (group.managedExternally) refuse("Operator-managed groups cannot be changed here.");
          target = group.id;
          if (action === "group_delete") {
            await db.query("DELETE FROM group_members WHERE issuer=$1 AND group_name=$2", [issuer, target]);
            await db.query("DELETE FROM group_grants WHERE group_name=$1", [target]);
            await db.query("DELETE FROM workspace_groups WHERE issuer=$1 AND id=$2", [issuer, target]);
          } else if (action === "group_members_set") {
            const change = await listChange(args, "users", resolveUser);
            if (change.replace) await db.query("DELETE FROM group_members WHERE issuer=$1 AND group_name=$2", [issuer, target]);
            await db.query("DELETE FROM group_members WHERE issuer=$1 AND group_name=$2 AND subject=ANY($3)", [issuer,target,change.remove]);
            await db.query("INSERT INTO group_members SELECT $1,unnest($3::text[]),$2 ON CONFLICT DO NOTHING", [issuer,target,change.add]);
          } else if (action === "group_apps_set") {
            const change = await listChange(args, "apps", resolveApp);
            if (change.replace) await db.query("DELETE FROM group_grants WHERE group_name=$1", [target]);
            await db.query("DELETE FROM group_grants WHERE group_name=$1 AND app_id=ANY($2)", [target,change.remove]);
            await db.query("INSERT INTO group_grants SELECT unnest($2::text[]),$1 ON CONFLICT DO NOTHING", [target,change.add]);
          } else refuse("Unknown workspace change.");
        }
        await auditWrite(db, member, "workspace." + action, target);
        await db.query("COMMIT");
        return result ?? { changed: true, id: target };
      } catch (error) {
        await db.query("ROLLBACK");
        throw error;
      } finally { db.release(); }
    },
  };
}
