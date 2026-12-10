import { usageStore } from "./provider-budget.mjs";
import { inviteStore } from "./workspace-invites.mjs";
import { workspaceAdminStore } from "./workspace-admin-store.mjs";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";

export const hash = (value) => createHash("sha256").update(value).digest("hex");

export async function migrate(pool, directory) {
  const connection = await pool.connect();
  try {
    await connection.query("BEGIN");
    await connection.query("SELECT pg_advisory_xact_lock(704289330541)");
    await connection.query(`CREATE TABLE IF NOT EXISTS portal_migrations (
      name text PRIMARY KEY, checksum text NOT NULL
    )`);
    const applied = new Map((await connection.query(
      "SELECT name, checksum FROM portal_migrations",
    )).rows.map(({ name, checksum }) => [name, checksum]));
    for (const name of (await readdir(directory)).filter((file) => /^\d+_.*\.sql$/.test(file)).sort()) {
      const sql = await readFile(new URL(name, directory), "utf8");
      const checksum = hash(sql);
      if (applied.has(name)) {
        if (applied.get(name) !== checksum) throw new Error("Migration checksum changed");
        continue;
      }
      await connection.query(sql);
      await connection.query("INSERT INTO portal_migrations VALUES ($1, $2)", [name, checksum]);
    }
    await connection.query("COMMIT");
  } catch (error) {
    await connection.query("ROLLBACK");
    throw error;
  } finally {
    connection.release();
  }
}

const workspaceGroupRows = `SELECT id, name, description FROM workspace_groups WHERE issuer=$1
        UNION
        SELECT group_name,group_name,'' FROM (
          SELECT group_name FROM group_members WHERE issuer=$1
          UNION SELECT group_name FROM group_grants WHERE left(group_name,4)<>'grp_'
        ) legacy WHERE left(group_name,4)<>'grp_'`;

export function store(pool) {
  return {
    admin: workspaceAdminStore(pool),
    invites: inviteStore(pool),
    usage: usageStore(pool),
    async health() {
      await pool.query("SELECT 1 FROM portal_migrations LIMIT 1");
    },
    async prune() {
      await pool.query("DELETE FROM workspace_invitation_mail_attempts WHERE day < (now() AT TIME ZONE 'UTC')::date - 7");
      await pool.query("DELETE FROM workspace_provider_inflight WHERE month < to_char((now() AT TIME ZONE 'UTC') - interval '90 days','YYYY-MM')");
      await pool.query(`DELETE FROM workspace_admin_audit
        WHERE at_ms < extract(epoch FROM now() - interval '90 days') * 1000`);
      await pool.query("DELETE FROM openseo_mcp_tokens WHERE expires_at <= now()");
      await pool.query("DELETE FROM openseo_google_attempts WHERE expires_at <= now()");
      await pool.query("DELETE FROM login_attempts WHERE expires_at <= now()");
      await pool.query("DELETE FROM sessions WHERE expires_at <= now()");
      await pool.query("DELETE FROM personal_tokens WHERE expires_at <= now()");
      await pool.query("DELETE FROM mcp_oauth_codes WHERE expires_at <= now()");
      await pool.query("DELETE FROM mcp_oauth_tokens WHERE expires_at <= now()");
      await pool.query("DELETE FROM ai_request_quota WHERE utc_day < (now() AT TIME ZONE 'UTC')::date - 30");
    },
    async createMcpOauthCode({ issuer, subject, email }, { client, redirect, challenge, scope }, code) {
      const connection = await pool.connect();
      try {
        await connection.query("BEGIN");
        const member = await connection.query("SELECT enabled FROM members WHERE issuer=$1 AND subject=$2 FOR UPDATE", [issuer, subject]);
        let created = false;
        if (member.rows[0]?.enabled) {
          const pending = await connection.query("SELECT count(*)::int AS n FROM mcp_oauth_codes WHERE issuer=$1 AND subject=$2 AND expires_at>now()", [issuer,subject]);
          if (pending.rows[0].n < 20) {
            await connection.query(`INSERT INTO mcp_oauth_codes (digest,issuer,subject,email,client_id,app_id,redirect_uri,challenge,scope)
              VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, [hash(code),issuer,subject,email,client.id,client.app,redirect,challenge,scope]);
            created = true;
          }
        }
        await connection.query("COMMIT");
        return created;
      } catch (error) {
        await connection.query("ROLLBACK");
        throw error;
      } finally { connection.release(); }
    },
    async exchangeMcpOauthCode({ issuer, client, token, id, challenge, redirect, code }) {
      // Lock the member before consuming its code. Deactivation takes the
      // same lock, then purges grants, so re-enabling cannot revive them.
      const connection = await pool.connect();
      try {
        await connection.query("BEGIN");
        const digest = hash(code);
        const binding = await connection.query(`SELECT m.subject FROM mcp_oauth_codes c JOIN members m USING (issuer,subject)
          WHERE c.digest=$1 AND c.issuer=$2 AND m.enabled
          AND c.client_id=$3 AND c.app_id=$4 AND c.challenge=$5 AND c.redirect_uri=$6 AND c.expires_at>now()
          AND (c.scope='mcp:read' OR $7)
          FOR UPDATE OF m`, [digest,issuer,client.id,client.app,challenge,redirect,client.write]);
        let row;
        if (binding.rowCount === 1) {
          const allowed = await connection.query("SELECT count(*)::int AS n FROM mcp_oauth_tokens WHERE issuer=$1 AND subject=$2 AND expires_at>now()",
            [issuer,binding.rows[0].subject]);
          if (allowed.rows[0].n < 50) {
            const used = await connection.query(`DELETE FROM mcp_oauth_codes WHERE digest=$1 AND expires_at>now()
              RETURNING issuer,subject,email,client_id,app_id,scope`, [digest]);
            row = used.rows[0];
            if (row) await connection.query(`INSERT INTO mcp_oauth_tokens (digest,id,issuer,subject,email,client_id,app_id,scope)
              VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [hash(token),id,row.issuer,row.subject,row.email,row.client_id,row.app_id,row.scope]);
          }
        }
        await connection.query("COMMIT");
        return row;
      } catch (error) {
        await connection.query("ROLLBACK");
        throw error;
      } finally { connection.release(); }
    },
    async mcpOauthToken(token, issuer) {
      return (await pool.query(`SELECT t.id,t.issuer,t.subject,t.email,t.client_id,t.app_id,t.scope
        FROM mcp_oauth_tokens t JOIN members m USING (issuer,subject)
        WHERE t.digest=$1 AND t.issuer=$2 AND t.expires_at>now() AND m.enabled`, [hash(token),issuer])).rows[0] ?? null;
    },
    async activeMcpOauthTokenFor(id, issuer, subject, appId) {
      return (await pool.query(`SELECT t.client_id,t.scope FROM mcp_oauth_tokens t JOIN members m USING (issuer,subject)
        WHERE t.id=$1 AND t.issuer=$2 AND t.subject=$3 AND t.app_id=$4 AND t.expires_at>now() AND m.enabled`,
      [id,issuer,subject,appId])).rows[0] ?? null;
    },
    async revokeMcpOauthToken(token, clientId, issuer) {
      await pool.query("DELETE FROM mcp_oauth_tokens WHERE digest=$1 AND client_id=$2 AND issuer=$3", [hash(token),clientId,issuer]);
    },
    async listMcpConnections({issuer, subject}) {
      return (await pool.query(`SELECT id,client_id,app_id,scope,expires_at FROM mcp_oauth_tokens
        WHERE issuer=$1 AND subject=$2 AND expires_at>now() ORDER BY expires_at DESC`, [issuer,subject])).rows;
    },
    async revokeMcpConnection({issuer, subject}, id) {
      return (await pool.query("DELETE FROM mcp_oauth_tokens WHERE issuer=$1 AND subject=$2 AND id=$3", [issuer,subject,id])).rowCount > 0;
    },
    async consumeAiQuota(appId, limit) {
      const { rowCount } = await pool.query(`INSERT INTO ai_request_quota (app_id,utc_day,calls)
        VALUES ($1,(now() AT TIME ZONE 'UTC')::date,1)
        ON CONFLICT (app_id,utc_day) DO UPDATE SET calls=ai_request_quota.calls+1
        WHERE ai_request_quota.calls<$2 RETURNING calls`, [appId, limit]);
      return rowCount === 1;
    },
    async createPat({ issuer, subject, email }, { id, value, label, appId, scope }) {
      // Serialize issuance for this member and exclude concurrent deactivation.
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const member = await client.query("SELECT enabled FROM members WHERE issuer=$1 AND subject=$2 FOR UPDATE", [issuer, subject]);
        let created = false;
        if (member.rows[0]?.enabled) {
          const { rows } = await client.query("SELECT count(*)::int AS n FROM personal_tokens WHERE issuer=$1 AND subject=$2", [issuer, subject]);
          if (rows[0].n < 50) {
            await client.query(`INSERT INTO personal_tokens
              (id, token_hash, issuer, subject, email, label, app_id, scope, expires_at)
              VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '30 days')`, [id, hash(value), issuer, subject, email, label, appId, scope]);
            created = true;
          }
        }
        await client.query("COMMIT");
        return created;
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally { client.release(); }
    },
    async pat(token, issuer) {
      if (!token) return null;
      return (await pool.query(`SELECT t.id,t.subject,t.email,t.issuer,t.app_id,t.scope
        FROM personal_tokens t JOIN members m USING (issuer, subject)
        WHERE t.token_hash=$1 AND t.issuer=$2 AND t.revoked_at IS NULL AND t.expires_at>now() AND m.enabled`,
      [hash(token), issuer])).rows[0] ?? null;
    },
    async activePatFor(id, issuer, subject, appId) {
      const { rows } = await pool.query(`SELECT EXISTS (
        SELECT 1 FROM personal_tokens t JOIN members m USING (issuer,subject)
        WHERE t.id=$1 AND t.issuer=$2 AND t.subject=$3 AND t.app_id=$4
          AND t.revoked_at IS NULL AND t.expires_at>now() AND m.enabled
      ) AS active`, [id, issuer, subject, appId]);
      return rows[0].active;
    },
    async listPats({ issuer, subject }) {
      return (await pool.query(`SELECT id,label,app_id,scope,expires_at,revoked_at FROM personal_tokens
        WHERE issuer=$1 AND subject=$2 ORDER BY expires_at DESC`, [issuer, subject])).rows;
    },
    async revokePat({ issuer, subject }, id) {
      return (await pool.query(`UPDATE personal_tokens SET revoked_at=coalesce(revoked_at,now())
        WHERE issuer=$1 AND subject=$2 AND id=$3`, [issuer, subject, id])).rowCount > 0;
    },
    async beginLogin(state, browser, host, verifier, nonce, returnTo, invitationHash) {
      await pool.query(`INSERT INTO login_attempts
        (state_hash, browser_hash, host, verifier, nonce, return_to, invitation_hash)
        VALUES ($1, $2, $3, $4, $5, $6, $7)`, [hash(state), hash(browser), host, verifier, nonce, returnTo, invitationHash]);
    },
    async consumeLogin(state, browser, host) {
      return (await pool.query(`DELETE FROM login_attempts
        WHERE state_hash=$1 AND browser_hash=$2 AND host=$3 AND expires_at > now()
        RETURNING verifier, nonce, return_to, invitation_hash`, [hash(state), hash(browser), host])).rows[0];
    },
    async openSession(token, issuer, subject, email, host) {
      return (await pool.query(`WITH verified AS (
        UPDATE members SET verified_email=$4 WHERE issuer=$2 AND subject=$3 AND enabled
        RETURNING issuer, subject
      )
        INSERT INTO sessions (token_hash, issuer, subject, email, host)
        SELECT $1, issuer, subject, $4, $5 FROM verified`, [hash(token), issuer, subject, email, host])).rowCount === 1;
    },
    async session(token, host, issuer) {
      if (!token) return null;
      return (await pool.query(`SELECT s.issuer, s.subject, s.email
        FROM sessions s JOIN members m USING (issuer, subject)
        WHERE s.token_hash=$1 AND s.host=$2 AND s.issuer=$3 AND s.expires_at > now() AND m.enabled`,
      [hash(token), host, issuer])).rows[0] ?? null;
    },
    async mayOpen({ issuer, subject }, appId, connection = pool) {
      return (await connection.query(`SELECT EXISTS (
        SELECT 1 FROM members m WHERE m.issuer=$1 AND m.subject=$2 AND m.enabled
        AND (EXISTS (SELECT 1 FROM app_grants a WHERE a.issuer=m.issuer AND a.subject=m.subject AND a.app_id=$3)
        OR EXISTS (SELECT 1 FROM group_members gm JOIN group_grants gg USING (group_name)
                  WHERE gm.issuer=m.issuer AND gm.subject=m.subject AND gg.app_id=$3))
        ) AS allowed`, [issuer, subject, appId])).rows[0].allowed;
    },
    async openseoTransferMembers(issuer) {
      const result = await pool.query(`WITH latest AS (
        SELECT m.subject AS id, lower(m.verified_email) AS email
        FROM members m
        WHERE m.issuer=$1 AND m.verified_email IS NOT NULL AND m.enabled
          AND (EXISTS (SELECT 1 FROM app_grants a WHERE a.issuer=m.issuer AND a.subject=m.subject AND a.app_id='openseo')
            OR EXISTS (SELECT 1 FROM group_members gm JOIN group_grants gg USING (group_name)
                        WHERE gm.issuer=m.issuer AND gm.subject=m.subject AND gg.app_id='openseo'))
      ), counted AS (SELECT id, email, count(*) OVER (PARTITION BY email) AS n FROM latest)
      SELECT id, email, '' AS name, 'member' AS role FROM counted WHERE n = 1`, [issuer]);
      return result.rows;
    },
    async hasGroup({ issuer, subject }, group) {
      return (await pool.query(`SELECT EXISTS (SELECT 1 FROM members m JOIN group_members g USING (issuer,subject)
        WHERE m.issuer=$1 AND m.subject=$2 AND m.enabled AND g.group_name=$3) AS allowed`,
      [issuer, subject, group])).rows[0].allowed;
    },
    async workspaceRole({ issuer, subject }, connection = pool) {
      return (await connection.query(`SELECT CASE
        WHEN bool_or(g.group_name='workspace-owner') THEN 'owner'
        WHEN bool_or(g.group_name='workspace-admin') THEN 'admin'
        ELSE 'member' END AS role
        FROM members m LEFT JOIN group_members g USING (issuer,subject)
        WHERE m.issuer=$1 AND m.subject=$2 AND m.enabled GROUP BY m.subject`, [issuer,subject])).rows[0]?.role;
    },
    async isWorkspaceAdmin(member) {
      return ["owner","admin"].includes(await this.workspaceRole(member));
    },
    async workspaceCounts(issuer) {
      return (await pool.query(`SELECT
        (SELECT count(*)::int FROM members WHERE issuer=$1) AS members,
        (SELECT count(*)::int FROM workspace_invites WHERE issuer=$1 AND expires_at>now()) AS "pendingInvitations",
        (SELECT count(*)::int FROM (${workspaceGroupRows}) groups) AS groups`, [issuer])).rows[0];
    },
    async workspaceMembers(issuer) {
      return (await pool.query(`SELECT m.subject AS id,m.verified_email AS email,NOT m.enabled AS deactivated,
        CASE WHEN bool_or(g.group_name='workspace-owner') THEN 'owner'
          WHEN bool_or(g.group_name='workspace-admin') THEN 'admin' ELSE 'member' END AS role
        FROM members m LEFT JOIN group_members g USING(issuer,subject)
        WHERE m.issuer=$1 GROUP BY m.issuer,m.subject ORDER BY m.subject LIMIT 250`, [issuer])).rows;
    },
    async workspaceGroups(issuer) {
      return (await pool.query(`WITH workspace AS (${workspaceGroupRows}) SELECT id,name,description,
        (SELECT count(*)::int FROM group_members WHERE issuer=$1 AND group_name=id) AS members,
        (SELECT count(*)::int FROM group_grants WHERE group_name=id) AS apps
        FROM workspace ORDER BY name,id LIMIT 250`, [issuer])).rows;
    },
    async isOpenSeoAdmin({ issuer, subject }) {
      return (await pool.query(`SELECT EXISTS (
        SELECT 1 FROM group_members WHERE issuer=$1 AND subject=$2 AND group_name='openseo-admin'
      ) AS allowed`, [issuer, subject])).rows[0].allowed;
    },
    async logout({ issuer, subject }) {
      await pool.query("DELETE FROM sessions WHERE issuer=$1 AND subject=$2", [issuer, subject]);
    },
  };
}
