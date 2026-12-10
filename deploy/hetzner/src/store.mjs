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

export function store(pool) {
  return {
    async health() {
      await pool.query("SELECT 1 FROM portal_migrations LIMIT 1");
    },
    async prune() {
      await pool.query("DELETE FROM openseo_mcp_tokens WHERE expires_at <= now()");
      await pool.query("DELETE FROM openseo_google_attempts WHERE expires_at <= now()");
      await pool.query("DELETE FROM login_attempts WHERE expires_at <= now()");
      await pool.query("DELETE FROM sessions WHERE expires_at <= now()");
      await pool.query("DELETE FROM personal_tokens WHERE expires_at <= now()");
      await pool.query("DELETE FROM ai_request_quota WHERE utc_day < (now() AT TIME ZONE 'UTC')::date - 30");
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
    async beginLogin(state, browser, host, verifier, nonce, returnTo) {
      await pool.query(`INSERT INTO login_attempts
        (state_hash, browser_hash, host, verifier, nonce, return_to)
        VALUES ($1, $2, $3, $4, $5, $6)`, [hash(state), hash(browser), host, verifier, nonce, returnTo]);
    },
    async consumeLogin(state, browser, host) {
      return (await pool.query(`DELETE FROM login_attempts
        WHERE state_hash=$1 AND browser_hash=$2 AND host=$3 AND expires_at > now()
        RETURNING verifier, nonce, return_to`, [hash(state), hash(browser), host])).rows[0];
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
    async isWorkspaceAdmin({ issuer, subject }) {
      return (await pool.query(`SELECT EXISTS (SELECT 1 FROM members m JOIN group_members g USING (issuer,subject)
        WHERE m.issuer=$1 AND m.subject=$2 AND m.enabled AND g.group_name='workspace-admin') AS allowed`,
      [issuer, subject])).rows[0].allowed;
    },
    async workspaceCounts(issuer) {
      return (await pool.query(`SELECT
        (SELECT count(*)::int FROM members WHERE issuer=$1) AS members,
        (SELECT count(*)::int FROM (
          SELECT group_name FROM group_members WHERE issuer=$1 UNION SELECT group_name FROM group_grants
        ) groups) AS groups`, [issuer])).rows[0];
    },
    async workspaceMembers(issuer) {
      return (await pool.query(`SELECT m.subject AS id, m.verified_email AS email, NOT m.enabled AS deactivated,
        CASE WHEN g.subject IS NOT NULL THEN 'admin' ELSE 'member' END AS role
        FROM members m LEFT JOIN group_members g ON g.issuer=m.issuer AND g.subject=m.subject AND g.group_name='workspace-admin'
        WHERE m.issuer=$1 ORDER BY m.subject LIMIT 250`, [issuer])).rows;
    },
    async workspaceGroups(issuer) {
      return (await pool.query(`SELECT name, name AS id,
        (SELECT count(*)::int FROM group_members WHERE issuer=$1 AND group_name=name) AS members,
        (SELECT count(*)::int FROM group_grants WHERE group_name=name) AS apps
        FROM (SELECT group_name AS name FROM group_members WHERE issuer=$1
          UNION SELECT group_name AS name FROM group_grants) groups ORDER BY name LIMIT 250`, [issuer])).rows;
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
