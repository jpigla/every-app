import { WORKSPACE_LOCK } from "./workspace-policy.mjs";
import { createHash, randomBytes, randomUUID } from "node:crypto";

const digest = (value) => createHash("sha256").update(value).digest("hex");
export const inviteCode = /^[A-Za-z0-9_-]{43}$/;
export const inviteEmail = (value) => typeof value === "string" && value.length <= 254 &&
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(value);

export async function makeInvite(db, { issuer, subject }, email, role) {
  if (!inviteEmail(email) || !["member", "admin"].includes(role)) return null;
  const normalized = email.toLowerCase();
  await db.query("DELETE FROM workspace_invites WHERE issuer=$1 AND email=$2 AND expires_at<=now()", [issuer,normalized]);
  const result = await db.query(`INSERT INTO workspace_invites (id,issuer,email,role,invited_by)
    SELECT $1,$2,$3,$4,$5 WHERE NOT EXISTS (
      SELECT 1 FROM members WHERE issuer=$2 AND lower(verified_email)=$3
    ) AND (SELECT count(*) FROM workspace_invites WHERE issuer=$2 AND expires_at>now())<100
    ON CONFLICT (issuer,email) DO NOTHING RETURNING id,email,role,expires_at AS "expiresAt"`,
  [randomUUID(), issuer, normalized, role, subject]);
  return result.rows[0] ?? null;
}

export function inviteStore(pool) {
  return {
    async list(issuer) {
      return (await pool.query(`SELECT id,email,role,expires_at AS "expiresAt" FROM workspace_invites
        WHERE issuer=$1 ORDER BY (expires_at>now()) DESC,expires_at,id LIMIT 100`, [issuer])).rows;
    },
    async reserveMail(issuer, recipientKey) {
      const db = await pool.connect();
      try {
        await db.query("BEGIN");
        await db.query("SELECT pg_advisory_xact_lock($1)", [WORKSPACE_LOCK]);
        // The native self-hosted invitation budget is per recipient and
        // per gateway. Retain the same failure-inclusive UTC-day limits.
        const { rowCount } = await db.query(`WITH today AS (SELECT (now() AT TIME ZONE 'UTC')::date AS day)
          INSERT INTO workspace_invitation_mail_attempts (issuer,day,recipient_key)
          SELECT $1,day,$2 FROM today WHERE (SELECT count(*) FROM workspace_invitation_mail_attempts a
            WHERE a.issuer=$1 AND a.day=today.day) < 2000
          AND (SELECT count(*) FROM workspace_invitation_mail_attempts a
            WHERE a.issuer=$1 AND a.day=today.day AND a.recipient_key=$2) < 5`, [issuer,recipientKey]);
        await db.query("COMMIT");
        return rowCount === 1;
      } catch (error) {
        await db.query("ROLLBACK");
        throw error;
      } finally { db.release(); }
    },
    async rotateCode({ issuer, subject }, id) {
      // Called only by the authenticated browser. Rotation invalidates any
      // earlier handoff, including an OIDC flow that hasn't finished yet.
      const code = randomBytes(32).toString("base64url");
      const result = await pool.query(`UPDATE workspace_invites i SET code_hash=$4
        FROM members m JOIN group_members g USING(issuer,subject)
        WHERE i.issuer=$1 AND i.id::text=$3 AND i.expires_at>now() AND
        (m.issuer,m.subject)=($1,$2) AND m.enabled
        AND (g.group_name='workspace-owner' OR (g.group_name='workspace-admin' AND i.role='member'))
        RETURNING i.id`, [issuer, subject, id, digest(code)]);
      return result.rowCount ? code : null;
    },
    async claim({ issuer, subject, email }, invitationHash, sessionHash, host) {
      if (!inviteEmail(email)) return false;
      const db = await pool.connect();
      try {
        await db.query("BEGIN");
        await db.query("SELECT pg_advisory_xact_lock($1)", [WORKSPACE_LOCK]);
        const invitation = (await db.query(`SELECT id,role FROM workspace_invites
          WHERE issuer=$1 AND email=$2 AND code_hash=$3 AND expires_at>now() AND EXISTS (
            SELECT 1 FROM members m JOIN group_members g USING(issuer,subject)
            WHERE m.issuer=$1 AND m.subject=workspace_invites.invited_by AND m.enabled
            AND (g.group_name='workspace-owner' OR (g.group_name='workspace-admin' AND workspace_invites.role='member'))
          ) FOR UPDATE`,
        [issuer, email.toLowerCase(), invitationHash])).rows[0];
        let created = false;
        if (invitation) {
          const member = await db.query(`INSERT INTO members (issuer,subject,verified_email)
            SELECT $1,$2,$3 WHERE NOT EXISTS (
              SELECT 1 FROM members WHERE issuer=$1 AND lower(verified_email)=lower($3)
            ) ON CONFLICT DO NOTHING`, [issuer, subject, email]);
          if (member.rowCount) {
            if (invitation.role === "admin") await db.query("INSERT INTO group_members VALUES ($1,$2,'workspace-admin')", [issuer, subject]);
            await db.query("INSERT INTO sessions (token_hash,issuer,subject,email,host) VALUES ($1,$2,$3,$4,$5)",
              [sessionHash, issuer, subject, email, host]);
            await db.query("DELETE FROM workspace_invites WHERE id=$1", [invitation.id]);
            await db.query("INSERT INTO workspace_admin_audit (issuer,actor,event_type,target) VALUES ($1,$2,'workspace.invite_accepted',$3)",
              [issuer, subject, invitation.id]);
            created = true;
          }
        }
        await db.query("COMMIT");
        return created;
      } catch (error) {
        await db.query("ROLLBACK");
        throw error;
      } finally { db.release(); }
    },
  };
}

const PAGE = "/_ard/invite";
export const INVITE_PATH = PAGE;
const headers = {
  "content-type": "text/html; charset=utf-8", "cache-control": "no-store",
  "referrer-policy": "same-origin", "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};
async function form(request) {
  if (request.headers.get("content-type")?.split(";")[0] !== "application/x-www-form-urlencoded" || !request.body) return null;
  const reader = request.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
      length += value.byteLength;
      if (length > 512) { void reader.cancel().catch(() => {}); return null; }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
}

export async function invitePage(request, { provider, member, db, oidcIssuer }) {
  const url = new URL(request.url);
  // Chromium applies form-action to redirects of a submitted form. Permit
  // only our configured authentik origin in addition to this page's origin.
  const allowedOrigin = new URL(oidcIssuer).origin;
  const page = (html) => new Response("<!doctype html><meta charset=utf-8>" + html, {
    headers: { ...headers, "content-security-policy": headers["content-security-policy"]
      .replace("form-action 'self';", "form-action 'self' " + allowedOrigin + ";") },
  });
  if (url.search) return new Response(null, { status: 400, headers });
  if (request.method === "GET") {
    const management = member && await db.isWorkspaceAdmin(member)
      ? '<h2>Einladung übergeben</h2><form method="post"><label>Einladungs-ID <input name="id" required></label> <button>Code erzeugen</button></form>'
      : "";
    return page('<h1>Einladung annehmen</h1><form method="post"><label>Code <input name="code" autocomplete="off" required></label> <button>Anmelden</button></form>' + management);
  }
  if (request.method !== "POST") return new Response(null, { status: 405, headers });
  const input = await form(request);
  if (input?.size !== 1) return new Response(null, { status: 400, headers });
  if (input.has("id")) {
    if (!member) return new Response(null, { status: 403, headers });
    const code = await db.invites.rotateCode(member, input.get("id"));
    return code ? page("<h1>Einmalcode zur privaten Übergabe</h1><pre>" + code + "</pre>") : new Response(null, { status: 404, headers });
  }
  const code = input.get("code");
  if (!inviteCode.test(code ?? "")) return new Response(null, { status: 400, headers });
  const login = await provider.login(url.origin, "/", digest(code));
  const destination = login.headers.get("location");
  if (!destination || new URL(destination).origin !== allowedOrigin) return new Response(null, { status: 503, headers });
  return login;
}
