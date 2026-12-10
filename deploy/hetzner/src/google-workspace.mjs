import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

export const GOOGLE_CONNECT = "/connect/google-workspace";
export const GOOGLE_ACCOUNTS = "/connections/accounts";
const callback = GOOGLE_CONNECT + "/callback";
const scopes = [
  "https://www.googleapis.com/auth/webmasters.readonly",
  "https://www.googleapis.com/auth/analytics.readonly",
];
const tokenEndpoint = "https://oauth2.googleapis.com/token";
const userInfoEndpoint = "https://openidconnect.googleapis.com/v1/userinfo";
const digest = (value) => createHash("sha256").update(value).digest("base64url");
const nonce = () => randomBytes(32).toString("base64url");
const htmlEscape = (value) => value.replace(/[&<>"']/g, (char) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);

function message(text, status) {
  return new Response(text, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
}

function page(form) {
  return new Response('<!doctype html><html lang="de"><meta charset="utf-8"><title>Google-Verbindung</title>' + form, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "referrer-policy": "same-origin", "cache-control": "no-store",
      "content-security-policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    },
  });
}

function protect(key) {
  const bytes = Buffer.from(key, "hex");
  const aad = (member) => Buffer.from(JSON.stringify(["openseo-google/v1", member.issuer, member.subject]));
  return {
    seal(member, data) {
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", bytes, iv);
      cipher.setAAD(aad(member));
      const body = Buffer.concat([cipher.update(JSON.stringify(data)), cipher.final()]);
      return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64url");
    },
    open(member, sealed) {
      const bytesIn = Buffer.from(sealed, "base64url");
      const cipher = createDecipheriv("aes-256-gcm", bytes, bytesIn.subarray(0, 12));
      cipher.setAAD(aad(member));
      cipher.setAuthTag(bytesIn.subarray(12, 28));
      return JSON.parse(Buffer.concat([cipher.update(bytesIn.subarray(28)), cipher.final()]).toString("utf8"));
    },
  };
}

export function googleStore(pool) {
  return {
    async begin(state, session, member, verifier, returnTo) {
      await pool.query(`WITH locked AS (
        SELECT issuer,subject FROM members WHERE issuer=$3 AND subject=$4 AND enabled FOR UPDATE
      ) INSERT INTO openseo_google_attempts
        (state_hash, session_hash, issuer, subject, verifier, return_to)
        SELECT $1,$2,issuer,subject,$5,$6 FROM locked`,
      [digest(state), digest(session), member.issuer, member.subject, verifier, returnTo]);
    },
    async consume(state, session, member) {
      return (await pool.query(`UPDATE openseo_google_attempts SET consumed_at=now()
        WHERE state_hash=$1 AND session_hash=$2 AND issuer=$3 AND subject=$4 AND expires_at>now()
          AND consumed_at IS NULL
        RETURNING verifier, return_to`, [digest(state), digest(session), member.issuer, member.subject])).rows[0];
    },
    async disconnect(member) {
      // Serialize with the final callback write. Use separate statements so
      // the deletes see rows inserted by a transaction the member lock waited on.
      const connection = await pool.connect();
      try {
        await connection.query("BEGIN");
        const args = [member.issuer, member.subject];
        await connection.query("SELECT 1 FROM members WHERE issuer=$1 AND subject=$2 FOR UPDATE", args);
        await connection.query("DELETE FROM openseo_google_attempts WHERE issuer=$1 AND subject=$2", args);
        await connection.query("DELETE FROM openseo_google_grants WHERE issuer=$1 AND subject=$2", args);
        await connection.query("COMMIT");
      } catch (error) {
        await connection.query("ROLLBACK");
        throw error;
      } finally { connection.release(); }
    },
    async get(member) {
      return (await pool.query("SELECT sealed FROM openseo_google_grants WHERE issuer=$1 AND subject=$2",
        [member.issuer, member.subject])).rows[0]?.sealed;
    },
    async change(member, update, requiredAttempt) {
      const connection = await pool.connect();
      try {
        await connection.query("BEGIN");
        const args = [member.issuer, member.subject];
        // Serialize refresh, reconnect and disconnect for this member. A
        // provider may rotate its refresh token, so CAS after exchange is not enough.
        await connection.query("SELECT 1 FROM members WHERE issuer=$1 AND subject=$2 FOR UPDATE", args);
        if (requiredAttempt) {
          const attempt = await connection.query(`DELETE FROM openseo_google_attempts
            WHERE issuer=$1 AND subject=$2 AND state_hash=$3 AND consumed_at IS NOT NULL AND expires_at>now()`,
          [...args, digest(requiredAttempt)]);
          if (attempt.rowCount !== 1) {
            await connection.query("ROLLBACK");
            return null;
          }
        }
        const row = (await connection.query("SELECT sealed FROM openseo_google_grants WHERE issuer=$1 AND subject=$2", args)).rows[0];
        const { sealed, value } = await update(row?.sealed);
        if (typeof sealed === "string") {
          await connection.query(`INSERT INTO openseo_google_grants (issuer,subject,sealed) VALUES ($1,$2,$3)
            ON CONFLICT (issuer, subject) DO UPDATE SET sealed=excluded.sealed`, [...args, sealed]);
        } else if (sealed === null) {
          await connection.query("DELETE FROM openseo_google_grants WHERE issuer=$1 AND subject=$2", args);
        }
        await connection.query("COMMIT");
        return value;
      } catch (error) {
        await connection.query("ROLLBACK");
        throw error;
      } finally { connection.release(); }
    },
  };
}

export function createGoogleWorkspace({ values, portalOrigin, appOrigin, store, fetchGoogle = fetch }) {
  if (!values?.GOOGLE_WORKSPACE_CLIENT_ID || !store) return null;
  const crypto = protect(values.GOOGLE_OAUTH_STORAGE_KEY);
  const redirectUri = portalOrigin + callback;
  const safeReturn = (raw) => {
    try {
      const url = new URL(raw);
      if (url.origin === appOrigin && !url.username && !url.password) return url.href;
    } catch { /* use the app root */ }
    return appOrigin + "/";
  };
  async function exchange(params) {
    const response = await fetchGoogle(tokenEndpoint, {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(6000),
      body: new URLSearchParams({
        ...params, client_id: values.GOOGLE_WORKSPACE_CLIENT_ID,
        client_secret: values.GOOGLE_WORKSPACE_CLIENT_SECRET,
      }),
    });
    const data = await response.json();
    if (!response.ok) return { invalid: data?.error === "invalid_grant" };
    if (typeof data.access_token !== "string" || !data.access_token ||
        !Number.isFinite(data.expires_in) || data.expires_in <= 0 ||
        data.token_type?.toLowerCase() !== "bearer") return {};
    return { data };
  }
  function approvedScopes(value) {
  if (typeof value !== "string") return false;
  const allowed = new Set([...scopes, "openid", "email", "https://www.googleapis.com/auth/userinfo.email"]);
  const actual = value.split(/\s+/).filter(Boolean);
  return scopes.every((scope) => actual.includes(scope)) && actual.every((scope) => allowed.has(scope));
}

function record(data, previous = {}) {
    return {
      ...previous,
      refresh: data.refresh_token || previous.refresh,
      access: data.access_token,
      expires: Date.now() + Math.min(data.expires_in, 3600) * 1000,
    };
  }
  return {
    async status(member) {
      const sealed = member && await store.get(member);
      const grant = sealed && crypto.open(member, sealed);
      return Response.json({
        requested: true, configured: true, ready: Boolean(grant?.refresh), scopes,
        connectPath: GOOGLE_CONNECT,
        connection: grant ? { label: grant.label, scopes, ready: Boolean(grant.refresh) } : null,
      });
    },
    async access(member) {
      // Re-read under lock when refresh is necessary; cached tokens remain encrypted at rest.
      const sealed = await store.get(member);
      const prior = sealed && crypto.open(member, sealed);
      if (!prior?.refresh) return null;
      if (prior.expires > Date.now() + 60_000) return prior.access;
      return store.change(member, async (current) => {
        if (!current) return { value: null };
        const grant = crypto.open(member, current);
        if (!grant.refresh) return { value: null };
        if (grant.expires > Date.now() + 60_000) return { value: grant.access };
        const { data, invalid } = await exchange({ grant_type: "refresh_token", refresh_token: grant.refresh });
        if (invalid) {
          return { sealed: crypto.seal(member, { subject: grant.subject, label: grant.label }), value: null };
        }
        if (!data) throw new Error("Google token refresh failed");
        if (data.scope !== undefined && !approvedScopes(data.scope)) {
          return { sealed: crypto.seal(member, { subject: grant.subject, label: grant.label }), value: null };
        }
        return { sealed: crypto.seal(member, record(data, grant)), value: data.access_token };
      });
    },
    async invalidateAccess(member, access) {
      return store.change(member, async (current) => {
        if (!current) return {};
        const grant = crypto.open(member, current);
        return grant.access === access ? { sealed: crypto.seal(member, { ...grant, expires: 0 }) } : {};
      });
    },
    async browser(request, member, session) {
      const url = new URL(request.url);
      if (url.pathname === GOOGLE_ACCOUNTS) {
        if (request.method === "GET") return page(
          '<h1>Google-Verbindung für OpenSEO</h1><form method="post"><button>Verbindung hier entfernen</button></form>' +
          '<p>Die separate Freigabe bei Google entfernen Sie unter <a href="https://myaccount.google.com/connections">Google-Kontoverbindungen</a>.</p>',
        );
        if (request.method !== "POST") return message("Methode nicht erlaubt.", 405);
        await store.disconnect(member);
        return Response.redirect(appOrigin + "/", 303);
      }
      if (url.pathname === GOOGLE_CONNECT) {
        if (url.searchParams.get("app") !== "openseo") return message("App nicht erlaubt.", 400);
        const returnTo = safeReturn(url.searchParams.get("return"));
        if (request.method === "GET") {
          const action = GOOGLE_CONNECT + "?" + new URLSearchParams({ app: "openseo", return: returnTo });
          return page(`<h1>Google für OpenSEO verbinden</h1><p>OpenSEO erhält Lesezugriff auf Search Console und Analytics.</p><form method="post" action="${htmlEscape(action)}"><button>Mit Google verbinden</button></form>`);
        }
        if (request.method !== "POST") return message("Methode nicht erlaubt.", 405);
        const state = nonce(), verifier = nonce();
        await store.begin(state, session, member, verifier, returnTo);
        const target = new URL("https://accounts.google.com/o/oauth2/v2/auth");
        target.search = new URLSearchParams({
          client_id: values.GOOGLE_WORKSPACE_CLIENT_ID, redirect_uri: redirectUri,
          response_type: "code", access_type: "offline", prompt: "consent",
          scope: ["openid", "email", ...scopes].join(" "), state,
          code_challenge_method: "S256", code_challenge: digest(verifier),
        });
        return Response.redirect(target, 303);
      }
      if (url.pathname !== callback || request.method !== "GET") return message("Nicht gefunden.", 404);
      const state = url.searchParams.get("state");
      if (!state || !/^[\w-]{43}$/.test(state) || url.searchParams.getAll("state").length !== 1) {
        return message("Ungültiger Google-Rücksprung.", 400);
      }
      const attempt = await store.consume(state, session, member);
      if (!attempt) return message("Verbindung abgelaufen. Bitte erneut starten.", 400);
      const code = url.searchParams.get("code");
      if (url.searchParams.has("error") || !code || code.length > 4096 ||
          url.searchParams.getAll("code").length !== 1) return message("Google-Verbindung nicht bestätigt.", 400);
      const { data } = await exchange({
        grant_type: "authorization_code", code, code_verifier: attempt.verifier, redirect_uri: redirectUri,
      });
      if (!data?.refresh_token || !approvedScopes(data.scope)) {
        return message("Google hat nicht alle benötigten Leseberechtigungen erteilt.", 403);
      }
      const profile = await fetchGoogle(userInfoEndpoint, {
        headers: { authorization: `Bearer ${data.access_token}` },
        redirect: "error", signal: AbortSignal.timeout(6000),
      });
      if (!profile.ok) return message("Google-Konto konnte nicht bestätigt werden.", 502);
      const { sub, email, email_verified } = await profile.json();
      if (typeof sub !== "string" || !sub || typeof email !== "string" || email_verified !== true) {
        return message("Google-Konto konnte nicht bestätigt werden.", 403);
      }
      const saved = await store.change(member, async (prior) => {
        if (prior && crypto.open(member, prior).subject !== sub) return { value: false };
        return { sealed: crypto.seal(member, record(data, { subject: sub, label: email })), value: true };
      }, state);
      if (saved === null) return message("Verbindung wurde zwischenzeitlich entfernt oder ist abgelaufen.", 409);
      if (!saved) return message("Vor einem Kontowechsel die bisherige Verbindung entfernen.", 409);
      return Response.redirect(safeReturn(attempt.return_to), 303);
    },
  };
}
