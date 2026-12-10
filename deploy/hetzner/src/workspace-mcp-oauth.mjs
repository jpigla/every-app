import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { hash } from "./store.mjs";

export const MCP_RESOURCE_METADATA = "/.well-known/oauth-protected-resource/mcp";
const AUTH_METADATA = "/.well-known/oauth-authorization-server";
export const MCP_AUTHORIZE = "/mcp/authorize";
const REGISTER = "/_ard/openseo-mcp/register";
const TOKEN = "/_ard/openseo-mcp/token";
const accessScopes = ["mcp:read", "mcp:write"];
const offlineScope = "offline_access";
const workspaceScope = "mcp:workspace";
const scopes = [...accessScopes, workspaceScope, offlineScope];
const grantTypes = ["authorization_code", "refresh_token"];
const loopback = (url) => url.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(url.hostname);
const encodedSecret = /^[A-Za-z0-9_-]{43}$/;
const verifierFormat = /^[A-Za-z0-9._~-]{43,128}$/;
const secret = (prefix) => prefix + randomBytes(32).toString("base64url");
const noStore = { "cache-control": "no-store", pragma: "no-cache" };
const json = (body, status = 200) => Response.json(body, { status, headers: noStore });
const failure = (error) => json({ error }, 400);
const redirect = (url) => new Response(null, { status: 303, headers: {
  ...noStore, location: url.href, "referrer-policy": "no-referrer",
} });

function parseRedirect(value) {
  if (typeof value !== "string" || value.length > 512) return null;
  try {
    const url = new URL(value);
    return (url.protocol === "https:" || loopback(url)) &&
      !url.username && !url.password && !value.includes("?") && !value.includes("#") && url.href === value ? url : null;
  } catch { return null; }
}

export function parseMcpRedirects(raw = "[]") {
  const values = JSON.parse(raw);
  if (!Array.isArray(values) || values.length > 32 || !values.every(parseRedirect)) {
    throw new Error("Invalid MCP callback list");
  }
  return values;
}

async function body(request, type) {
  if (request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== type) return null;
  const reader = request.body?.getReader();
  if (!reader) return null;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let value = "", size = 0;
  try {
    for (;;) {
      const { done, value: chunk } = await reader.read();
      if (done) return value + decoder.decode();
      size += chunk.length;
      if (size > 4096) {
        void reader.cancel().catch(() => {});
        return null;
      }
      value += decoder.decode(chunk, { stream: true });
    }
  } catch {
    void reader.cancel().catch(() => {});
    return null;
  } finally { reader.releaseLock(); }
}

function singleParams(value) {
  const search = new URLSearchParams(value);
  return new Set(search.keys()).size === search.size ? search : null;
}

async function transaction(pool, fn) {
  const connection = await pool.connect();
  try {
    await connection.query("BEGIN");
    const result = await fn(connection);
    await connection.query("COMMIT");
    return result;
  } catch (error) {
    await connection.query("ROLLBACK");
    throw error;
  } finally { connection.release(); }
}

function consentTag(url, sessionToken, expires, nonce) {
  return createHmac("sha256", sessionToken).update(expires + ":" + nonce + ":" + url.search).digest("base64url");
}

function validConsent(url, sessionToken, value) {
  const match = /^(\d{13})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec(value ?? "");
  if (!match || Number(match[1]) <= Date.now()) return false;
  return timingSafeEqual(Buffer.from(match[3]), Buffer.from(consentTag(url, sessionToken, match[1], match[2])));
}

async function lockMember(connection, issuer, subject) {
  return (await connection.query("SELECT enabled FROM members WHERE issuer=$1 AND subject=$2 FOR UPDATE",
    [issuer, subject])).rows[0]?.enabled;
}

async function insertAccess(connection, grant, token, family) {
  await connection.query(`INSERT INTO openseo_mcp_oauth_grants
    (secret_hash, issuer, subject, email, client_id, scope, family, workspace, expires_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '1 hour')`,
  [hash(token), grant.issuer, grant.subject, grant.email, grant.client_id, grant.scope, family, grant.workspace]);
}

async function insertRefresh(connection, grant, token, family, expiry) {
  await connection.query(`INSERT INTO openseo_mcp_refresh
    (secret_hash, issuer, subject, email, client_id, scope, family, workspace, expires_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,coalesce($9,now()+interval '30 days'))`,
  [hash(token), grant.issuer, grant.subject, grant.email, grant.client_id, grant.scope, family, grant.workspace, expiry]);
}

export function oauthStore(pool) {
  return {
    async beginConsent(member, tag) {
      return transaction(pool, async (connection) => {
        if (!await lockMember(connection, member.issuer, member.subject)) return false;
        const { rows: [limit] } = await connection.query(`SELECT count(*) >= 12 AS reached
          FROM openseo_mcp_pending_consent WHERE issuer=$1 AND subject=$2 AND expires_at>statement_timestamp()`,
        [member.issuer, member.subject]);
        if (limit.reached) return false;
        await connection.query(`INSERT INTO openseo_mcp_pending_consent (secret_hash, issuer, subject)
          VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, [hash(tag), member.issuer, member.subject]);
        return true;
      });
    },
    async completeConsent(member, tag, grant, code) {
      return transaction(pool, async (connection) => {
        if (!await lockMember(connection, member.issuer, member.subject)) return false;
        const pending = await connection.query(`DELETE FROM openseo_mcp_pending_consent
          WHERE secret_hash=$1 AND issuer=$2 AND subject=$3 AND expires_at>statement_timestamp()`,
        [hash(tag), member.issuer, member.subject]);
        if (!pending.rowCount) return false;
        if (grant) {
          await connection.query(`INSERT INTO openseo_mcp_oauth_grants
            (secret_hash, issuer, subject, email, client_id, redirect_uri, challenge, scope, offline, workspace, expires_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now()+interval '2 minutes')`,
          [hash(code), member.issuer, member.subject, member.email, grant.clientId,
            grant.redirectUri, grant.challenge, grant.scope, grant.offline, grant.workspace]);
        }
        return true;
      });
    },
    async redeem(issuer, { code, clientId, redirectUri, challenge }, { access, refresh }, mayConnect) {
      return transaction(pool, async (connection) => {
        const params = [hash(code), issuer, clientId, redirectUri, challenge];
        const match = `secret_hash=$1 AND issuer=$2 AND client_id=$3 AND redirect_uri=$4
          AND challenge=$5 AND expires_at>statement_timestamp()`;
        const { rows: [candidate] } = await connection.query(
          `SELECT subject FROM openseo_mcp_oauth_grants WHERE ${match}`, params);
        if (!candidate || !await lockMember(connection, issuer, candidate.subject)) return null;
        const { rows: [grant] } = await connection.query(
          `DELETE FROM openseo_mcp_oauth_grants WHERE ${match} RETURNING *`, params);
        if (!grant || !await mayConnect(grant, connection)) return null;
        if (grant.offline) {
          const { rows: [limit] } = await connection.query(`SELECT count(*) >= 10 AS reached
            FROM openseo_mcp_refresh WHERE issuer=$1 AND subject=$2 AND NOT used
            AND expires_at>statement_timestamp()`, [grant.issuer, grant.subject]);
          if (limit.reached) return { limitReached: true };
        }
        const family = grant.offline ? randomUUID() : null;
        await insertAccess(connection, grant, access, family);
        if (family) await insertRefresh(connection, grant, refresh, family, null);
        return { ...grant, offline: grant.offline };
      });
    },
    async rotate(issuer, { oldRefresh, clientId, scope }, { access, refresh }, mayConnect) {
      return transaction(pool, async (connection) => {
        const params = [hash(oldRefresh), issuer, clientId];
        const lookup = () => connection.query(`SELECT *, rotate_after <= statement_timestamp() AS ready
          FROM openseo_mcp_refresh WHERE secret_hash=$1 AND issuer=$2 AND client_id=$3
          AND expires_at>statement_timestamp()`, params);
        const { rows: [candidate] } = await lookup();
        if (!candidate || !await lockMember(connection, issuer, candidate.subject)) return null;
        const { rows: [grant] } = await lookup();
        if (!grant) return null;
        if (grant.used || !await mayConnect(grant, connection)) {
          // Retain spent hashes until expiry to detect replay, but revoke the
          // entire unexpired family, including access tokens, on reuse.
          await connection.query("DELETE FROM openseo_mcp_oauth_grants WHERE family=$1", [grant.family]);
          await connection.query("DELETE FROM openseo_mcp_refresh WHERE family=$1", [grant.family]);
          return null;
        }
        if (scope && [...new Set(scope.split(" "))].sort().join(" ") !==
            grantScopes({ ...grant, offline: true }).split(" ").sort().join(" ")) return { invalidScope: true };
        if (!grant.ready) return { tooSoon: true };
        await connection.query("UPDATE openseo_mcp_refresh SET used=true WHERE secret_hash=$1", [params[0]]);
        await connection.query("DELETE FROM openseo_mcp_oauth_grants WHERE family=$1", [grant.family]);
        await insertAccess(connection, grant, access, grant.family);
        await insertRefresh(connection, grant, refresh, grant.family, grant.expires_at);
        return { ...grant, offline: true };
      });
    },
    async find(issuer, token) {
      return (await pool.query(`SELECT issuer, subject, email, scope, client_id, workspace
        FROM openseo_mcp_oauth_grants WHERE issuer=$1 AND secret_hash=$2
          AND challenge IS NULL AND expires_at>now()`, [issuer, hash(token)])).rows[0];
    },
    async revoke({ issuer, subject }) {
      await transaction(pool, async (connection) => {
        await connection.query("SELECT 1 FROM members WHERE issuer=$1 AND subject=$2 FOR UPDATE", [issuer, subject]);
        await connection.query("DELETE FROM openseo_mcp_oauth_grants WHERE issuer=$1 AND subject=$2", [issuer, subject]);
        await connection.query("DELETE FROM openseo_mcp_refresh WHERE issuer=$1 AND subject=$2", [issuer, subject]);
        await connection.query("DELETE FROM openseo_mcp_pending_consent WHERE issuer=$1 AND subject=$2", [issuer, subject]);
      });
    },
    async prune() {
      await pool.query("DELETE FROM openseo_mcp_oauth_grants WHERE expires_at<=now()");
      await pool.query("DELETE FROM openseo_mcp_refresh WHERE expires_at<=now()");
      await pool.query("DELETE FROM openseo_mcp_pending_consent WHERE expires_at<=now()");
    },
  };
}

function grantScopes(grant) {
  return [grant.scope, ...(grant.workspace ? [workspaceScope] : []),
    ...(grant.offline ? [offlineScope] : [])].join(" ");
}

export function createMcpOAuth({ origin, memberIssuer, redirects, store, mayConnect, workspaceEnabled, legacyAuthority }) {
  const resource = origin + "/mcp";
  const issuer = legacyAuthority ? origin + "/mcp-auth" : origin;
  const metadataPath = legacyAuthority ? AUTH_METADATA + "/mcp-auth" : AUTH_METADATA;
  const supportedScopes = workspaceEnabled ? scopes : scopes.filter((scope) => scope !== workspaceScope);
  if (!store || !redirects.length) return null;
  const clientFor = (uri) => "ardclient_" + hash(uri);
  const clients = new Map(redirects.filter((uri) => new URL(uri).origin !== origin)
    .map((uri) => [uri, clientFor(uri)]));
  if (!clients.size) return null;
  const knownClients = new Set(clients.values());
  function clientForRedirect(uri) {
    const url = parseRedirect(uri);
    if (!url) return undefined;
    if (!loopback(url)) return clients.get(uri);
    if (!url.port) return undefined; // A portless entry is a template, never a callback.
    if (clients.has(uri)) return clients.get(uri);
    if (Number(url.port) < 1024) return undefined;
    url.port = "";
    return clients.get(url.href);
  }
  const validClient = (uri, id) => !!id && clientForRedirect(uri) === id;
  const targetIsValid = (params) => !params.has("resource") || params.get("resource") === resource;
  const httpRoutes = async (request, url) => {
    if ([metadataPath, MCP_RESOURCE_METADATA].includes(url.pathname)) {
      if (request.method !== "GET") return new Response(null, { status: 405 });
      return url.pathname === MCP_RESOURCE_METADATA ? json({
        resource, authorization_servers: legacyAuthority ? [issuer, origin] : [issuer], scopes_supported: supportedScopes, bearer_methods_supported: ["header"],
      }) : json({
        issuer, authorization_endpoint: origin + MCP_AUTHORIZE, token_endpoint: origin + TOKEN,
        registration_endpoint: origin + REGISTER, code_challenge_methods_supported: ["S256"],
        grant_types_supported: grantTypes, response_types_supported: ["code"],
        scopes_supported: supportedScopes, token_endpoint_auth_methods_supported: ["none"],
        authorization_response_iss_parameter_supported: true,
      });
    }
    if (![REGISTER, TOKEN].includes(url.pathname)) return null;
    if (request.method !== "POST") return new Response(null, { status: 405 });
    if (request.headers.has("origin") || request.headers.has("cookie")) return failure("invalid_request");
    if (url.pathname === REGISTER) {
      let registration;
      try { registration = JSON.parse(await body(request, "application/json")); } catch {}
      const uris = registration?.redirect_uris;
      const clientId = Array.isArray(uris) && uris.length === 1 && clientForRedirect(uris[0]);
      if (!clientId) return failure("invalid_redirect_uri");
      if ((registration.token_endpoint_auth_method ?? "none") !== "none") return failure("invalid_client_metadata");
      return json({ client_id: clientId, redirect_uris: uris, token_endpoint_auth_method: "none",
        grant_types: grantTypes, response_types: ["code"] }, 201);
    }
    const input = await body(request, "application/x-www-form-urlencoded");
    const params = input === null ? null : singleParams(input);
    if (!params || !targetIsValid(params)) return failure("invalid_request");
    const grantType = params.get("grant_type");
    if (!grantTypes.includes(grantType)) return failure("unsupported_grant_type");
    const clientId = params.get("client_id");
    if (!knownClients.has(clientId)) return failure("invalid_client");
    const access = secret("ardoauth_"), refresh = secret("ardrefresh_");
    let issued;
    if (grantType === "refresh_token") {
      const oldRefresh = params.get("refresh_token");
      if (!/^ardrefresh_[A-Za-z0-9_-]{43}$/.test(oldRefresh ?? "")) return failure("invalid_grant");
      issued = await store.rotate(memberIssuer, { oldRefresh, clientId, scope: params.get("scope") },
        { access, refresh }, mayConnect);
    } else {
      const redirectUri = params.get("redirect_uri");
      if (!validClient(redirectUri, clientId)) return failure("invalid_client");
      const code = params.get("code"), verifier = params.get("code_verifier");
      if (!/^ardcode_[A-Za-z0-9_-]{43}$/.test(code ?? "") || !verifierFormat.test(verifier ?? "")) {
        return failure("invalid_grant");
      }
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      issued = await store.redeem(memberIssuer, { code, clientId, redirectUri, challenge },
        { access, refresh }, mayConnect);
    }
    if (issued?.limitReached) return failure("invalid_grant");
    if (issued?.tooSoon) return Response.json({ error: "temporarily_unavailable" },
      { status: 429, headers: { ...noStore, "retry-after": "30" } });
    if (!issued) return failure("invalid_grant");
    if (issued.invalidScope) return failure("invalid_scope");
    return json({ access_token: access, token_type: "Bearer", expires_in: 3600,
      scope: grantScopes(issued),
      ...(issued.offline ? { refresh_token: refresh } : {}),
    });
  };
  return {
    httpRoutes,
    async authorize(request, url, member, sessionToken) {
      if (!["GET", "POST"].includes(request.method)) return new Response(null, { status: 405 });
      const params = singleParams(url.search);
      if (!params) return failure("invalid_request");
      const redirectUri = params.get("redirect_uri"), clientId = params.get("client_id");
      const state = params.get("state");
      const challenge = params.get("code_challenge");
      const requested = (params.get("scope") || scopes[0]).split(" ");
      const scope = requested.includes(accessScopes[1]) ? accessScopes[1] : accessScopes[0];
      const offline = requested.includes(offlineScope);
      const workspace = workspaceEnabled && requested.includes(workspaceScope);
      if (!validClient(redirectUri, clientId) || !state || state.length > 512 || !targetIsValid(params) ||
          params.get("response_type") !== "code" || params.get("code_challenge_method") !== "S256" ||
          !encodedSecret.test(challenge ?? "")) return failure("invalid_request");
      if (requested.some((item) => !supportedScopes.includes(item))) return failure("invalid_scope");
      if (!await mayConnect({ ...member, workspace })) return new Response(null, { status: 403 });
      if (request.method === "GET") {
        const expires = String(Date.now() + 5 * 60_000);
        const nonce = randomBytes(16).toString("base64url");
        const consent = expires + "." + nonce + "." + consentTag(url, sessionToken, expires, nonce);
        if (!await store.beginConsent(member, consent)) return new Response(null, { status: 429, headers: noStore });
        return new Response(`<!doctype html><meta charset="utf-8"><title>OpenSEO MCP</title>
          <h1>${workspace ? "Externe EveryApp-Workspace-Verbindung" : "Externe OpenSEO-Verbindung"}</h1>
          ${workspace ? "<p>Die Verbindung erreicht alle MCP-fähigen Apps, für die Sie im Workspace jeweils berechtigt sind.</p>" : ""}
          <p>Rücksprung: <code>${redirectUri.replaceAll("&", "&amp;").replaceAll("<", "&lt;")}</code></p>
          <p>${scope === scopes[0] ? "Nur Lese-Tools. Abfragen können Providerkosten auslösen." : "Lese- und Schreib-Tools, auch Änderungen und Löschungen."}</p>
          <form method="post"><input type="hidden" name="consent" value="${consent}">
          ${offline ? '<label><input type="checkbox" name="offline" value="yes">Verbindung bis zu 30 Tage ohne erneute Anmeldung erlauben</label>' : ""}
          <button name="accept" value="yes">Erlauben</button>
          ${scope === scopes[1] ? '<button name="accept" value="read">Nur Lesezugriff erlauben</button>' : ""}
          <button name="accept" value="no">Ablehnen</button></form>`, { headers: {
          ...noStore, "content-type": "text/html; charset=utf-8", "referrer-policy": "strict-origin",
          "content-security-policy": `default-src 'none'; form-action 'self' ${new URL(redirectUri).origin}; frame-ancestors 'none'; base-uri 'none'`,
        } });
      }
      const input = await body(request, "application/x-www-form-urlencoded");
      const form = input === null ? null : singleParams(input);
      if (!form || !["yes", "no", "read"].includes(form.get("accept")) ||
          !validConsent(url, sessionToken, form.get("consent"))) return failure("invalid_request");
      const callback = new URL(redirectUri);
      callback.searchParams.set("state", state);
      callback.searchParams.set("iss", issuer);
      const denied = form.get("accept") === "no";
      const code = denied ? null : secret("ardcode_");
      const grant = denied ? null : {
        clientId, redirectUri, challenge, scope: form.get("accept") === "read" ? scopes[0] : scope,
        offline: offline && form.get("offline") === "yes", workspace,
      };
      if (!await store.completeConsent(member, form.get("consent"), grant, code)) return failure("invalid_request");
      if (denied) callback.searchParams.set("error", "access_denied");
      else callback.searchParams.set("code", code);
      return redirect(callback);
    },
    async authenticate(request) {
      if (request.headers.has("origin") || request.headers.has("cookie")) return null;
      const match = /^Bearer (ardoauth_[A-Za-z0-9_-]{43})$/.exec(request.headers.get("authorization") ?? "");
      const row = match && await store.find(memberIssuer, match[1]);
      return row && knownClients.has(row.client_id) && (!row.workspace || workspaceEnabled) ? row : null;
    },
  };
}
