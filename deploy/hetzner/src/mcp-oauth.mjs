import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { hash } from "./store.mjs";

export const MCP_RESOURCE_METADATA = "/.well-known/oauth-protected-resource/mcp";
const AUTH_METADATA = "/.well-known/oauth-authorization-server";
export const MCP_AUTHORIZE = "/mcp/authorize";
const REGISTER = "/_ard/openseo-mcp/register";
const TOKEN = "/_ard/openseo-mcp/token";
const scopes = ["mcp:read", "mcp:write"];
const encodedSecret = /^[A-Za-z0-9_-]{43}$/;
const verifierFormat = /^[A-Za-z0-9._~-]{43,128}$/;
const secret = (prefix) => prefix + randomBytes(32).toString("base64url");
const noStore = { "cache-control": "no-store", pragma: "no-cache" };
const json = (body, status = 200) => Response.json(body, { status, headers: noStore });
const failure = (error) => json({ error }, 400);
const redirect = (url) => new Response(null, { status: 303, headers: {
  ...noStore, location: url.href, "referrer-policy": "no-referrer",
} });

export function parseMcpRedirects(raw = "[]") {
  const values = JSON.parse(raw);
  if (!Array.isArray(values) || values.length > 32) throw new Error("Invalid MCP callback list");
  return values.map((value) => {
    if (typeof value !== "string" || value.length > 512) throw new Error("Invalid MCP callback");
    const url = new URL(value);
    const loopback = ["127.0.0.1", "[::1]"].includes(url.hostname);
    if ((url.protocol !== "https:" && !(loopback && url.protocol === "http:")) ||
        url.username || url.password || url.search || url.hash || url.href !== value) {
      throw new Error("MCP callbacks must be canonical HTTPS URLs or literal loopback URLs");
    }
    return value;
  });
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

function consentTag(url, sessionToken, expires) {
  return createHmac("sha256", sessionToken).update(expires + ":" + url.search).digest("base64url");
}

function validConsent(url, sessionToken, value) {
  const match = /^(\d{13})\.([A-Za-z0-9_-]{43})$/.exec(value ?? "");
  if (!match || Number(match[1]) <= Date.now()) return false;
  return timingSafeEqual(Buffer.from(match[2]), Buffer.from(consentTag(url, sessionToken, match[1])));
}

export function oauthStore(pool) {
  return {
    async issueCode(member, grant, code) {
      await pool.query(`INSERT INTO openseo_mcp_oauth_grants
        (secret_hash, issuer, subject, email, client_id, redirect_uri, challenge, scope, expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '2 minutes')`,
      [hash(code), member.issuer, member.subject, member.email, grant.clientId,
        grant.redirectUri, grant.challenge, grant.scope]);
    },
    async redeem(issuer, { code, clientId, redirectUri, challenge }, token) {
      return transaction(pool, async (connection) => {
        // Serialize with revocation for this user. The subsequent statement
        // sees a fresh snapshot after taking the member lock.
        const { rowCount } = await connection.query(`SELECT 1 FROM members m
          JOIN openseo_mcp_oauth_grants g USING (issuer, subject)
          WHERE g.secret_hash=$1 AND g.issuer=$2 AND g.expires_at>now() FOR UPDATE OF m`, [hash(code), issuer]);
        if (!rowCount) return null;
        const { rows } = await connection.query(`WITH used AS (
          DELETE FROM openseo_mcp_oauth_grants
          WHERE secret_hash=$1 AND issuer=$2 AND client_id=$3 AND redirect_uri=$4
            AND challenge=$5 AND expires_at>now() RETURNING issuer, subject, email, client_id, scope
          ) INSERT INTO openseo_mcp_oauth_grants
            (secret_hash, issuer, subject, email, client_id, scope, expires_at)
          SELECT $6, issuer, subject, email, client_id, scope, now()+interval '1 hour' FROM used
          RETURNING scope`, [hash(code), issuer, clientId, redirectUri, challenge, hash(token)]);
        return rows[0]?.scope;
      });
    },
    async find(issuer, token) {
      return (await pool.query(`SELECT issuer, subject, email, scope, client_id
        FROM openseo_mcp_oauth_grants WHERE issuer=$1 AND secret_hash=$2
          AND challenge IS NULL AND expires_at>now()`, [issuer, hash(token)])).rows[0];
    },
    async revoke({ issuer, subject }) {
      await transaction(pool, async (connection) => {
        await connection.query("SELECT 1 FROM members WHERE issuer=$1 AND subject=$2 FOR UPDATE", [issuer, subject]);
        await connection.query("DELETE FROM openseo_mcp_oauth_grants WHERE issuer=$1 AND subject=$2", [issuer, subject]);
      });
    },
    async prune() {
      await pool.query("DELETE FROM openseo_mcp_oauth_grants WHERE expires_at<=now()");
    },
  };
}

export function createMcpOAuth({ origin, memberIssuer, redirects, store }) {
  const resource = origin + "/mcp";
  if (!store || !redirects.length) return null;
  const clientFor = (uri) => "ardclient_" + hash(uri);
  const clients = new Map(redirects.filter((uri) => new URL(uri).origin !== origin)
    .map((uri) => [uri, clientFor(uri)]));
  if (!clients.size) return null;
  const validClient = (uri, id) => typeof uri === "string" && clients.has(uri) && clients.get(uri) === id;
  const targetIsValid = (params) => !params.has("resource") || params.get("resource") === resource;
  const httpRoutes = async (request, url) => {
    if ([AUTH_METADATA, MCP_RESOURCE_METADATA].includes(url.pathname)) {
      if (request.method !== "GET") return new Response(null, { status: 405 });
      return url.pathname === MCP_RESOURCE_METADATA ? json({
        resource, authorization_servers: [origin], scopes_supported: scopes, bearer_methods_supported: ["header"],
      }) : json({
        issuer: origin, authorization_endpoint: origin + MCP_AUTHORIZE, token_endpoint: origin + TOKEN,
        registration_endpoint: origin + REGISTER, code_challenge_methods_supported: ["S256"],
        grant_types_supported: ["authorization_code"], response_types_supported: ["code"],
        scopes_supported: scopes, token_endpoint_auth_methods_supported: ["none"],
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
      if (!Array.isArray(uris) || uris.length !== 1 || !clients.has(uris[0])) return failure("invalid_redirect_uri");
      if ((registration.token_endpoint_auth_method ?? "none") !== "none") return failure("invalid_client_metadata");
      return json({ client_id: clientFor(uris[0]), redirect_uris: uris, token_endpoint_auth_method: "none",
        grant_types: ["authorization_code"], response_types: ["code"] }, 201);
    }
    const input = await body(request, "application/x-www-form-urlencoded");
    const params = input === null ? null : singleParams(input);
    if (!params || !targetIsValid(params)) return failure("invalid_request");
    if (params.get("grant_type") !== "authorization_code") return failure("unsupported_grant_type");
    const redirectUri = params.get("redirect_uri"), clientId = params.get("client_id");
    if (!validClient(redirectUri, clientId)) return failure("invalid_client");
    const code = params.get("code"), verifier = params.get("code_verifier");
    if (!code?.startsWith("ardcode_") || !encodedSecret.test(code.slice(8)) || !verifierFormat.test(verifier ?? "")) {
      return failure("invalid_grant");
    }
    const token = secret("ardoauth_");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const scope = await store.redeem(memberIssuer, { code, clientId, redirectUri, challenge }, token);
    return scope ? json({ access_token: token, token_type: "Bearer", expires_in: 3600, scope }) : failure("invalid_grant");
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
      const scope = requested.includes(scopes[1]) ? scopes[1] : scopes[0];
      if (!validClient(redirectUri, clientId) || !state || state.length > 512 || !targetIsValid(params) ||
          params.get("response_type") !== "code" || params.get("code_challenge_method") !== "S256" ||
          !encodedSecret.test(challenge ?? "")) return failure("invalid_request");
      if (requested.some((item) => !scopes.includes(item))) return failure("invalid_scope");
      if (request.method === "GET") {
        const expires = String(Date.now() + 5 * 60_000);
        const consent = expires + "." + consentTag(url, sessionToken, expires);
        return new Response(`<!doctype html><meta charset="utf-8"><title>OpenSEO MCP</title>
          <h1>Externe OpenSEO-Verbindung</h1>
          <p>Rücksprung: <code>${redirectUri.replaceAll("&", "&amp;").replaceAll("<", "&lt;")}</code></p>
          <p>${scope === scopes[0] ? "Nur Lese-Tools. Abfragen können Providerkosten auslösen." : "Lese- und Schreib-Tools, auch Änderungen und Löschungen."}</p>
          <form method="post"><input type="hidden" name="consent" value="${consent}"><button name="accept" value="yes">Erlauben</button>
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
      callback.searchParams.set("iss", origin);
      if (form.get("accept") === "no") {
        callback.searchParams.set("error", "access_denied");
      } else {
        const code = secret("ardcode_");
        await store.issueCode(member, {
          clientId, redirectUri, challenge, scope: form.get("accept") === "read" ? scopes[0] : scope,
        }, code);
        callback.searchParams.set("code", code);
      }
      return redirect(callback);
    },
    async authenticate(request) {
      if (request.headers.has("origin") || request.headers.has("cookie")) return null;
      const match = /^Bearer (ardoauth_[A-Za-z0-9_-]{43})$/.exec(request.headers.get("authorization") ?? "");
      const row = match && await store.find(memberIssuer, match[1]);
      return row && [...clients.values()].includes(row.client_id) ? row : null;
    },
  };
}
