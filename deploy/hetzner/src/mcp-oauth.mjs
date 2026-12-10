import { createHash, randomBytes, randomUUID } from "node:crypto";
import { escape, readForm } from "./pat.mjs";

const RESOURCE_METADATA = "/.well-known/oauth-protected-resource/mcp";
const SERVER_METADATA = "/.well-known/oauth-authorization-server";
const AUTHORIZE = "/oauth/mcp/authorize";
const TOKEN = "/oauth/mcp/token";
const REVOKE = "/oauth/mcp/revoke";
const CONNECTIONS = "/_ard/mcp-connections";
const READ = "mcp:read";
const WRITE = "mcp:read mcp:write";
const opaque = (prefix) => prefix + randomBytes(32).toString("base64url");
const clientId = /^[a-zA-Z0-9._~-]{1,80}$/;
const verifierPattern = /^[a-zA-Z0-9._~-]{43,128}$/;
const tokenPattern = /^eomcp_[A-Za-z0-9_-]{43}$/;
const problem = (error, status = 400) => Response.json({ error }, { status });

export function mcpBearer(request) {
  return /^Bearer (eomcp_[A-Za-z0-9_-]{43})$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? null;
}

export function parseMcpClients(json, apps) {
  const values = JSON.parse(json);
  if (!Array.isArray(values) || values.length > 50) throw new Error("Invalid MCP OAuth client registry");
  const eligible = new Set([...apps.values()].filter((app) => app.tools).map((app) => app.appId));
  const result = new Map();
  for (const { id, app, name, redirects, write = false } of values) {
    if (typeof id !== "string" || !clientId.test(id) || result.has(id) || !eligible.has(app) ||
        typeof name !== "string" || !name.trim() || name.length > 80 || typeof write !== "boolean" ||
        !Array.isArray(redirects) || !redirects.length || redirects.length > 10) throw new Error("Invalid MCP OAuth client");
    for (const entry of redirects) {
      if (typeof entry !== "string" || entry.length > 1024 || entry.includes("*")) throw new Error("Invalid MCP OAuth redirect");
      const url = new URL(entry);
      const loopback = url.hostname === "127.0.0.1" || url.hostname === "[::1]";
      if (url.href !== entry || url.username || url.password || url.hash ||
          (url.protocol !== "https:" && !(loopback && url.protocol === "http:" && url.port)) ||
          ["code","state","error","iss"].some((key) => url.searchParams.has(key))) throw new Error("Invalid MCP OAuth redirect");
    }
    result.set(id, { id, app, name, redirects: new Set(redirects), write });
  }
  return result;
}

function fields(data, keys, optional = []) {
  return keys.every((key) => data.getAll(key).length === 1) &&
    optional.every((key) => data.getAll(key).length <= 1) &&
    [...data.keys()].every((key) => keys.includes(key) || optional.includes(key));
}

export function createMcpOAuth({ issuer, base, db, clients }) {
  const resource = base + "/mcp";
  const methods = ["S256"];
  const scopes = [READ, "mcp:write"];
  const meta = base + RESOURCE_METADATA;
  const consentFields = ["response_type","client_id","redirect_uri","code_challenge","code_challenge_method","state","scope","resource"];
  const redirect = (auth, attrs) => {
    const target = new URL(auth.redirect);
    for (const [k,v] of Object.entries({ ...attrs, state:auth.state, iss:base })) target.searchParams.set(k,v);
    return new Response(null, { status:303, headers:{ location:target.href, "referrer-policy":"no-referrer" } });
  };
  function readApproval(data) {
    const id = data.get("client_id"), client = clients.get(id);
    const redirect = data.get("redirect_uri"), state = data.get("state");
    const scope = data.get("scope"), challenge = data.get("code_challenge");
    if (!client || !client.redirects.has(redirect) || data.get("resource") !== resource ||
        data.get("response_type") !== "code" || data.get("code_challenge_method") !== "S256" ||
        !/^[A-Za-z0-9_-]{43}$/.test(challenge ?? "") || !state || state.length > 512 || /[\p{Cc}]/u.test(state) ||
        (scope !== READ && !(scope === WRITE && client.write))) return null;
    return { client, redirect, state, scope, challenge };
  }
  return {
    challenge: `Bearer resource_metadata="${meta}"`,
    async credential(token) {
      const row = token && await db.mcpOauthToken(token, issuer);
      const client = row && clients.get(row.client_id);
      return client && client.app === row.app_id && (row.scope === READ || (client.write && row.scope === WRITE)) ? row : null;
    },
    async route(request, session, login) {
      const url = new URL(request.url);
      const path = url.pathname;
      if (path === CONNECTIONS) {
        if (!["GET","POST"].includes(request.method)) return problem("method_not_allowed",405);
        if (request.headers.has("authorization") || (request.method === "POST" && request.headers.get("origin") !== base)) return problem("invalid_request",403);
        const row = await session();
        if (!row) return request.method === "GET" ? login(CONNECTIONS) : problem("login_required",401);
        if (request.method === "POST") {
          const data = await readForm(request);
          const id = data?.get("id");
          if (!data || !fields(data,["id"]) || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id)) return problem("invalid_request");
          if (!await db.revokeMcpConnection(row,id)) return problem("not_found",404);
          return new Response(null,{status:303,headers:{location:CONNECTIONS}});
        }
        const entries = (await db.listMcpConnections(row)).map((item) =>
          `<li>${escape(clients.get(item.client_id)?.name ?? item.client_id)} · ${escape(item.app_id)} · ${escape(item.scope)} ·
          ${escape(item.expires_at.toISOString())}<form method="post"><button name="id" value="${item.id}">Widerrufen</button></form></li>`).join("");
        return new Response(`<!doctype html><meta charset="utf-8"><title>MCP-Verbindungen</title>
          <h1>MCP-Verbindungen</h1><ul>${entries}</ul><p><a href="/">Zum Portal</a></p>`,
          {headers:{"content-type":"text/html; charset=utf-8","referrer-policy":"same-origin",
            "content-security-policy":"default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}});
      }
      if (![RESOURCE_METADATA, SERVER_METADATA, AUTHORIZE, TOKEN, REVOKE].includes(path)) return null;
      if (path === RESOURCE_METADATA || path === SERVER_METADATA) {
        if (request.method !== "GET") return problem("method_not_allowed",405);
        return Response.json(path === RESOURCE_METADATA ? {
          resource, authorization_servers:[base], bearer_methods_supported:["header"], scopes_supported:scopes,
        } : {
          issuer:base, authorization_endpoint:base+AUTHORIZE, token_endpoint:base+TOKEN, revocation_endpoint:base+REVOKE,
          response_types_supported:["code"], grant_types_supported:["authorization_code"], token_endpoint_auth_methods_supported:["none"],
          revocation_endpoint_auth_methods_supported:["none"], code_challenge_methods_supported:methods, scopes_supported:scopes,
          authorization_response_iss_parameter_supported:true, resource_parameter_supported:true,
        });
      }
      if (path === AUTHORIZE) {
        if (!["GET","POST"].includes(request.method)) return problem("method_not_allowed",405);
        const data = request.method === "GET" ? url.searchParams : await readForm(request);
        if (!data || !fields(data, consentFields, request.method === "POST" ? ["decision"] : [])) return problem("invalid_request");
        const auth = readApproval(data);
        if (!auth) return problem("invalid_request");
        if (request.headers.has("authorization") || (request.method === "POST" && request.headers.get("origin") !== base)) return problem("invalid_request",403);
        const row = await session();
        if (request.method === "GET" && !row) return login(url.pathname + url.search);
        if (!row) return problem("login_required",401);
        if (!await db.mayOpen(row, auth.client.app)) return redirect(auth,{error:"access_denied"});
        if (request.method === "GET") return new Response(
          `<!doctype html><meta charset="utf-8"><title>MCP-Verbindung</title><h1>MCP-Verbindung erlauben?</h1>
          <p>Client: ${escape(auth.client.name)} · App: ${escape(auth.client.app)} · Zugriff: ${auth.scope === READ ? "Lesen" : "Lesen und Schreiben"} · Eine Stunde.</p>
          <form method="post" action="${AUTHORIZE}">
          ${consentFields.map((key) => `<input type="hidden" name="${key}" value="${escape(data.get(key))}">`).join("")}
          <button name="decision" value="allow">Erlauben</button>
          <button name="decision" value="deny">Ablehnen</button></form>`,
          { headers:{ "content-type":"text/html; charset=utf-8", "referrer-policy":"same-origin",
            "content-security-policy":"default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" } },
        );
        if (data.get("decision") === "deny") return redirect(auth,{error:"access_denied"});
        if (data.get("decision") !== "allow") return problem("invalid_request");
        const code = opaque("emcode_");
        if (!await db.createMcpOauthCode(row, auth, code)) return redirect(auth,{error:"access_denied"});
        return redirect(auth,{code});
      }
      if (request.method !== "POST") return problem("method_not_allowed",405);
      if (request.headers.has("cookie") || request.headers.has("authorization") ||
          (request.headers.has("origin") && request.headers.get("origin") !== base)) return problem("invalid_request",403);
      const data = await readForm(request);
      const id = data?.get("client_id"), client = clients.get(id);
      if (!data || !client) return problem("invalid_client");
      if (path === REVOKE) {
        if (!fields(data,["client_id","token"],["token_type_hint"])) return problem("invalid_request");
        if (tokenPattern.test(data.get("token"))) await db.revokeMcpOauthToken(data.get("token"), id, issuer);
        return new Response(null, { status:200 });
      }
      if (!fields(data,["client_id","grant_type","code","code_verifier","redirect_uri","resource"]) ||
          !client.redirects.has(data.get("redirect_uri")) || data.get("resource") !== resource ||
          !/^emcode_[A-Za-z0-9_-]{43}$/.test(data.get("code")) || !verifierPattern.test(data.get("code_verifier"))) return problem("invalid_grant");
      if (data.get("grant_type") !== "authorization_code") return problem("unsupported_grant_type");
      const token = opaque("eomcp_");
      const challenge = createHash("sha256").update(data.get("code_verifier")).digest("base64url");
      const row = await db.exchangeMcpOauthCode({
        issuer, client, token, id:randomUUID(), challenge, redirect:data.get("redirect_uri"), code:data.get("code"),
      });
      if (!row || !await db.mayOpen(row, client.app)) return problem("invalid_grant");
      return Response.json({ access_token:token, token_type:"Bearer", expires_in:3600, scope:row.scope });
    },
  };
}
