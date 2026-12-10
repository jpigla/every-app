import http from "node:http";
import { isIPv4 } from "node:net";
import { readFile } from "node:fs/promises";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { pathToFileURL } from "node:url";
import { createPrivateKey } from "node:crypto";
import pg from "pg";
import { handleGatewayRequest } from "../../../packages/perimeter/src/gateway.ts";
import { clearSession, createOidc, readCookie } from "./oidc.mjs";
import { migrate, store } from "./store.mjs";
import { bearer, escape, tokensPage } from "./pat.mjs";
import { createAi, loadAiConfig, parseAiPolicy } from "./ai.mjs";
export { createAi, parseMcpClients, parseRemoteMcp, pinnedMcpFetch, remoteMcpAdapters };
import { createMcpOAuth, parseMcpClients } from "./mcp-oauth.mjs";
import { parseRemoteMcp, pinnedMcpFetch, remoteMcpAdapters } from "./mcp-remote.mjs";
import { createMcp } from "./mcp.mjs";
import { attachWebSockets } from "./websocket.mjs";

const DNS = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const APP_ID = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);
const PROXIED_METHODS = new Set([...SAFE, "POST", "PUT", "PATCH", "DELETE"]);
const noStore = { "cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff" };
const inbound = ["accept", "accept-language", "content-type", "range", "if-range", "origin", "sec-fetch-site", "x-everyapp-identity"];
const outbound = ["content-type", "content-disposition", "content-range", "accept-ranges", "location",
  "content-security-policy", "permissions-policy", "x-frame-options", "x-content-type-options"];

export function parseApps(baseHost, json) {
  if (!DNS.test(baseHost)) throw new Error("PORTAL_HOST must be a DNS name");
  const parsed = JSON.parse(json);
  if (!Array.isArray(parsed)) throw new Error("App registry must be an array");
  const apps = new Map();
  for (const { id, name, target, websocket = false, tools = false, ai } of parsed) {
    if (typeof id !== "string" || !APP_ID.test(id) || id === "everyapp" || typeof name !== "string" || !name.trim()
        || typeof target !== "string" || typeof websocket !== "boolean" || typeof tools !== "boolean") throw new Error("Invalid app registry entry");
    const upstream = new URL(target);
    const [a, b] = upstream.hostname.split(".").map(Number);
    const privateAddress = isIPv4(upstream.hostname) &&
      (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
    if (!privateAddress || upstream.protocol !== "http:" || upstream.username || upstream.password || upstream.pathname !== "/"
        || upstream.search || upstream.hash) throw new Error("App target must be an internal HTTP origin");
    const hostname = `${id}.${baseHost}`;
    if (apps.has(hostname)) throw new Error("Duplicate app hostname");
    apps.set(hostname, { upstream, hostname, websocket, tools, ai: ai === undefined ? null : parseAiPolicy(ai), appId: id, workerName: `every-ard-${id}`, tier: "service_binding",
      scope: "org", organizationId: "ard", status: "active", manifest: { id, name } });
  }
  return apps;
}

function portal(apps, oauth) {
  const links = apps.map((app) => `<li><a href="https://${app.hostname}/">${escape(app.manifest.name)}</a></li>`).join("");
  return new Response(`<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>ARD SEO-Toolbox</title><h1>ARD SEO-Toolbox</h1>
${links ? `<ul>${links}</ul>` : "<p>Für dieses Konto sind keine Apps freigegeben.</p>"}
<p><a href="/_ard/tokens">Persönliche Zugriffstoken</a></p>
${oauth ? '<p><a href="/_ard/mcp-connections">MCP-Verbindungen</a></p>' : ""}
<form method="post" action="/_ard/logout"><button>Aus Toolbox abmelden</button></form></html>`, { headers: {
    "content-type": "text/html; charset=utf-8",
    // Browsers send Origin: null on a form POST from a no-referrer page.
    // Keep Origin for logout while withholding the referrer across origins.
    "referrer-policy": "same-origin",
    "content-security-policy": "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  } });
}

async function fetchApp(request, app) {
  const publicUrl = new URL(request.url);
  const target = new URL(app.upstream);
  target.pathname = publicUrl.pathname;
  target.search = publicUrl.search;
  const headers = new Headers();
  for (const key of inbound) if (request.headers.has(key)) headers.set(key, request.headers.get(key));
  headers.set("accept-encoding", "identity");
  headers.set("x-forwarded-host", app.hostname);
  headers.set("x-forwarded-proto", "https");
  const response = await fetch(target, { method: request.method, headers, body: request.body,
    redirect: "manual", signal: AbortSignal.any([request.signal, AbortSignal.timeout(60_000)]),
    ...(request.body ? { duplex: "half" } : {}) });

  const safe = new Headers();
  for (const key of outbound) if (response.headers.has(key)) safe.set(key, response.headers.get(key));
  if (safe.has("location")) {
    const destination = new URL(safe.get("location"), publicUrl);
    if (destination.origin === app.upstream.origin) {
      // Assign the components so a path beginning // cannot change the destination host.
      const publicDestination = new URL(publicUrl.origin);
      publicDestination.pathname = destination.pathname;
      publicDestination.search = destination.search;
      publicDestination.hash = destination.hash;
      safe.set("location", publicDestination.href);
    } else if (destination.origin === publicUrl.origin) {
      safe.set("location", destination.href);
    } else {
      await response.body?.cancel();
      return new Response("Unzulässiges Weiterleitungsziel", { status: 502 });
    }
  }
  return new Response(response.body, { status: response.status, headers: safe });
}

export function application({ baseHost, apps, settings, key, db, mcpClients, remote, provider = settings && createOidc(settings, db) }) {
  const issuer = `https://${baseHost}`;
  const oauth = settings && mcpClients?.size ? createMcpOAuth({ issuer: settings.issuer, base: issuer, db, clients:mcpClients }) : null;
  const mcp = settings && createMcp({ db, settings, signing: { issuer, privateKeyPem: key }, apps, oauth, remote });
  function credential(request) {
    const pat = bearer(request);
    if (!settings || (request.headers.has("authorization") && (!pat || request.headers.has("cookie")))) return null;
    return pat ? db.pat(pat, settings.issuer) :
      db.session(readCookie(request), new URL(request.url).host, settings.issuer);
  }
  async function access(row, app) {
    return !!row && (!row.app_id || row.app_id === app.appId) && db.mayOpen(row, app.appId);
  }
  function perimeter(request, app, transport) {
    return handleGatewayRequest(request, {
      env: {}, issuer, privateKeyPem: key, launcherUrl: issuer,
      resolveApp: async () => app,
      fetcherFor: () => ({ fetch: transport }),
      thirdParty: {
        startSession: (incoming) => {
          const wanted = new URL(incoming.url);
          return provider.login(wanted.origin, wanted.pathname + wanted.search);
        },
      },
      authenticator: {
        sessionCookieNames: ["__Host-ard_session"],
        authenticate: async () => {
          const row = await credential(request);
          return row && { sub: row.subject, email: row.email, orgId: "ard", orgRole: "member",
            row, ...(row.app_id ? { credential: { kind: "pat", channel: "api", actor: `pat:${row.id}`, scopes: [row.scope] } } : {}) };
        },
        hasAppAccess: ({ row }) => access(row, app),
      },
    });
  }
  const handle = async (request, healthProbe = false) => {
    const url = new URL(request.url);
    const host = url.host;
    const app = apps.get(host);
    const isPortal = host === baseHost;
    if (url.pathname === "/health" && healthProbe && request.method === "GET") {
      await db.health();
      return Response.json({ status: "ok", oidcConfigured: !!provider });
    }
    if (!app && !isPortal) return new Response("Not found", { status: 404 });
    if (!PROXIED_METHODS.has(request.method)) return new Response(null, { status: 405 });
    const session = () => db.session(readCookie(request), host, settings.issuer);
    if (isPortal && provider) {
      if (url.pathname === "/mcp") return mcp(request);
      if (oauth) {
        const response = await oauth.route(request, session, (returnTo) => provider.login(url.origin,returnTo));
        if (response) return response;
      }
    }
    const hasAuth = request.headers.has("authorization");
    const clientToken = bearer(request);
    if (hasAuth && request.headers.has("cookie")) return new Response(null, { status: 401 });
    if (app && hasAuth && !clientToken) return new Response(null, { status: 401 });
    if (!SAFE.has(request.method) && request.headers.get("origin") !== url.origin &&
        !(app && clientToken && !request.headers.has("origin"))) {
      return new Response("Origin nicht erlaubt", { status: 403 });
    }
    if (!provider) return new Response("OIDC ist noch nicht eingerichtet", { status: 503 });

    if (url.pathname === "/_ard/login" && request.method === "GET") {
      return provider.login(url.origin, url.searchParams.get("return_to"));
    }
    if (url.pathname === "/_ard/callback" && request.method === "GET") return provider.callback(request);
    if (url.pathname === "/_ard/logout" && request.method === "POST") {
      const row = await session();
      if (row) await db.logout(row);
      return new Response(null, { status: 303, headers: { location: issuer + "/_ard/signed-out", "set-cookie": clearSession() } });
    }
    if (isPortal && url.pathname === "/_ard/signed-out" && request.method === "GET") {
      return new Response("Aus der ARD SEO-Toolbox abgemeldet.", { headers: { "content-type": "text/plain; charset=utf-8" } });
    }
    if (url.pathname === "/api/ai" || url.pathname.startsWith("/api/ai/")) return new Response(null, { status: 404 });
    if (isPortal && url.pathname === "/_ard/tokens") {
      const row = !hasAuth && await session();
      if (!row) {
        if (request.method === "GET" && !hasAuth) return provider.login(url.origin, url.pathname);
        return new Response(null, { status: 401 });
      }
      return tokensPage(request, row, { db, apps });
    }
    if (url.pathname === "/_ard" || url.pathname.startsWith("/_ard/")) return new Response(null, { status: 404 });

    if (isPortal) {
      if (url.pathname !== "/" || !["GET", "HEAD"].includes(request.method)) {
        return new Response(null, { status: 404 });
      }
      const row = await session();
      if (!row) return provider.login(url.origin, "/");
      const visible = await Promise.all([...apps.values()].map(async (entry) =>
        await db.mayOpen(row, entry.appId) ? entry : null));
      return portal(visible.filter(Boolean),oauth);
    }
    if (request.headers.has("upgrade")) {
      return new Response(null, { status: 400 });
    }
    return perimeter(request, app, (outgoing) => fetchApp(outgoing, app));
  };
  handle.websocket = async (request) => {
    const url = new URL(request.url);
    const app = apps.get(url.host);
    if (!app?.websocket || url.pathname === "/_ard" || url.pathname.startsWith("/_ard/")) return { status: 404 };
    if (!provider) return { status: 503 };
    if (request.headers.has("authorization") && (!bearer(request) || request.headers.has("cookie"))) return { status: 401 };
    if (request.headers.has("origin") && request.headers.get("origin") !== url.origin) return { status: 403 };
    request.headers.delete("accept");
    let headers;
    const response = await perimeter(request, app, async (outgoing) => {
      const signed = outgoing.headers.get("x-everyapp-identity");
      if (signed) headers = { "x-everyapp-identity": signed, "x-forwarded-host": app.hostname, "x-forwarded-proto": "https" };
      return new Response(null, { status: 204 });
    });
    if (!headers) return { status: response.status };
    const target = new URL(app.upstream);
    target.protocol = "ws:";
    target.pathname = url.pathname;
    target.search = url.search;
    return { target, headers, stillAllowed: async () => {
      const row = await credential(request);
      return (!row?.app_id || row.scope === "*") && await access(row, app);
    } };
  };
  return handle;
}

function incomingUrl(incoming, privateBinding = false) {
  const name = privateBinding ? "x-ard-app-host" : "host";
  const host = incoming.headers[name];
  const healthProbe = !privateBinding && host?.match(/^127\.0\.0\.1(?::\d+)?$/) != null;
  if ((!healthProbe && !DNS.test(host ?? "")) || incoming.headersDistinct[name]?.length !== 1 ||
      !incoming.url?.startsWith("/") || incoming.url.startsWith("//") || incoming.url.includes("\\")) return null;
  return { url: new URL(`https://${host}${incoming.url}`), healthProbe };
}

export function serverFor(handler, options) {
  const server = http.createServer({ requestTimeout: 65_000, headersTimeout: 10_000 }, async (incoming, res) => {
    const abort = new AbortController();
    res.on("close", () => abort.abort());
    try {
      const parsed = incomingUrl(incoming, options?.privateBinding);
      if (!parsed) {
        res.writeHead(400, noStore).end();
        return;
      }
      const { url, healthProbe } = parsed;
      const body = ["GET", "HEAD"].includes(incoming.method) ? null : Readable.toWeb(incoming);
      const request = new Request(url, { method: incoming.method, headers: incoming.headers,
        signal: abort.signal, ...(body ? { body, duplex: "half" } : {}) });
      const result = await handler(request, healthProbe);
      const headers = { ...Object.fromEntries(result.headers), ...noStore,
        "referrer-policy": result.headers.get("referrer-policy") ?? noStore["referrer-policy"] };
      const cookies = result.headers.getSetCookie();
      if (cookies.length) headers["set-cookie"] = cookies;
      res.writeHead(result.status, headers);
      if (result.body && incoming.method !== "HEAD") await pipeline(Readable.fromWeb(result.body), res);
      else {
        await result.body?.cancel();
        res.end();
      }
    } catch (error) {
      // Do not log request URLs, OAuth codes, DB strings or provider responses.
      if (!abort.signal.aborted) console.error("gateway request failed", error.name);
      if (!res.headersSent) res.writeHead(503, noStore).end();
      else res.destroy();
    }
  });
  server.closeWebSockets = attachWebSockets(server, (incoming) => {
    const parsed = incomingUrl(incoming, options?.privateBinding);
    if (!parsed || parsed.healthProbe) return null;
    return new Request(parsed.url, { headers: incoming.headers });
  }, handler.websocket, options);
  return server;
}

async function main() {
  const baseHost = process.env.PORTAL_HOST;
  const apps = parseApps(baseHost, await readFile("/run/portal/apps.json", "utf8"));
  const key = await readFile("/run/portal/identity.pem", "utf8");
  const privateKey = createPrivateKey(key);
  if (privateKey.asymmetricKeyType !== "rsa" || privateKey.asymmetricKeyDetails.modulusLength < 2048 ||
      !key.startsWith("-----BEGIN PRIVATE KEY-----")) throw new Error("Expected an RSA PKCS#8 private key");
  const pool = new pg.Pool({ host: process.env.PORTAL_DB_HOST ?? "10.89.0.10", user: "portal", database: "portal",
    password: (await readFile("/run/portal/postgres-password", "utf8")).trim(),
    connectionTimeoutMillis: 5000, statement_timeout: 5_000 });
  pool.on("error", () => console.error("PostgreSQL connection lost"));
  const db = store(pool);
  await migrate(pool, new URL("../db/", import.meta.url));
  await db.prune();
  setInterval(() => db.prune().catch(() => console.error("Failed to prune expired sessions")), 300_000).unref();
  const { OIDC_ISSUER: issuer, OIDC_CLIENT_ID: id } = process.env;
  if (!!issuer !== !!id || (issuer && new URL(issuer).protocol !== "https:")) throw new Error("Invalid OIDC settings");
  const settings = issuer ? { issuer, id, secret: (await readFile("/run/portal/oidc-secret", "utf8")).trim() } : null;
  if (settings && !settings.secret) throw new Error("Missing OIDC client secret");
  let mcpClients;
  try { mcpClients = parseMcpClients(await readFile("/run/portal/mcp-oauth-clients.json","utf8"),apps); }
  catch (error) { if (error.code !== "ENOENT") throw error; }
  let remoteFile;
  try { remoteFile = await readFile("/run/portal/mcp-providers.json","utf8"); }
  catch (error) { if (error.code !== "ENOENT") throw error; }
  const remote = remoteFile === undefined ? undefined : remoteMcpAdapters(await parseRemoteMcp(
    remoteFile, apps, (name) => readFile(`/run/portal/${name}`,"utf8"),
  ));
  const server = serverFor(application({ baseHost, apps, settings, key, db, mcpClients, remote }));
  // The host publishes only port 8080. The SDK binding uses this private
  // listener over the per-app Podman network.
  const ai = [...apps.values()].some((app) => app.ai)
    ? serverFor(createAi({ baseHost, apps, db, settings, key, mcpClients, config: await loadAiConfig(new URL("file:///run/portal/")) }), { privateBinding: true })
    : null;
  ai?.listen(8081, "0.0.0.0");
  server.listen(8080, "0.0.0.0");
  process.on("SIGTERM", () => {
    server.closeWebSockets();
    Promise.all([server, ai].filter(Boolean).map((listener) => new Promise((resolve) => listener.close(resolve))))
      .then(async () => { await pool.end(); process.exit(0); });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => { console.error("Gateway startup failed", error.name, error.code ?? ""); process.exitCode = 1; });
}
