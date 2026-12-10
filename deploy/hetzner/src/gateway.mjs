import http from "node:http";
import { isIPv4 } from "node:net";
import { readFile } from "node:fs/promises";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { pathToFileURL } from "node:url";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { createProviderProxy, OPENSEO_ID, parseProviderSettings, PORTAL_ORG, PROVIDER_PREFIX } from "./providers.mjs";
import { createGoogleWorkspace, GOOGLE_ACCOUNTS, GOOGLE_CONNECT, googleStore } from "./google-workspace.mjs";
import { socketHandler } from "./websocket.mjs";
import pg from "pg";
import { mintIdentityJwt } from "@every-app/sdk/internal";
import { createMcpOAuth, MCP_AUTHORIZE, oauthStore, parseMcpRedirects } from "./mcp-oauth.mjs";
import { authenticateMcp, MCP_ROUTE, MCP_SETTINGS, mcpSettings, mcpStore, mcpUnauthorized } from "./openseo-mcp.mjs";
import { handleGatewayRequest } from "../../../packages/perimeter/src/gateway.ts";
import { clearSession, createOidc, readCookie } from "./oidc.mjs";
import { publicReportLimits, reportRoute } from "./public-reports.mjs";
import { createWorkspaceToolBus } from "./toolbus.mjs";
import { migrate, store } from "./store.mjs";

const DNS = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const APP_ID = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);
const REPORT_MAP = /^\/report-map\/[0-9.~a-f-]+\/(?:copyright|\d+\/\d+\/\d+)$/;
const TRANSFER_PATH = "/api/every-app-transfer";
const PROXIED_METHODS = new Set([...SAFE, "POST", "PUT", "PATCH", "DELETE"]);
const noStore = { "cache-control": "no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff" };
const inbound = ["accept", "accept-language", "content-type", "range", "if-range", "origin", "sec-fetch-site", "x-everyapp-identity", "sec-fetch-dest"];
const outbound = ["content-type", "content-disposition", "content-range", "accept-ranges", "location",
  "content-security-policy", "permissions-policy", "x-frame-options", "x-content-type-options"];

export function parseApps(baseHost, json) {
  if (!DNS.test(baseHost)) throw new Error("PORTAL_HOST must be a DNS name");
  const parsed = JSON.parse(json);
  if (!Array.isArray(parsed)) throw new Error("App registry must be an array");
  const apps = new Map();
  for (const { id, name, target, mcpTools, adminGroup } of parsed) {
    if (typeof id !== "string" || !APP_ID.test(id) || typeof name !== "string" || !name.trim()
        || typeof target !== "string" || (mcpTools !== undefined && typeof mcpTools !== "boolean") || id === "everyapp"
        || (adminGroup !== undefined && (typeof adminGroup !== "string" || !APP_ID.test(adminGroup)))) throw new Error("Invalid app registry entry");
    const upstream = new URL(target);
    const [a, b] = upstream.hostname.split(".").map(Number);
    const privateAddress = isIPv4(upstream.hostname) &&
      (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
    if (!privateAddress || upstream.protocol !== "http:" || upstream.username || upstream.password || upstream.pathname !== "/"
        || upstream.search || upstream.hash) throw new Error("App target must be an internal HTTP origin");
    const hostname = `${id}.${baseHost}`;
    if (apps.has(hostname)) throw new Error("Duplicate app hostname");
    apps.set(hostname, { upstream, hostname, appId: id, adminGroup, mcpTools: mcpTools === true, workerName: `every-ard-${id}`, tier: "service_binding",
      scope: "org", organizationId: "ard", status: "active", manifest: { id, name } });
  }
  return apps;
}

const escape = (value) => value.replace(/[&<>"']/g, (char) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);

function portal(apps) {
  const links = apps.map((app) => `<li><a href="https://${app.hostname}/">${escape(app.manifest.name)}</a></li>`).join("");
  return new Response(`<!doctype html><html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>ARD SEO-Toolbox</title><h1>ARD SEO-Toolbox</h1>
${links ? `<ul>${links}</ul>` : "<p>Für dieses Konto sind keine Apps freigegeben.</p>"}
${apps.some((app) => app.appId === OPENSEO_ID) ? '<p><a href="/_ard/openseo-mcp">OpenSEO MCP</a></p>' : ""}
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
  if (app.appId === OPENSEO_ID && request.headers.get("x-tsr-serverfn") === "true") {
    headers.set("x-tsr-serverfn", "true");
  }
  if (app.appId === OPENSEO_ID && publicUrl.pathname === MCP_ROUTE) {
    for (const key of ["mcp-protocol-version", "mcp-method", "mcp-name", "user-agent"]) {
      if (request.headers.has(key)) headers.set(key, request.headers.get(key));
    }
  }
  if (app.appId === OPENSEO_ID && publicUrl.pathname === TRANSFER_PATH) {
    for (const key of ["authorization", "x-everyapp-public"]) {
      if (request.headers.has(key)) headers.set(key, request.headers.get(key));
    }
  }
  if (app.appId === OPENSEO_ID &&
      (REPORT_MAP.test(publicUrl.pathname) || reportRoute(publicUrl.pathname, request.method)) &&
      request.headers.has("x-everyapp-public")) {
    headers.set("x-everyapp-public", request.headers.get("x-everyapp-public"));
  }
  headers.set("accept-encoding", "identity");
  headers.set("x-forwarded-host", app.hostname);
  headers.set("x-forwarded-proto", "https");
  const response = await fetch(target, { method: request.method, headers, body: request.body,
    redirect: "manual", signal: AbortSignal.any([request.signal, AbortSignal.timeout(60_000)]),
    ...(request.body ? { duplex: "half" } : {}) });

  const safe = new Headers();
  for (const key of outbound) if (response.headers.has(key)) safe.set(key, response.headers.get(key));
  if (app.appId === OPENSEO_ID) {
    for (const key of ["x-tss-serialized", "x-tss-raw"]) {
      if (response.headers.has(key)) safe.set(key, response.headers.get(key));
    }
  }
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

export function application({ baseHost, apps, settings, key, db, provider = settings && createOidc(settings, db),
    providerValues, fetchUpstream, googleDb, fetchGoogle, mcpDb, mcpOAuthDb, mcpRedirects = [], transferEnabled = false, publicReports = false, workspaceMcp = false, fetchTools }) {
  const issuer = `https://${baseHost}`;
  const seoApp = apps.get(`${OPENSEO_ID}.${baseHost}`);
  const google = seoApp && createGoogleWorkspace({ values: providerValues, portalOrigin: issuer,
    appOrigin: `https://${seoApp.hostname}`, store: googleDb, fetchGoogle });
  const providerProxy = seoApp && settings && providerValues ? createProviderProxy({
    values: providerValues, issuer, memberIssuer: settings.issuer, google, audience: seoApp.workerName,
    publicKeys: [createPublicKey(key).export({ type: "spki", format: "pem" })],
    mayOpen: (subject) => db.mayOpen({ issuer: settings.issuer, subject }, OPENSEO_ID),
    canPublishEmbed: publicReports ? async (subject) => {
      const row = { issuer: settings.issuer, subject };
      return await db.mayOpen(row, OPENSEO_ID) && await db.isOpenSeoAdmin(row);
    } : null,
    listTransferMembers: transferEnabled ? () => db.openseoTransferMembers(settings.issuer) : null,
    fetchUpstream,
  }) : null;
  const appRole = async (member, app) => {
    const elevated = app.appId === OPENSEO_ID
      ? await db.isOpenSeoAdmin(member)
      : app.adminGroup && await db.hasGroup(member, app.adminGroup);
    return elevated ? "admin" : "member";
  };
  const toolBus = workspaceMcp && settings && createWorkspaceToolBus({ key, issuer, apps, db, appRole, fetchTools });
  const mcpOAuth = (seoApp || toolBus) && settings && provider && createMcpOAuth({
    origin: issuer, memberIssuer: settings.issuer, redirects: mcpRedirects, store: mcpOAuthDb,
    workspaceEnabled: Boolean(toolBus),
    mayConnect: (member, connection) => member.workspace
      ? toolBus && toolBus.mayConnect(member, connection)
      : seoApp && db.mayOpen(member, OPENSEO_ID, connection),
  });
  let mcpActive = 0;
  const limitPublicReport = publicReportLimits();
  return async (request, healthProbe = false, upgradeTo = null) => {
    const url = new URL(request.url);
    const host = url.host;
    const app = apps.get(host);
    const isPortal = host === baseHost;
    if (url.pathname === "/health" && healthProbe && request.method === "GET") {
      await db.health();
      return Response.json({ status: "ok", oidcConfigured: !!provider });
    }
    if (!app && !isPortal) return new Response("Not found", { status: 404 });
    if (isPortal && url.pathname.startsWith(PROVIDER_PREFIX + "/")) {
      return providerProxy ? providerProxy(request) : new Response(null, { status: 404 });
    }
    if (!PROXIED_METHODS.has(request.method)) return new Response(null, { status: 405 });
    if (isPortal && mcpOAuth) {
      const handled = await mcpOAuth.httpRoutes(request, url);
      if (handled) return handled;
    }
    if (isPortal && url.pathname === MCP_ROUTE) {
      if ((!seoApp && !toolBus) || !settings || !mcpDb) return new Response(null, { status: 404 });
      if (!["POST", "GET", "DELETE"].includes(request.method)) return new Response(null, { status: 405 });
      const row = await authenticateMcp(request, settings.issuer, mcpDb) ?? await mcpOAuth?.authenticate(request);
      if (!row || (row.workspace ? !toolBus : !seoApp || !await db.mayOpen(row, OPENSEO_ID))) {
        return mcpUnauthorized(mcpOAuth ? issuer : null);
      }
      if (mcpActive >= 8) return new Response(null, { status: 429 });
      mcpActive++;
      try {
        if (row.workspace) return await toolBus.serve(request, row);
        const orgRole = await appRole(row, seoApp);
        const identity = await mintIdentityJwt(key, {
          audience: seoApp.workerName, issuer, channel: "api", scopes: row.scope === "mcp:read" ? ["mcp", "mcp:read"] : ["mcp"],
          actor: { sub: row.client_id ? "oauth:" + row.client_id : "pat:openseo-hetzner" },
          subject: { sub: row.subject, email: row.email, orgId: PORTAL_ORG, orgRole },
        });
        // Do not forward the client credential, browser cookies, or any of
        // their trust headers. Only OpenSEO receives this minted API identity.
        const headers = new Headers();
        for (const name of ["accept", "content-type", "mcp-protocol-version", "mcp-method", "mcp-name", "user-agent"]) {
          if (request.headers.has(name)) headers.set(name, request.headers.get(name));
        }
        headers.set("x-everyapp-identity", identity);
        return await fetchApp(new Request(request, { headers }), seoApp);
      } finally { mcpActive--; }
    }
    const transfer = transferEnabled && app?.appId === OPENSEO_ID &&
      url.pathname === TRANSFER_PATH && request.method === "POST";
    if (transfer && (request.headers.has("origin") || request.headers.has("cookie") ||
        !/^Bearer [A-Za-z0-9_-]{43}$/.test(request.headers.get("authorization") ?? ""))) {
      return new Response(null, { status: 401 });
    }
    if (!transfer && !SAFE.has(request.method) && request.headers.get("origin") !== url.origin) {
      return new Response("Origin nicht erlaubt", { status: 403 });
    }
    if (!provider) return new Response("OIDC ist noch nicht eingerichtet", { status: 503 });

    if (url.pathname === "/_ard/login" && request.method === "GET") {
      return provider.login(url.origin, url.searchParams.get("return_to"));
    }
    if (url.pathname === "/_ard/callback" && request.method === "GET") return provider.callback(request);
    const session = () => db.session(readCookie(request), host, settings.issuer);
    if (isPortal && (url.pathname === GOOGLE_CONNECT || url.pathname === GOOGLE_CONNECT + "/callback" ||
        url.pathname === GOOGLE_ACCOUNTS)) {
      if (!google) return new Response(null, { status: 404 });
      const row = await session();
      if (!row) {
        return url.pathname === GOOGLE_CONNECT && request.method === "GET"
          ? provider.login(url.origin, url.pathname + url.search) : new Response(null, { status: 401 });
      }
      if (!await db.mayOpen(row, OPENSEO_ID)) return new Response(null, { status: 403 });
      return google.browser(request, row, readCookie(request));
    }
    if (isPortal && url.pathname === MCP_AUTHORIZE && mcpOAuth) {
      const row = await session();
      if (!row) return request.method === "GET" ? provider.login(url.origin, url.pathname + url.search) :
        new Response(null, { status: 401 });
      return mcpOAuth.authorize(request, url, row, readCookie(request));
    }
    if (isPortal && url.pathname === MCP_SETTINGS) {
      if ((!seoApp && !toolBus) || !mcpDb) return new Response(null, { status: 404 });
      const row = await session();
      if (!row) return request.method === "GET" ? provider.login(url.origin, MCP_SETTINGS) :
        new Response(null, { status: 401 });
      const canIssue = seoApp && await db.mayOpen(row, OPENSEO_ID);
      return mcpSettings(request, row, mcpDb, mcpOAuthDb, canIssue);
    }
    if (url.pathname === "/_ard/logout" && request.method === "POST") {
      const row = await session();
      if (row) await db.logout(row);
      return new Response(null, { status: 303, headers: { location: issuer + "/_ard/signed-out", "set-cookie": clearSession() } });
    }
    if (isPortal && url.pathname === "/_ard/signed-out" && request.method === "GET") {
      return new Response("Aus der ARD SEO-Toolbox abgemeldet.", { headers: { "content-type": "text/plain; charset=utf-8" } });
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
      return portal(visible.filter(Boolean));
    }
    const publicReport = publicReports && app.appId === OPENSEO_ID &&
      reportRoute(url.pathname, request.method);
    if (publicReport && !upgradeTo) {
      if (request.headers.has("authorization") || request.headers.has("upgrade")) {
        return new Response(null, { status: 400 });
      }
      const headers = new Headers();
      // A member viewing their own public capability remains anonymous here.
      for (const name of ["accept", "content-type", "origin", "sec-fetch-site", "sec-fetch-dest"]) {
        const value = request.headers.get(name);
        if (value) headers.set(name, value);
      }
      return limitPublicReport(new Request(request, { headers }), publicReport, (incoming) =>
        handleGatewayRequest(incoming, {
          env: {}, issuer, privateKeyPem: key, launcherUrl: issuer, publicFrame: publicReport.frame === true,
          resolveApp: async () => ({ ...app, manifest: {
            ...app.manifest, public: [{ path: url.pathname, methods: [request.method] }],
          } }),
          authenticator: { sessionCookieNames: [], authenticate: async () => null, hasAppAccess: async () => false },
          fetcherFor: () => ({ fetch: (outgoing) => fetchApp(outgoing, app) }),
        }));
    }
    // Browser sessions only. Do not let a client-supplied bearer select the
    // perimeter's non-cookie CSRF branch.
    if ((!transfer && request.headers.has("authorization")) || (request.headers.has("upgrade") && !upgradeTo)) {
      return new Response(null, { status: 400 });
    }
    if (upgradeTo && (app.appId !== OPENSEO_ID || !url.pathname.startsWith("/agents/"))) {
      return new Response(null, { status: 404 });
    }
    const reportMap = app.appId === OPENSEO_ID && request.method === "GET" && REPORT_MAP.test(url.pathname);
    const isPublicRoute = transfer || reportMap;
    const response = await handleGatewayRequest(request, {
      env: {}, issuer, privateKeyPem: key, launcherUrl: issuer,
      resolveApp: async () => isPublicRoute ? { ...app, manifest: {
        ...app.manifest, public: [{ path: url.pathname, methods: [request.method] }],
      } } : app,
      fetcherFor: () => ({ fetch: (outgoing) => upgradeTo ? upgradeTo(outgoing, app) : fetchApp(outgoing, app) }),
      thirdParty: {
        startSession: (incoming) => {
          const wanted = new URL(incoming.url);
          return provider.login(wanted.origin, wanted.pathname + wanted.search);
        },
      },
      authenticator: {
        sessionCookieNames: ["__Host-ard_session"],
        authenticate: async () => {
          if (reportMap) return null;
          const row = await session();
          if (!row) return null;
          const orgRole = await appRole(row, app);
          return { sub: row.subject, email: row.email, orgId: PORTAL_ORG, orgRole };
        },
        hasAppAccess: ({ sub }, { appId }) => db.mayOpen({ issuer: settings.issuer, subject: sub }, appId),
      },
    });
    if (reportMap && url.pathname.endsWith("/copyright") && response.ok) {
      // The report sandbox has opaque Origin. This signed-grant route
      // returns a copyright line, never cookies or user data.
      const headers = new Headers(response.headers);
      headers.set("access-control-allow-origin", "*");
      return new Response(response.body, { status: response.status, headers });
    }
    return response;
  };
}

export function serverFor(handler) {
  const server = http.createServer({ requestTimeout: 65_000, headersTimeout: 10_000 }, async (incoming, res) => {
    const abort = new AbortController();
    res.on("close", () => abort.abort());
    try {
      const host = incoming.headers.host;
      const healthProbe = host?.match(/^127\.0\.0\.1(?::\d+)?$/) != null;
      if ((!healthProbe && !DNS.test(host ?? "")) || incoming.headersDistinct.host?.length !== 1 ||
          !incoming.url?.startsWith("/") || incoming.url.startsWith("//") || incoming.url.includes("\\")) {
        res.writeHead(400, noStore).end();
        return;
      }
      const url = new URL(`https://${host}${incoming.url}`);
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
  const sockets = socketHandler(handler, (host) => DNS.test(host ?? ""));
  server.on("upgrade", sockets.upgrade);
  const close = server.close.bind(server);
  server.close = (...args) => {
    sockets.close();
    return close(...args);
  };
  return server;
}

async function main() {
  const baseHost = process.env.PORTAL_HOST;
  const apps = parseApps(baseHost, await readFile("/run/portal/apps.json", "utf8"));
  const key = await readFile("/run/portal/identity.pem", "utf8");
  const privateKey = createPrivateKey(key);
  if (privateKey.asymmetricKeyType !== "rsa" || privateKey.asymmetricKeyDetails.modulusLength < 2048 ||
      !key.startsWith("-----BEGIN PRIVATE KEY-----")) throw new Error("Expected an RSA PKCS#8 private key");
  const pool = new pg.Pool({ host: "10.89.0.10", user: "portal", database: "portal",
    password: (await readFile("/run/portal/postgres-password", "utf8")).trim(),
    connectionTimeoutMillis: 5000, statement_timeout: 5_000 });
  pool.on("error", () => console.error("PostgreSQL connection lost"));
  const db = store(pool);
  await migrate(pool, new URL("../db/", import.meta.url));
  const mcpOAuthDb = oauthStore(pool);
  const prune = () => Promise.all([db.prune(), mcpOAuthDb.prune()]);
  await prune();
  setInterval(() => prune().catch(() => console.error("Failed to prune expired grants or sessions")), 300_000).unref();
  const { OIDC_ISSUER: issuer, OIDC_CLIENT_ID: id } = process.env;
  if (!!issuer !== !!id || (issuer && new URL(issuer).protocol !== "https:")) throw new Error("Invalid OIDC settings");
  const settings = issuer ? { issuer, id, secret: (await readFile("/run/portal/oidc-secret", "utf8")).trim() } : null;
  if (settings && !settings.secret) throw new Error("Missing OIDC client secret");
  const providerFile = await readFile("/run/portal/openseo-providers.json", "utf8").catch((error) => {
    if (error.code === "ENOENT") return null;
    throw error;
  });
  const providerValues = providerFile === null ? null : parseProviderSettings(providerFile);
  const server = serverFor(application({ baseHost, apps, settings, key, db, providerValues, googleDb: googleStore(pool), mcpDb: mcpStore(pool),
    mcpOAuthDb, mcpRedirects: parseMcpRedirects(process.env.OPENSEO_MCP_REDIRECT_URIS),
    transferEnabled: process.env.OPENSEO_ENABLE_TRANSFER === "1",
    publicReports: process.env.OPENSEO_PUBLIC_REPORTS === "1",
    workspaceMcp: process.env.EVERYAPP_WORKSPACE_MCP === "1" }));
  server.listen(8080, "0.0.0.0");
  process.on("SIGTERM", () => server.close(async () => { await pool.end(); process.exit(0); }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => { console.error("Gateway startup failed", error.name, error.code ?? ""); process.exitCode = 1; });
}
