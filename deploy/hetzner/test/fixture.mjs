import http from "node:http";
import { once } from "node:events";
import { Readable } from "node:stream";
import { generateKeyPairSync, createHash, randomUUID } from "node:crypto";
import { WebSocketServer } from "ws";
import { SignJWT, exportJWK, jwtVerify } from "jose";
import * as oidc from "openid-client";
import pg from "pg";
import { application, createAi, parseApps, parseMcpClients, serverFor } from "../dist/gateway.mjs";
import { probeHandler } from "../dist/probe.mjs";
import { createOidc } from "../src/oidc.mjs";
import { oauthStore, parseMcpRedirects } from "../src/workspace-mcp-oauth.mjs";
import { mcpStore } from "../src/openseo-mcp.mjs";
import { migrate, store } from "../src/store.mjs";

export const host = "portal.example.test";
export const appHost = "probe." + host;
export const issuer = "https://id.example.test";
const subject = "test-subject";
const database = process.env.ARD_TEST_DATABASE_URL;
const makeKey = () => generateKeyPairSync("rsa", { modulusLength: 2048 });
const tokenKey = makeKey();

export async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}

export async function fixture({ mcpRedirects, workspaceMcp, fetchTools, publicReports, widgetRpc, providerValues, googleDb, mcpClients: registrations } = {}) {
  if (!database) throw new Error("Provide ARD_TEST_DATABASE_URL pointing to a disposable PostgreSQL cluster");
  const admin = new pg.Pool({ connectionString: database });
  const name = "ard_test_" + randomUUID().replaceAll("-", "");
  await admin.query(`CREATE DATABASE ${name}`);
  const uri = new URL(database);
  uri.pathname = "/" + name;
  const pool = new pg.Pool({ connectionString: uri.href });
  const codes = new Map(), received = [];
  let claimOverrides = {}, failSignature = false, redirects = mcpRedirects;
  const identity = makeKey();
  const key = identity.privateKey.export({ type: "pkcs8", format: "pem" });
  const publicKey = identity.publicKey;
  const settings = { issuer, id: "fixture-client", secret: "fixture-secret" };
  const db = store(pool);

  // The fake issuer validates the real authorization-code and PKCE request.
  // openid-client still checks the returned JWT, signature, nonce and claims.
  const jwk = { ...(await exportJWK(tokenKey.publicKey)), alg: "RS256", kid: "fixture" };
  const config = new oidc.Configuration({
    issuer, authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token",
    jwks_uri: issuer + "/jwks", code_challenge_methods_supported: ["S256"],
  }, settings.id, settings.secret);
  oidc.enableNonRepudiationChecks(config);
  config[oidc.customFetch] = async (target, options) => {
    if (new URL(target).pathname === "/jwks") return Response.json({ keys: [jwk] });
    const data = new URLSearchParams(options.body);
    const auth = codes.get(data.get("code"));
    codes.delete(data.get("code"));
    const sha = createHash("sha256").update(data.get("code_verifier") ?? "").digest("base64url");
    if (!auth || data.get("client_secret") !== settings.secret || auth.get("code_challenge") !== sha ||
        auth.get("redirect_uri") !== data.get("redirect_uri")) return Response.json({ error: "invalid_grant" }, { status: 400 });
    const claims = {
      iss: issuer, sub: subject, aud: settings.id, nonce: auth.get("nonce"), email: "fixture@example.test",
      email_verified: true, ...claimOverrides,
    };
    const id_token = await new SignJWT(claims).setProtectedHeader({ alg: "RS256", kid: "fixture" })
      .setIssuedAt().setExpirationTime("2m").sign(failSignature ? makeKey().privateKey : tokenKey.privateKey);
    return Response.json({ id_token, access_token: "fixture-access", token_type: "Bearer" });
  };
  function authorize(address) {
    const auth = new URL(address).searchParams;
    const code = randomUUID();
    codes.set(code, auth);
    const callback = new URL(auth.get("redirect_uri"));
    callback.searchParams.set("state", auth.get("state"));
    callback.searchParams.set("code", code);
    return callback.href;
  }

  await migrate(pool, new URL("../db/", import.meta.url));
  await migrate(pool, new URL("../db/", import.meta.url));
  await pool.query("INSERT INTO members VALUES ($1, $2)", [issuer, subject]);
  await pool.query("INSERT INTO group_members VALUES ($1, $2, 'editors')", [issuer, subject]);
  await pool.query("INSERT INTO group_grants VALUES ('probe', 'editors')");
  const probe = probeHandler({ issuer: "https://" + host,
    publicKeys: [publicKey.export({ type: "spki", format: "pem" })] });
  const toolCalls = [];
  const wsHeaders = [];
  const aiCalls = [];
  const catalogHash = "sha256:" + "a".repeat(64);
  const verify = (token, audience = "every-ard-probe") =>
    jwtVerify(token, publicKey, { issuer: "https://" + host, audience, algorithms: ["RS256"] });
  const backend = http.createServer(async (req, res) => {
    if (req.url.startsWith("/__everyapp/tools/")) {
      try {
        const list = req.url.endsWith("/list");
        await verify(req.headers[list ? "x-everyapp-system" : "x-everyapp-identity"]);
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const input = JSON.parse(Buffer.concat(chunks).toString());
        assertEqualProtocol(input.v);
        res.setHeader("content-type", "application/json");
        if (list) {
          const tools = ["read", "write"].map((risk) => ({
            name: risk + "_note", description: risk + " a note", risk, inputSchema: { type: "object", properties: {} },
          }));
          return res.end(JSON.stringify({ v: 1, hash: catalogHash, sdk: "fixture", tools }));
        }
        toolCalls.push({ input, headers: req.headers });
        return res.end(JSON.stringify({ v: 1, catalogHash, result: { content: [{ type: "text", text: "note" }] } }));
      } catch {
        return res.writeHead(401).end();
      }
    }
    received.push({ path: req.url, headers: req.headers });
    res.setHeader("Set-Cookie", "__Host-ard_session=app; Path=/; Secure");
    res.setHeader("Clear-Site-Data", '"cookies"');
    if (publicReports && /^\/e\/[a-z]{32}$/.test(req.url)) {
      res.removeHeader("Set-Cookie");
      res.writeHead(200, {
        "content-type": "text/html",
        "content-security-policy": "default-src 'none'; frame-ancestors *",
      }).end("<p>Anonymous widget fixture</p>");
      return;
    }
    if (mcpRedirects && req.url === "/mcp") {
      if (!widgetRpc) return res.end("OpenSEO fixture");
      try {
        const { payload } = await verify(req.headers["x-everyapp-identity"], "every-ard-openseo");
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const rpc = JSON.parse(Buffer.concat(chunks).toString());
        const result = await widgetRpc(rpc, payload, req.headers);
        return res.writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result }));
      } catch {
        return res.writeHead(403).end();
      }
    }
    return probe(req, res);
  });
  function assertEqualProtocol(version) {
    if (version !== 1) throw new Error("invalid protocol");
  }
  const wsBackend = new WebSocketServer({ noServer: true, handleProtocols: (p) => p.has("probe.v1") ? "probe.v1" : false });
  backend.on("upgrade", async (req, socket, head) => {
    try {
      await verify(req.headers["x-everyapp-identity"]);
      wsHeaders.push(req.headers);
      wsBackend.handleUpgrade(req, socket, head, (ws) => ws.on("message", (data, binary) => ws.send(data, { binary })));
    } catch { socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"); }
  });
  const apps = parseApps(host, JSON.stringify([
    { id: "probe", name: "Probe", target: "http://10.89.20.2:8080", websocket: true, tools: true,
      ai: { providers: { openai: ["fixture-model", "fixture-embed"] }, default: true, dailyRequests: 2 } },
    { id: "other", name: "Other", target: "http://10.89.20.3:8080" },
  ]));
  await pool.query("INSERT INTO group_grants VALUES ('other', 'editors')");
  const mcpClients = registrations && parseMcpClients(JSON.stringify(registrations),apps);
  const ai = createAi({ baseHost: host, apps, db, settings, key, mcpClients,
    config: { keys: new Map([["openai","fixture-provider-key"]]), defaultModel: { provider:"openai", model:"fixture-model", embeddings:"fixture-embed" } },
    fetcher: async (target, request) => {
      aiCalls.push({ target, request });
      return Response.json({ stub: true }, { headers: { "x-ignored": "upstream-only" } });
    },
  });
  const aiServer = serverFor(ai, { privateBinding: true });
  const aiPort = await listen(aiServer);
  const backendPort = await listen(backend);
  if (workspaceMcp) Object.assign(apps.get(appHost), { mcpTools: true, adminGroup: "probe-admin" });
  apps.get(appHost).upstream = new URL(`http://127.0.0.1:${backendPort}`);
  if (mcpRedirects) {
    const seoApp = parseApps(host, '[{"id":"openseo","name":"OpenSEO","target":"http://10.89.20.2:8080"}]')
      .get("openseo." + host);
    seoApp.upstream = apps.get(appHost).upstream;
    apps.set(seoApp.hostname, seoApp);
  }
  const makeServer = () => serverFor(application({
    baseHost: host, apps, settings, key, db, mcpClients, workspaceMcp, fetchTools, publicReports, providerValues, googleDb,
    ...(mcpRedirects ? { mcpDb: mcpStore(pool), mcpOAuthDb: oauthStore(pool),
      mcpRedirects: parseMcpRedirects(JSON.stringify(redirects)) } : {}),
    provider: createOidc(settings, db, async () => config),
  }), { recheckMs: 100 });
  let server = makeServer();
  const port = await listen(server);
  return {
    port, backendPort, aiPort, db, pool, received, wsHeaders, toolCalls, aiCalls, publicKey, authorize,
    async restartGateway({ newRedirects = redirects } = {}) {
      redirects = newRedirects;
      server.closeWebSockets();
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      server = makeServer();
      server.listen(port, "127.0.0.1");
      await once(server, "listening");
    },
    claims: (value) => { claimOverrides = value; },
    badSignature: (value) => { failSignature = value; },
    revoke: () => pool.query("DELETE FROM group_grants WHERE app_id='probe'"),
    grant: () => pool.query("INSERT INTO app_grants VALUES ('probe', $1, $2)", [issuer, subject]),
    disable: () => pool.query("UPDATE members SET enabled=false WHERE issuer=$1 AND subject=$2", [issuer, subject]),
    async close() {
      server.closeWebSockets();
      server.closeAllConnections();
      for (const ws of wsBackend.clients) ws.terminate();
      aiServer.closeAllConnections();
      await Promise.all([server, backend, aiServer].map((s) => new Promise((resolve) => s.close(resolve))));
      try {
        await pool.end();
        await admin.query(`DROP DATABASE ${name}`);
      } finally { await admin.end(); }
    },
  };
}

export function request(port, hostname, path = "/", options = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: "127.0.0.1", port, path, agent: false, method: options.method,
      headers: { host: hostname, ...options.headers } }, (res) => {
      const headers = new Headers();
      for (let i = 0; i < res.rawHeaders.length; i += 2) headers.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
      resolve(new Response([204, 304].includes(res.statusCode) ? null : Readable.toWeb(res),
        { status: res.statusCode, headers }));
    });
    req.on("error", reject);
    req.end(options.body);
  });
}

export const hasDatabase = !!database;
