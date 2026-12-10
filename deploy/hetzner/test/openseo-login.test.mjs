import http from "node:http";
import net from "node:net";
import { once } from "node:events";
import { createHash, generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { jwtVerify } from "jose";
import { application, parseApps, serverFor } from "../dist/gateway.mjs";
import { host, issuer, listen, request } from "./fixture.mjs";

const appHost = "openseo." + host;
const wsPath = "/agents/sam-chat/test-session";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const sessionToken = "x".repeat(43);
const authCookie = `__Host-ard_session=${sessionToken}`;
const wsKey = Buffer.alloc(16, 5).toString("base64");
const providerToken = "d".repeat(64);

async function fixture(t, { transferEnabled = false, publicReports = false } = {}) {
  const calls = [];
  let allowed = true;
  let admin = false;
  let mcpCredential;
  const target = http.createServer((req, res) => {
    calls.push(req.headers);
    const embed = req.url.startsWith("/e/") && !req.url.endsWith("/data");
    res.writeHead(200, { "set-cookie": "backend=must-not-pass", "x-tss-serialized": "true", "x-tss-raw": "true",
      ...(embed ? { "content-type": "text/html", "content-security-policy": "default-src 'none'; frame-ancestors *" } : {}),
    }).end("openseo");
  });
  const sockets = new Set();
  t.after(() => {
    for (const socket of sockets) socket.destroy();
    target.closeAllConnections();
    target.close();
  });
  target.on("upgrade", (req, socket) => {
    calls.push(req.headers);
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    const accept = createHash("sha1").update(req.headers["sec-websocket-key"] +
      "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    socket.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\nSet-Cookie: backend=must-not-pass\r\n\r\n`);
    socket.resume();
  });
  const apps = parseApps(host, '[{"id":"openseo","name":"OpenSEO","target":"http://10.89.55.2"}]');
  apps.get(appHost).upstream = new URL(`http://127.0.0.1:${await listen(target)}`);
  const app = application({
    baseHost: host, apps, settings: { issuer },
    key: privateKey.export({ type: "pkcs8", format: "pem" }),
    provider: { login: () => new Response(null, { status: 303 }) },
    providerValues: { token: providerToken, DATAFORSEO_API_KEY: "fixture:secret" },
    transferEnabled, publicReports,
    mcpDb: {
      issue: async (row, token) => { mcpCredential = { row, token }; },
      revoke: async () => { mcpCredential = undefined; },
      find: async (_issuer, token) => token === mcpCredential?.token ? mcpCredential.row : null,
    },
    db: {
      session: (token, hostname) => [appHost, host].includes(hostname) && token === sessionToken ?
        { subject: "person", issuer, email: "person@example.test" } : null,
      mayOpen: ({ subject }, id) => allowed && id === "openseo" && subject === "person",
      isOpenSeoAdmin: () => admin,
    },
  });
  const server = serverFor(app);
  t.after(() => { server.closeAllConnections(); server.close(); });
  return { port: await listen(server), server, calls, revoke: () => { allowed = false; }, promote: () => { admin = true; } };
}

async function claims(headers) {
  return (await jwtVerify(headers["x-everyapp-identity"], publicKey, {
    issuer: "https://" + host, audience: "every-ard-openseo", algorithms: ["RS256"],
  })).payload;
}

test("OpenSEO receives only the portal identity and roles, not an app session", async (t) => {
  const f = await fixture(t);
  const headers = { cookie: authCookie, "x-everyapp-identity": "fake", "x-tsr-serverfn": "true" };
  assert.equal((await request(f.port, appHost)).status, 401);
  const result = await request(f.port, appHost, "/", { headers });
  assert.equal(await result.text(), "openseo");
  assert.equal(result.headers.get("set-cookie"), null);
  assert.equal(result.headers.get("x-tss-serialized"), "true");
  assert.equal(result.headers.get("x-tss-raw"), "true");
  assert.equal(f.calls[0]["x-tsr-serverfn"], "true");
  assert.equal(f.calls[0].cookie, undefined);
  const user = await claims(f.calls[0]);
  assert.equal(user.sub, "person");
  assert.equal(user.org_role, "member");
  f.promote();
  await (await request(f.port, appHost, "/", { headers })).text();
  assert.equal((await claims(f.calls[1])).org_role, "admin");
  f.revoke();
  assert.equal((await request(f.port, appHost, "/", { headers })).status, 403);
});

async function connectUpgrade(port, headers = {}, path = wsPath) {
  const client = net.createConnection({ host: "127.0.0.1", port });
  const reply = once(client, "data");
  client.setTimeout(3000, () => client.destroy(new Error("upgrade timed out")));
  const requestHeaders = {
    host: appHost, origin: "https://" + appHost, cookie: authCookie,
    connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13",
    "sec-websocket-key": wsKey, ...headers,
  };
  client.write(`GET ${path} HTTP/1.1\r\n` +
    Object.entries(requestHeaders).map(([v, k]) => `${v}: ${k}\r\n`).join("") + "\r\n");
  try { return { reply: (await reply)[0].toString(), client }; }
  catch (error) { client.destroy(); throw error; }
}

async function upgrade(...args) {
  const { reply, client } = await connectUpgrade(...args);
  client.destroy();
  return reply;
}

test("SAM upgrade uses the same grant and signed identity, rejects cross-site and revoked requests", async (t) => {
  const f = await fixture(t);
  assert.match(await upgrade(f.port, { origin: "https://different.example.test" }), /^HTTP\/1.1 400/);
  assert.match(await upgrade(f.port, { cookie: "session=unset" }), /^HTTP\/1.1 401/);
  assert.equal(f.calls.length, 0);
  const response = await upgrade(f.port, { "x-everyapp-identity": "fake" });
  assert.match(response, /^HTTP\/1.1 101/);
  assert.doesNotMatch(response, /set-cookie/i);
  assert.equal(f.calls[0].cookie, undefined);
  assert.equal((await claims(f.calls[0])).sub, "person");
  f.revoke();
  assert.match(await upgrade(f.port), /^HTTP\/1.1 403/);
  assert.equal(f.calls.length, 1);
});

test("only the portal host accepts the private provider transport credential", async (t) => {
  const f = await fixture(t);
  const path = "/_ard/providers/openseo/api/integrations/dataforseo";
  assert.equal((await request(f.port, host, path, { headers: { cookie: authCookie } })).status, 401);
  const headers = { authorization: `Bearer ${providerToken}` };
  assert.equal((await request(f.port, appHost, path, { headers })).status, 404);
  const response = await request(f.port, host, path, { headers });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    requested: true, configured: true, ready: true, settings: [], setup: null, command: null,
  });
  assert.equal(f.calls.length, 0);
});

test("server shutdown closes a live upgraded SAM socket", async (t) => {
  const f = await fixture(t);
  const { reply, client } = await connectUpgrade(f.port);
  t.after(() => client.destroy());
  assert.match(reply, /^HTTP\/1.1 101/);
  const closed = once(client, "close");
  f.server.close();
  await closed;
});

test("OpenSEO MCP exchanges only a per-user portal token for an API-scoped identity", async (t) => {
  const f = await fixture(t);
  const headers = { origin: "https://" + host, cookie: authCookie };
  const settings = "/_ard/openseo-mcp";
  assert.equal((await request(f.port, host, settings, { method: "POST", headers: { ...headers, origin: "https://other.example.test" } })).status, 403);
  const issue = await request(f.port, host, settings, { method: "POST", headers });
  const [, token] = /<pre>(ardmcp_[A-Za-z0-9_-]{43})<\/pre>/.exec(await issue.text());
  const authenticate = { authorization: `Bearer ${token}`, "mcp-protocol-version": "2025-11-25" };
  assert.equal((await request(f.port, host, "/mcp", { headers: { ...authenticate, cookie: authCookie } })).status, 401);
  assert.equal((await request(f.port, appHost, "/x", { headers: authenticate })).status, 400);
  const result = await request(f.port, host, "/mcp", { headers: authenticate });
  assert.equal(await result.text(), "openseo");
  assert.equal(f.calls[0].authorization, undefined);
  assert.equal(f.calls[0]["mcp-protocol-version"], "2025-11-25");
  const user = await claims(f.calls[0]);
  assert.equal(user.sub, "person");
  assert.equal(user.chan, "api");
  assert.deepEqual(user.scopes, ["mcp"]);
  await (await request(f.port, host, settings + "?revoke=1", { method: "POST", headers })).text();
  assert.equal((await request(f.port, host, "/mcp", { headers: authenticate })).status, 401);
});

test("only the exact opt-in transfer route forwards a transfer code with a public marker", async (t) => {
  const f = await fixture(t, { transferEnabled: true });
  const path = "/api/every-app-transfer";
  const authorization = "Bearer " + "z".repeat(43);
  assert.equal((await request(f.port, appHost, path, { method: "POST" })).status, 401);
  const reply = await request(f.port, appHost, path, { method: "POST", headers: { authorization } });
  assert.equal(await reply.text(), "openseo");
  assert.equal(f.calls[0].authorization, authorization);
  assert.equal((await jwtVerify(f.calls[0]["x-everyapp-public"], publicKey, {
    issuer: "https://" + host, audience: "every-ard-openseo", algorithms: ["RS256"],
  })).payload.typ, "public");
  assert.equal((await request(f.port, appHost, path + "/elsewhere", { method: "POST", headers: { authorization } })).status, 403);
});

test("a sandbox map copyright request receives a public marker but no identity cookie", async (t) => {
  const f = await fixture(t);
  const result = await request(f.port, appHost, "/report-map/1~2~abcdef/copyright",
    { headers: { origin: "null", cookie: authCookie } });
  assert.equal(await result.text(), "openseo");
  assert.equal(result.headers.get("access-control-allow-origin"), "*");
  assert.equal(f.calls[0].cookie, undefined);
  assert.equal(f.calls[0]["x-everyapp-identity"], undefined);
  assert(f.calls[0]["x-everyapp-public"]);
});

test("public report and embed paths are strictly allowlisted and carry no ambient identity", async (t) => {
  const f = await fixture(t, { publicReports: true });
  const token = "z".repeat(32);
  const same = "https://" + appHost;
  for (const path of [`/s/${token}`, `/s/${token}/raw`, `/s/${token}/og.png`, `/e/${token}/search-console`, "/report-widgets/v1.js"]) {
    const result = await request(f.port, appHost, path, { headers: {
      cookie: authCookie, "x-everyapp-identity": "fake", "sec-fetch-dest": "iframe",
    } });
    assert.equal(result.status, 200);
    assert.match(result.headers.get("cache-control"), /no-store/);
    assert.equal(result.headers.get("referrer-policy"), "no-referrer");
    assert.equal(result.headers.get("set-cookie"), null);
    if (path.startsWith("/e/")) {
      assert.match(result.headers.get("content-security-policy"), /frame-ancestors \*/);
      assert.equal(result.headers.get("x-frame-options"), null);
    } else {
      assert.equal(result.headers.get("x-frame-options"), "DENY");
    }
    assert.equal(f.calls.at(-1)["x-everyapp-identity"], undefined);
    assert.equal(f.calls.at(-1).cookie, undefined);
    assert.equal(f.calls.at(-1)["sec-fetch-dest"], "iframe");
    assert.equal((await jwtVerify(f.calls.at(-1)["x-everyapp-public"], publicKey, {
      issuer: "https://" + host, audience: "every-ard-openseo", algorithms: ["RS256"],
    })).payload.typ, "public");
  }
  assert.equal((await request(f.port, appHost, `/s/${token}/private`)).status, 401);
  assert.equal((await request(f.port, appHost, `/s/${token}/raw`, {
    method: "POST", headers: { origin: same },
  })).status, 401);
  const post = (body, origin = same) => request(f.port, appHost, `/e/${token}/data`, {
    method: "POST", headers: { origin, "content-type": "application/json" }, body,
  });
  assert.equal((await post("{}", "https://other.invalid")).status, 403);
  assert.equal((await post("a".repeat(16_385))).status, 413);
  assert.equal((await post("{}")).status, 200);
  for (let i = 0; i < 28; i++) assert.equal((await post("{}")).status, 200);
  assert.equal((await post("{}")).status, 429);
  f.promote();
  const provider = () => request(f.port, host, "/_ard/providers/openseo/api/integrations/embeds/creator", { headers: {
    authorization: `Bearer ${providerToken}`, "x-everyapp-user": "person",
  } });
  assert.deepEqual(await (await provider()).json(), { allowed: true });
  f.revoke();
  assert.deepEqual(await (await provider()).json(), { allowed: false });
});
