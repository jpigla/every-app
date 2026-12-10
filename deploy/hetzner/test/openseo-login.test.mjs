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

async function fixture(t) {
  const calls = [];
  let allowed = true;
  let admin = false;
  const target = http.createServer((req, res) => {
    calls.push(req.headers);
    res.writeHead(200, { "set-cookie": "backend=must-not-pass", "x-tss-serialized": "true", "x-tss-raw": "true" }).end("openseo");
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
    db: {
      session: (token, hostname) => hostname === appHost && token === sessionToken ?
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
