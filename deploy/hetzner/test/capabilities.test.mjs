import { test } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createHash } from "node:crypto";
import { WebSocket } from "ws";
import { fixture, request, host, appHost, issuer, hasDatabase } from "./fixture.mjs";

const origin = (name = host) => "https://" + name;
async function login(f, name = host) {
  const started = await request(f.port, name, "/_ard/login");
  const callback = new URL(f.authorize(started.headers.get("location")));
  const done = await request(f.port, name, callback.pathname + callback.search, {
    headers: { cookie: started.headers.getSetCookie()[0].split(";")[0] },
  });
  assert.equal(done.status, 303);
  return done.headers.getSetCookie()[0].split(";")[0];
}
function form(f, cookie, fields, from = origin()) {
  return request(f.port, host, "/_ard/tokens", { method:"POST",
    headers: { cookie, origin: from, "content-type":"application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString(),
  });
}
async function issue(f, cookie, scope = "*") {
  const res = await form(f, cookie, { label:"adapter check", app_id:"probe", scope });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const token = (await res.text()).match(/epat_[a-f0-9]{64}/)?.[0];
  assert.ok(token);
  return token;
}
const auth = (token) => ({ authorization:"Bearer " + token });

test("personal tokens are one-time, app-bound, scoped, expiring and revocable", { skip: !hasDatabase }, async (t) => {
  const f = await fixture();
  t.after(() => f.close());
  const cookie = await login(f);
  assert.equal((await form(f, cookie, { label:"test", app_id:"probe", scope:"*" }, "https://foreign.test")).status, 403);
  const token = await issue(f, cookie);
  const hash = createHash("sha256").update(token).digest("hex");
  let { rows } = await f.pool.query("SELECT id,token_hash FROM personal_tokens");
  assert.equal(rows[0].token_hash, hash);
  assert.ok(!(await (await request(f.port, host, "/_ard/tokens", { headers:{cookie} })).text()).includes(token));
  await f.pool.query("INSERT INTO members VALUES ($1,'other-subject')", [issuer]);
  f.claims({ sub:"other-subject" });
  const unrelated = await login(f);
  f.claims({});
  assert.equal((await form(f, unrelated, { revoke:rows[0].id })).status, 404);
  assert.doesNotMatch(await (await request(f.port, host, "/_ard/tokens", { headers:{cookie:unrelated} })).text(), /adapter check/);

  assert.equal((await request(f.port, appHost, "/", { headers:auth(token) })).status, 200);
  assert.equal(f.received.at(-1).headers.authorization, undefined);
  assert.equal((await request(f.port, "other." + host, "/", { headers:auth(token) })).status, 403);
  assert.equal((await request(f.port, host, "/_ard/tokens", { headers:auth(token) })).status, 401);
  assert.equal((await request(f.port, appHost, "/", { headers:{ ...auth(token), cookie } })).status, 401);
  const narrow = await issue(f, cookie, "mcp:read");
  assert.equal((await request(f.port, appHost, "/", { headers:auth(narrow) })).status, 403);
  await f.restartGateway();
  assert.equal((await request(f.port, appHost, "/", { headers:auth(token) })).status, 200);
  await f.revoke();
  assert.equal((await request(f.port, appHost, "/", { headers:auth(token) })).status, 403);
  await f.grant();
  assert.equal((await form(f, cookie, { revoke:rows[0].id })).status, 303);
  assert.equal((await request(f.port, appHost, "/", { headers:auth(token) })).status, 401);
  await f.pool.query("UPDATE personal_tokens SET expires_at=now()-interval '1 second' WHERE scope='mcp:read'");
  assert.equal((await request(f.port, appHost, "/", { headers:auth(narrow) })).status, 401);
  const active = await issue(f, cookie);
  await f.disable();
  await f.pool.query("UPDATE members SET enabled=true");
  assert.equal((await request(f.port, appHost, "/", { headers:auth(active) })).status, 401);
  assert.equal((await request(f.port, host, "/_ard/tokens", { headers:{cookie} })).status, 303);
});

function socket(f, hostname, headers, port = f.port) {
  return new WebSocket(`ws://127.0.0.1:${port}/socket`, ["probe.v1"], {
    headers: { host:hostname, ...headers }, handshakeTimeout: 2500,
  });
}
async function rejection(socket) {
  const [, response] = await once(socket, "unexpected-response");
  response.resume();
  socket.on("error", () => {});
  socket.terminate();
  return response.statusCode;
}

test("WebSocket auth precedes forwarding and open sockets end when the app grant is removed", { skip: !hasDatabase }, async (t) => {
  const f = await fixture();
  t.after(() => f.close());
  const cookie = await login(f, appHost);
  assert.equal(await rejection(socket(f, appHost, {})), 401);
  assert.equal(await rejection(socket(f, appHost, { cookie, origin:origin("foreign.test") })), 403);
  assert.equal(await rejection(socket(f, "other." + host, { cookie })), 404);
  assert.equal(await rejection(socket(f, appHost, { cookie }, f.backendPort)), 401);
  assert.equal(f.wsHeaders.length, 0);
  const ws = socket(f, appHost, { cookie, origin:origin(appHost) });
  await once(ws, "open");
  assert.equal(ws.protocol, "probe.v1");
  const msg = once(ws, "message");
  ws.send(Buffer.from([0, 1, 200]));
  const [contents, binary] = await msg;
  assert.equal(binary, true);
  assert.deepEqual(contents, Buffer.from([0, 1, 200]));
  assert.equal(f.wsHeaders[0].cookie, undefined);
  assert.ok(f.wsHeaders[0]["x-everyapp-identity"]);
  const closed = once(ws, "close");
  await f.revoke();
  assert.equal((await closed)[0],1008);
  assert.equal(await rejection(socket(f, appHost, { cookie, origin:origin(appHost) })), 403);
  await f.grant();
  const portalCookie = await login(f);
  const pat = await issue(f, portalCookie);
  const client = socket(f, appHost, auth(pat));
  await once(client, "open");
  const ending = once(client, "close");
  const entry = await f.pool.query("SELECT id FROM personal_tokens");
  assert.equal((await form(f, portalCookie, { revoke:entry.rows[0].id })).status, 303);
  assert.equal((await ending)[0],1008);
  assert.equal(await rejection(socket(f, appHost, auth(pat))), 401);

});

test("MCP uses ToolBus access, signed internal calls and per-request revocation", { skip: !hasDatabase }, async (t) => {
  const f = await fixture();
  t.after(() => f.close());
  const cookie = await login(f);
  const token = await issue(f, cookie, "mcp:read");
  const call = (method, params, headers = {}) => request(f.port, host, "/mcp", { method:"POST",
    headers:{ "content-type":"application/json", accept:"application/json, text/event-stream", ...headers },
    body:JSON.stringify({ jsonrpc:"2.0", id:1, method, params }) });
  assert.equal((await call("tools/list", {}, { cookie, origin:origin() })).status, 401);
  assert.equal((await call("tools/list", {}, { ...auth(token), origin:origin("foreign.test") })).status, 403);
  const initialized = await call("initialize", { protocolVersion:"2025-11-25", capabilities:{},
    clientInfo:{ name:"fixture", version:"1" } }, auth(token));
  assert.equal(initialized.status, 200);
  const headers = { ...auth(token), "mcp-session-id": initialized.headers.get("mcp-session-id"),
    "mcp-protocol-version":"2025-11-25" };
  assert.ok(headers["mcp-session-id"]);
  const listed = await (await call("tools/list", {}, headers)).json();
  assert.ok(listed.result.tools.some((tool) => tool.name === "probe_read_note"));
  assert.ok(!listed.result.tools.some((tool) => tool.name === "probe_write_note"));
  const denied = await (await call("tools/call", { name:"probe_write_note", arguments:{} }, headers)).json();
  assert.ok(denied.error || denied.result?.isError);
  const allowed = await (await call("tools/call", { name:"probe_read_note", arguments:{} }, headers)).json();
  assert.equal(allowed.result.content[0].text, "note");
  assert.equal(f.toolCalls.length, 1);
  assert.equal(f.toolCalls[0].headers.authorization, undefined);
  assert.ok(f.toolCalls[0].headers["x-everyapp-identity"]);
  assert.equal((await request(f.port, appHost, "/__everyapp/tools/list", { method:"POST", headers:auth(await issue(f, cookie)) })).status, 404);
  await f.revoke();
  assert.equal((await call("tools/list", {}, headers)).status, 403);
});

test("private AI binding checks signed audience, provider and model policy, request quotas and grants", { skip: !hasDatabase }, async (t) => {
  const f = await fixture();
  t.after(() => f.close());
  const cookie = await login(f, appHost);
  assert.equal((await request(f.port, appHost, "/", { headers:{cookie} })).status, 200);
  const token = f.received.at(-1).headers["x-everyapp-identity"];
  const ai = (provider, route, payload, headers={}, name=appHost, port=f.aiPort) =>
    request(port, port === f.aiPort ? "127.0.0.1" : name, "/api/ai/" + provider + "/v1/" + route, { method:"POST",
      body:JSON.stringify(payload), headers:{ "content-type":"application/json", "x-ard-app-host":name, ...headers } });
  const sample = { model:"default", messages:[{ role:"user", content:"fixture" }], max_tokens: 90000, store:true,
    metadata:{ test:"not forwarded" } };
  const id = { "x-everyapp-identity":token };
  assert.equal((await ai("default","chat/completions", sample)).status, 401);
  assert.equal((await ai("default","chat/completions", sample, id, "other." + host)).status, 401);
  assert.equal((await ai("default","chat/completions", sample, { ...id, cookie })).status, 403);
  assert.equal((await ai("openai","chat/completions", { ...sample, model:"unapproved" }, id)).status, 403);
  assert.equal((await ai("openai","files", {}, id)).status, 404);
  assert.equal((await ai("default","chat/completions", sample, { ...id, origin:origin(appHost) }, appHost, f.port)).status, 404);
  const answer = await ai("default","chat/completions", sample, { ...id, authorization:"Bearer untrusted", "x-custom":"drop" });
  assert.deepEqual(await answer.json(), { stub:true });
  assert.equal(answer.headers.get("x-ignored"), null);
  const { target, request: forwarded } = f.aiCalls[0];
  assert.equal(target, "https://api.openai.com/v1/chat/completions");
  assert.deepEqual(forwarded.headers, { "content-type":"application/json", authorization:"Bearer fixture-provider-key" });
  assert.deepEqual(JSON.parse(forwarded.body), {
    model:"fixture-model", messages:sample.messages, max_completion_tokens:1024, store:false, stream:false });
  assert.equal((await ai("default","embeddings", { input:"text" }, id)).status, 200);
  assert.equal((await ai("default","embeddings", { input:"text" }, id)).status, 429);
  const portalCookie = await login(f);
  const pat = await issue(f, portalCookie);
  assert.equal((await request(f.port, appHost, "/", { headers:auth(pat) })).status, 200);
  const patIdentity = { "x-everyapp-identity":f.received.at(-1).headers["x-everyapp-identity"] };
  const entry = await f.pool.query("SELECT id FROM personal_tokens");
  assert.equal((await form(f, portalCookie, { revoke:entry.rows[0].id })).status, 303);
  assert.equal((await ai("default","chat/completions", sample, patIdentity)).status, 401);
  await f.revoke();
  assert.equal((await ai("default","chat/completions", sample, id)).status, 403);
});
