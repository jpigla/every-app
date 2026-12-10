import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { parseApps, parseMcpClients } from "../dist/gateway.mjs";
import { appHost, fixture, hasDatabase, host, issuer, request } from "./fixture.mjs";

const base = "https://" + host;
const resource = base + "/mcp";
const metadata = "/.well-known/oauth-protected-resource/mcp";
const authorizePath = "/oauth/mcp/authorize";
const redirectUri = "http://127.0.0.1:8123/callback";
const registrations = [
  { id:"reader", app:"probe", name:"Client <reader>", redirects:[redirectUri] },
  { id:"writer", app:"probe", name:"Writer", redirects:[redirectUri], write:true },
];
const digest = (token,encoding = "hex") => createHash("sha256").update(token).digest(encoding);

test("MCP OAuth client configuration pins one tool app and exact HTTPS or numeric loopback redirects", () => {
  const apps = parseApps(host,'[{"id":"probe","name":"Probe","target":"http://10.1.1.1","tools":true}]');
  assert.equal(parseMcpClients(JSON.stringify(registrations),apps).size,2);
  for (const redirects of [["http://example.test/a"],["http://localhost:8123/a"],["https://a.example.test/a#fragment"],
    ["https://a.example.test/a?code=x"],["https://user@a.example.test/a"],["https://a.example.test/*#x"]]) {
    assert.throws(() => parseMcpClients(JSON.stringify([{ ...registrations[0], redirects }]),apps));
  }
  assert.throws(() => parseMcpClients(JSON.stringify([{ ...registrations[0], app:"missing" }]),apps));
});

test("MCP OAuth issues only app-bound one-use PKCE grants with consent and current access", { skip: !hasDatabase }, async (t) => {
  const f = await fixture({mcpClients:registrations});
  t.after(() => f.close());
  function send(path, options) { return request(f.port, host, path, options); }
  async function browser(path, name="test-subject") {
    f.claims({sub:name});
    const started = await send(path);
    assert.equal(started.status,303);
    const callback = new URL(f.authorize(started.headers.get("location")));
    const result = await send(callback.pathname+callback.search,{headers:{cookie:started.headers.getSetCookie()[0].split(";")[0]}});
    f.claims({});
    assert.equal(result.status,303);
    return {cookie:result.headers.getSetCookie()[0].split(";")[0], returned:result.headers.get("location")};
  }
  function form(path, params, headers={}) {
    return send(path,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",...headers},
      body:new URLSearchParams(params).toString()});
  }
  function mcp(token) {
    return send("/mcp",{method:"POST",headers:{
      "content-type":"application/json",accept:"application/json, text/event-stream",...(token ? {authorization:"Bearer "+token}:{}),
    },body:JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-11-25",
      capabilities:{},clientInfo:{name:"fixture",version:"1"}}})});
  }
  const denied = await mcp();
  assert.equal(denied.status,401);
  assert.match(denied.headers.get("www-authenticate"), /oauth-protected-resource\/mcp/);
  assert.deepEqual((await (await send(metadata)).json()).authorization_servers,[base]);
  assert.equal((await (await send("/.well-known/oauth-authorization-server")).json()).issuer,base);

  const verifier = randomBytes(32).toString("base64url");
  const parameters = {response_type:"code",client_id:"reader",redirect_uri:redirectUri,
    code_challenge:digest(verifier,"base64url"),code_challenge_method:"S256",state:"example",
    scope:"mcp:read",resource};
  const consentPath = authorizePath+"?"+new URLSearchParams(parameters);
  for (const changes of [{redirect_uri:"https://another.example.test/callback"}, {resource:base+"/other"},
    {code_challenge_method:"plain"}, {client_id:"unknown"}, {scope:"mcp:read mcp:write"}]) {
    assert.equal((await send(authorizePath+"?"+new URLSearchParams({...parameters,...changes}))).status,400);
  }
  const {cookie,returned} = await browser(consentPath);
  const browserHeaders = {cookie,origin:base};
  assert.equal(returned,consentPath);
  const html = await (await send(returned,{headers:{cookie}})).text();
  assert.match(html, /Client &lt;reader&gt;/);
  assert.doesNotMatch(html, /emcode_/);
  assert.equal((await form(authorizePath,{...parameters,decision:"allow"},{cookie,origin:"https://foreign.test"})).status,403);
  const decline = await form(authorizePath,{...parameters,decision:"deny"},browserHeaders);
  assert.equal(new URL(decline.headers.get("location")).searchParams.get("error"),"access_denied");

  async function grant(params = parameters) {
    const accepted = await form(authorizePath,{...params,decision:"allow"},browserHeaders);
    assert.equal(accepted.status,303);
    const target = new URL(accepted.headers.get("location"));
    assert.equal(target.searchParams.get("state"),params.state);
    assert.equal(target.searchParams.get("iss"),base);
    const code = target.searchParams.get("code");
    assert.ok(code);
    const {rows} = await f.pool.query("SELECT digest FROM mcp_oauth_codes WHERE digest=$1",[digest(code)]);
    assert.equal(rows[0]?.digest,digest(code));
    return {client_id:params.client_id,grant_type:"authorization_code",code,code_verifier:verifier,redirect_uri:redirectUri,resource};
  }
  const exchange = (data) => form("/oauth/mcp/token",data);
  const code = await grant();
  for (const changes of [{resource:base+"/other"}, {code_verifier:"a".repeat(43)},{client_id:"writer"}]) {
    assert.equal((await exchange({...code,...changes})).status,400);
  }
  const both = await Promise.all([exchange(code),exchange(code)]);
  assert.deepEqual(both.map((r)=>r.status).sort(),[200,400]);
  const issued = await both.find((r)=>r.ok).json();
  assert.equal(issued.scope,"mcp:read");
  assert.match(issued.access_token,/^eomcp_[\w-]{43}$/);
  const initialized = await mcp(issued.access_token);
  assert.equal(initialized.status,200);
  const call = (name) => send("/mcp",{method:"POST",headers:{
    "content-type":"application/json", accept:"application/json, text/event-stream",
    authorization:"Bearer "+issued.access_token, "mcp-session-id":initialized.headers.get("mcp-session-id"),
    "mcp-protocol-version":"2025-11-25",
  },body:JSON.stringify({jsonrpc:"2.0",id:2,method:"tools/call",params:{name,arguments:{}}})});
  const read = await (await call("probe_read_note")).json();
  assert.equal(read.result.content[0].text,"note");
  const write = await (await call("probe_write_note")).json();
  assert.ok(write.error || write.result?.isError);
  const signed = f.toolCalls.at(-1).headers["x-everyapp-identity"];
  const ai = () => request(f.aiPort,"127.0.0.1","/api/ai/default/v1/embeddings",{method:"POST",
    headers:{"content-type":"application/json","x-ard-app-host":appHost,"x-everyapp-identity":signed},body:'{"input":"fixture"}'});
  assert.equal((await ai()).status,200);
  assert.equal((await request(f.port,appHost,"/",{headers:{authorization:"Bearer "+issued.access_token}})).status,401);
  const listed = await send("/_ard/mcp-connections",{headers:{cookie}});
  const content = await listed.text();
  assert.match(content,/Client &lt;reader&gt;/);
  assert.ok(!content.includes(issued.access_token));
  const {rows:[saved]} = await f.pool.query("SELECT id,digest FROM mcp_oauth_tokens");
  assert.equal(saved.digest,digest(issued.access_token));
  await f.pool.query("INSERT INTO members VALUES ($1,'other-subject')",[issuer]);
  const other = await browser("/_ard/login","other-subject");
  assert.equal((await form("/_ard/mcp-connections",{id:saved.id},{cookie:other.cookie,origin:base})).status,404);
  assert.equal((await form("/oauth/mcp/revoke",{token:issued.access_token,client_id:"writer"})).status,200);
  assert.equal((await mcp(issued.access_token)).status,200);
  await f.revoke();
  assert.equal((await mcp(issued.access_token)).status,403);
  await f.grant();
  assert.equal((await form("/_ard/mcp-connections",{id:saved.id},browserHeaders)).status,303);
  assert.equal((await mcp(issued.access_token)).status,401);
  assert.equal((await ai()).status,401);
  const written = await (await exchange(await grant({...parameters,client_id:"writer",scope:"mcp:read mcp:write"}))).json();
  assert.equal(written.scope,"mcp:read mcp:write");
  assert.equal((await form("/oauth/mcp/revoke",{token:written.access_token,client_id:"writer"})).status,200);
  assert.equal((await mcp(written.access_token)).status,401);
  const fresh = await (await exchange(await grant())).json();
  const outstanding = await grant();
  await f.disable();
  await f.pool.query("UPDATE members SET enabled=true");
  assert.equal((await mcp(fresh.access_token)).status,401);
  assert.equal((await exchange(outstanding)).status,400);
});
