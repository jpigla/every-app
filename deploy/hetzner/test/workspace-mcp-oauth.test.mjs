import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { jwtVerify } from "jose";
import { fixture, host, issuer, request, hasDatabase } from "./fixture.mjs";
import { parseMcpRedirects } from "../src/workspace-mcp-oauth.mjs";

const origin = "https://" + host;
const callback = "https://client.example.test/oauth/callback";
const verifier = "v".repeat(43);
const pkce = createHash("sha256").update(verifier).digest("base64url");
const tokenFor = (char) => char.repeat(43);
const cookie = (token) => ({ cookie: "__Host-ard_session=" + token });
const jsonPost = (value) => ({ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(value) });
const formPost = (value, headers = {}) => ({ method: "POST", headers: {
  "content-type": "application/x-www-form-urlencoded", ...headers,
}, body: new URLSearchParams(value).toString() });

test("MCP registration callback policy only admits exact canonical HTTPS and literal loopback", () => {
  for (const uri of ["http://localhost:3000/callback", "https://user@client.example.test/callback",
    "https://client.example.test/callback#fragment", "https://client.example.test/callback?a=b",
    "https://CLIENT.example.test/callback"]) {
    assert.throws(() => parseMcpRedirects(JSON.stringify([uri])));
  }
  assert.deepEqual(parseMcpRedirects(JSON.stringify([callback, "http://127.0.0.1:8080/oauth"])),
    [callback, "http://127.0.0.1:8080/oauth"]);
});

test("MCP OAuth discovery, SSO consent, PKCE, read scope and revocation", { skip: !hasDatabase }, async (t) => {
  const f = await fixture({ mcpRedirects: [callback] });
  t.after(() => f.close());
  const call = (path, opts) => request(f.port, host, path, opts);
  const challenge = await call("/mcp");
  assert.equal(challenge.status, 401);
  assert.match(challenge.headers.get("www-authenticate"), /oauth-protected-resource\/mcp/);
  const resource = await (await call("/.well-known/oauth-protected-resource/mcp")).json();
  assert.equal(resource.resource, origin + "/mcp");
  assert.deepEqual(resource.authorization_servers, [origin]);
  const metadata = await (await call("/.well-known/oauth-authorization-server")).json();
  assert.deepEqual(metadata.code_challenge_methods_supported, ["S256"]);
  const register = new URL(metadata.registration_endpoint).pathname;
  assert.equal((await call(register, jsonPost({ redirect_uris: [callback + "/extra"] }))).status, 400);
  const registration = await call(register, jsonPost({ redirect_uris: [callback], token_endpoint_auth_method: "none" }));
  assert.equal(registration.status, 201);
  const { client_id } = await registration.json();
  const authorization = (scope) => new URL(metadata.authorization_endpoint).pathname + "?" + new URLSearchParams({
    client_id, redirect_uri: callback, code_challenge: pkce, code_challenge_method: "S256",
    response_type: "code", state: "client-state", scope, resource: resource.resource,
  });
  const auth = authorization("mcp:read");
  await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,'test-subject')", [issuer]);
  const begin = await call(auth);
  const loginCallback = new URL(f.authorize(begin.headers.get("location")));
  const login = await call(loginCallback.pathname + loginCallback.search, {
    headers: { cookie: begin.headers.getSetCookie().map((entry) => entry.split(";")[0]).join("; ") },
  });
  assert.equal(login.status, 303);
  assert.equal(login.headers.get("location"), auth);
  const trusted = { cookie: login.headers.getSetCookie()[0].split(";")[0] };
  await f.pool.query("INSERT INTO members(issuer,subject) VALUES ($1,'other')", [issuer]);
  await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,'other')", [issuer]);
  const other = cookie(tokenFor("y"));
  await f.db.openSession(tokenFor("y"), issuer, "other", "other@example.test", host);

  assert.equal((await call(auth + "&resource=https://other.example.test/mcp", { headers: trusted })).status, 400);
  const getConsent = async (path) => {
    const page = await call(path, { headers: trusted });
    assert.equal(page.status, 200);
    return /name="consent" value="([^"]+)"/.exec(await page.text())[1];
  };
  const consent = await getConsent(auth);
  const approve = (path, tag, access = trusted, extra = {}) => call(path,
    formPost({ accept: "yes", consent: tag }, { ...access, origin, ...extra }));
  assert.equal((await approve(auth, consent, other)).status, 400);
  assert.equal((await approve(authorization("mcp:write"), consent)).status, 400);
  assert.equal((await approve(auth, consent, trusted, { origin: "https://other.example.test" })).status, 403);
  const denied = await call(auth, formPost({ accept: "no", consent }, { ...trusted, origin }));
  assert.equal(new URL(denied.headers.get("location")).searchParams.get("error"), "access_denied");

  assert.equal((await approve(auth, consent)).status, 400);
  const grant = await approve(auth, await getConsent(auth));
  const location = new URL(grant.headers.get("location"));
  assert.equal(location.origin + location.pathname, callback);
  assert.equal(location.searchParams.get("state"), "client-state");
  assert.equal(location.searchParams.get("iss"), origin);
  const code = location.searchParams.get("code");
  const swap = (overrides = {}) => call(new URL(metadata.token_endpoint).pathname, formPost({
    grant_type: "authorization_code", client_id, redirect_uri: callback, resource: resource.resource,
    code, code_verifier: verifier, ...overrides,
  }));
  assert.equal((await swap({ code_verifier: "n".repeat(43) })).status, 400);
  assert.equal((await swap({ resource: "https://other.example.test/mcp" })).status, 400);
  const exchanges = await Promise.all([swap(), swap()]);
  assert.deepEqual(exchanges.map((result) => result.status).sort(), [200, 400]);
  const { access_token, scope } = await exchanges.find((result) => result.ok).json();
  assert.equal(scope, "mcp:read");
  const { rows } = await f.pool.query("SELECT secret_hash FROM openseo_mcp_oauth_grants");
  assert.equal(rows.length, 1);
  assert.match(rows[0].secret_hash, /^[a-f0-9]{64}$/);

  const bearer = { authorization: `Bearer ${access_token}` };
  const invoke = (headers = {}) => call("/mcp", { headers: { ...bearer, ...headers } });
  assert.equal((await invoke({ ...trusted })).status, 401);
  await invoke();
  const forwarded = f.received.at(-1).headers;
  const jwt = await jwtVerify(forwarded["x-everyapp-identity"], f.publicKey, {
    issuer: origin, audience: "every-ard-openseo", algorithms: ["RS256"],
  });
  assert.equal(forwarded.authorization, undefined);
  assert.equal(jwt.payload.sub, "test-subject");
  assert.match(jwt.payload.act.sub, /^oauth:/);
  assert.deepEqual(jwt.payload.scopes, ["mcp", "mcp:read"]);

  const revoke = (access) => call("/_ard/openseo-mcp?revoke-oauth=1", { method: "POST", headers: { ...access, origin } });
  assert.equal((await revoke(other)).status, 200);
  assert.notEqual((await invoke()).status, 401);
  await f.pool.query("DELETE FROM app_grants WHERE app_id='openseo' AND subject='test-subject'");
  assert.equal((await invoke()).status, 401);
  assert.equal((await call("/_ard/openseo-mcp", { method: "POST", headers: { ...trusted, origin } })).status, 403);
  await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,'test-subject')", [issuer]);
  const pending = await getConsent(auth);
  await f.pool.query("DELETE FROM app_grants WHERE app_id='openseo' AND subject='test-subject'");
  await f.restartGateway({ newRedirects: [] });
  assert.equal((await revoke(trusted)).status, 200);
  await f.restartGateway({ newRedirects: [callback] });
  await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,'test-subject')", [issuer]);
  assert.equal((await invoke()).status, 401);
  assert.equal((await approve(auth, pending)).status, 400);
});

test("loopback ports bind at code exchange, offline refresh rotates and detects replay", { skip: !hasDatabase }, async (t) => {
  const local = "http://127.0.0.1:39101/oauth";
  const f = await fixture({ mcpRedirects: [callback, "http://127.0.0.1/oauth", "http://[::1]/oauth"] });
  t.after(() => f.close());
  await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,'test-subject')", [issuer]);
  const sid = tokenFor("q");
  await f.db.openSession(sid, issuer, "test-subject", "fixture@example.test", host);
  const call = (path, opts) => request(f.port, host, path, opts);
  const register = (uri) => call("/_ard/openseo-mcp/register", jsonPost({ redirect_uris: [uri] }));
  for (const uri of ["http://localhost:39101/oauth", "http://127.0.0.2:39101/oauth", "http://127.0.0.1:39101/wrong",
    "http://127.0.0.1:22/oauth", "http://127.0.0.1/oauth", "http://2130706433:39101/oauth", "http://127.0.0.1:39101/oauth?x=x"]) {
    assert.equal((await register(uri)).status, 400);
  }
  assert.equal((await register("http://[::1]:40543/oauth")).status, 201);
  const { client_id } = await (await register(local)).json();
  assert.equal((await (await register("http://127.0.0.1:39102/oauth")).json()).client_id, client_id);
  const authorization = "/mcp/authorize?" + new URLSearchParams({
    client_id, redirect_uri: local, response_type: "code", state: "offline",
    code_challenge_method: "S256", code_challenge: pkce, scope: "mcp:read offline_access",
  });
  const approve = async (offline) => {
    const page = await call(authorization, { headers: cookie(sid) });
    assert.equal(page.status, 200);
    const consent = /name="consent" value="([^"]+)"/.exec(await page.text())[1];
    const reply = await call(authorization, formPost({ accept: "yes", consent, ...(offline ? { offline: "yes" } : {}) },
      { ...cookie(sid), origin }));
    const redirect = new URL(reply.headers.get("location"));
    assert.equal(redirect.origin + redirect.pathname, local);
    return redirect.searchParams.get("code");
  };
  const token = (params) => call("/_ard/openseo-mcp/token", formPost({ client_id, ...params }));
  const exchange = (code, uri = local) => token({
    grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: uri,
  });
  const online = await (await exchange(await approve(false))).json();
  assert.equal(online.refresh_token, undefined);
  const code = await approve(true);
  assert.equal((await exchange(code, "http://127.0.0.1:39102/oauth")).status, 400);
  const first = await (await exchange(code)).json();
  assert.equal(first.scope, "mcp:read offline_access");
  assert.match(first.refresh_token, /^ardrefresh_/);
  const rotate = (old, overrides = {}) => token({ grant_type: "refresh_token", refresh_token: old, ...overrides });
  const access = (value) => call("/mcp", { headers: { authorization: `Bearer ${value}` } });
  assert.equal((await rotate(first.refresh_token)).status, 429);
  await f.pool.query("UPDATE openseo_mcp_refresh SET rotate_after=now()");
  assert.equal((await rotate(first.refresh_token, { scope: "mcp:write offline_access" })).status, 400);
  const otherClient = (await (await register(callback)).json()).client_id;
  assert.equal((await rotate(first.refresh_token, { client_id: otherClient })).status, 400);
  const second = await (await rotate(first.refresh_token)).json();
  assert.equal(second.scope, first.scope);
  assert.notEqual(second.refresh_token, first.refresh_token);
  assert.equal((await access(first.access_token)).status, 401);
  assert.equal((await access(second.access_token)).status, 200);
  assert.equal((await rotate(first.refresh_token)).status, 400);
  assert.equal((await rotate(second.refresh_token)).status, 400);
  assert.equal((await access(second.access_token)).status, 401);
  const fresh = await (await exchange(await approve(true))).json();
  await f.pool.query("UPDATE openseo_mcp_refresh SET rotate_after=now()");
  const raced = await Promise.all([rotate(fresh.refresh_token), rotate(fresh.refresh_token)]);
  assert.deepEqual(raced.map((result) => result.status).sort(), [200, 400]);
  const lostFamily = await raced.find((result) => result.ok).json();
  assert.equal((await access(lostFamily.access_token)).status, 401);
  const stillOnline = await access(online.access_token);
  assert.equal(stillOnline.status, 200);
  const untilRevoked = await (await exchange(await approve(true))).json();
  await f.pool.query("UPDATE openseo_mcp_refresh SET rotate_after=now()");
  const [rotation, revoked] = await Promise.all([
    rotate(untilRevoked.refresh_token),
    call("/_ard/openseo-mcp?revoke-oauth=1", { method: "POST", headers: { ...cookie(sid), origin } }),
  ]);
  assert.equal(revoked.status, 200);
  assert([200, 400].includes(rotation.status));
  if (rotation.ok) assert.equal((await access((await rotation.json()).access_token)).status, 401);
  assert.equal((await access(untilRevoked.access_token)).status, 401);
  assert.equal((await rotate(untilRevoked.refresh_token)).status, 400);
});

test("independent app-bound and workspace OAuth authorities coexist at the same MCP resource",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture({ mcpRedirects: [callback], workspaceMcp: true,
      mcpClients: [{ id: "pinned-client", app: "probe", name: "Probe client", redirects: [callback] }] });
    t.after(() => f.close());
    const get = async (path) => {
      const result = await request(f.port, host, path);
      assert.equal(result.status, 200);
      return result.json();
    };
    const resource = await get("/.well-known/oauth-protected-resource/mcp");
    assert.deepEqual(resource.authorization_servers, [origin + "/mcp-auth", origin]);
    const workspace = await get("/.well-known/oauth-authorization-server/mcp-auth");
    assert.equal(workspace.issuer, origin + "/mcp-auth");
    assert(workspace.grant_types_supported.includes("refresh_token"));
    const pinned = await get("/.well-known/oauth-authorization-server");
    assert.equal(pinned.issuer, origin);
    assert.equal(pinned.registration_endpoint, undefined);
  });
