import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { jwtVerify } from "jose";
import { fixture, host, issuer, request, hasDatabase } from "./fixture.mjs";
import { parseMcpRedirects } from "../src/mcp-oauth.mjs";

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

  const grant = await approve(auth, consent);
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
  await f.restartGateway({ newRedirects: [] });
  assert.equal((await revoke(trusted)).status, 200);
  await f.restartGateway({ newRedirects: [callback] });
  await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,'test-subject')", [issuer]);
  assert.equal((await invoke()).status, 401);
});
