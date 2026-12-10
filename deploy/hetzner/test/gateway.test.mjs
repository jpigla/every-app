import { test } from "node:test";
import assert from "node:assert/strict";
import { jwtVerify } from "jose";
import { application, parseApps } from "../dist/gateway.mjs";
import { safeReturn } from "../src/oidc.mjs";
import { appHost, fixture, hasDatabase, host, request } from "./fixture.mjs";

test("rejects open returns and unsafe registry entries, no OIDC means no access", async () => {
  for (const address of ["//evil.test", "/\\evil.test", "https://evil.test", "/_ard/login"]) {
    assert.equal(safeReturn("https://" + host, address), "/");
  }
  assert.equal(safeReturn("https://" + host, "/saved?q=1"), "/saved?q=1");
  assert.throws(() => parseApps(host, '[{"id":"probe","name":"Probe","target":"file:///etc/"}]'));
  assert.throws(() => parseApps(host, '[{"id":"probe","name":"Probe","target":"http://public.example.test/"}]'));
  const app = application({ baseHost: host, apps: new Map(), settings: null });
  assert.equal((await app(new Request("https://" + host))).status, 503);
  assert.equal((await app(new Request("https://anything.example.test"))).status, 404);
});

test("OIDC, host sessions, signed identity and immediate revocation against PostgreSQL", { skip: !hasDatabase }, async (t) => {
  const f = await fixture();
  t.after(() => f.close());
  const get = (...args) => request(f.port, ...args);
  async function begin(hostname, path = "/_ard/login") {
    const start = await get(hostname, path, { headers: { accept: "text/html" } });
    assert.equal(start.status, 303);
    const cookie = start.headers.getSetCookie()[0];
    assert.match(cookie, /Secure; HttpOnly; SameSite=Lax/);
    const callback = new URL(f.authorize(start.headers.get("location")));
    return { path: callback.pathname + callback.search, cookie: cookie.split(";")[0] };
  }
  const callback = (hostname, { path, cookie }) => get(hostname, path, { headers: { cookie } });
  async function session(hostname) {
    const result = await callback(hostname, await begin(hostname));
    assert.equal(result.status, 303);
    return result.headers.getSetCookie()[0].split(";")[0];
  }

  assert.equal((await get("127.0.0.1", "/health")).status, 200);
  assert.equal((await get("unknown." + host, "/", { headers: { "x-forwarded-host": appHost } })).status, 404);
  assert.equal((await get(appHost, "/", { headers: { "x-everyapp-identity": "forged" } })).status, 401);
  assert.equal(f.received.length, 0);

  const first = await begin(host);
  assert.equal((await callback(appHost, first)).status, 400);
  assert.equal((await callback(host, { ...first, cookie: "" })).status, 400);
  assert.equal((await callback(host, first)).status, 303);
  assert.equal((await callback(host, first)).status, 400);
  f.claims({ nonce: "wrong" });
  assert.equal((await callback(host, await begin(host))).status, 401);
  f.claims({ email_verified: false });
  assert.equal((await callback(host, await begin(host))).status, 403);
  f.claims({});
  f.badSignature(true);
  assert.equal((await callback(host, await begin(host))).status, 401);
  f.badSignature(false);

  const portalCookie = await session(host);
  assert.match(await (await get(host, "/", { headers: { cookie: portalCookie } })).text(), /Probe/);
  assert.equal((await get(appHost, "/", { headers: { cookie: portalCookie } })).status, 401);

  const cookie = await session(appHost);
  const served = await get(appHost, "/a?b=c", { headers: { cookie, "x-everyapp-identity": "forged", "cf-access-jwt-assertion": "forged" } });
  assert.match(await served.text(), /EveryApp-Identität.*bestätigt/);
  assert.equal(served.headers.get("set-cookie"), null);
  assert.equal(served.headers.get("clear-site-data"), null);
  assert.equal(served.headers.get("cache-control"), "no-store");
  assert.equal(f.received[0].path, "/a?b=c");
  const sent = f.received[0].headers;
  assert.equal(sent.cookie, undefined);
  assert.equal(sent["cf-access-jwt-assertion"], undefined);
  const { payload } = await jwtVerify(sent["x-everyapp-identity"], f.publicKey,
    { issuer: "https://" + host, audience: "every-ard-probe", algorithms: ["RS256"] });
  assert.equal(payload.sub, "test-subject");
  await assert.rejects(jwtVerify(sent["x-everyapp-identity"], f.publicKey, { audience: "every-ard-other" }));
  assert.equal((await get(appHost, "/", { method: "POST", headers: { cookie, origin: "https://" + host } })).status, 403);
  assert.equal((await get(appHost, "/", { headers: { cookie: cookie + "; " + cookie } })).status, 401);

  await f.revoke();
  assert.equal((await get(appHost, "/", { headers: { cookie } })).status, 403);
  assert.doesNotMatch(await (await get(host, "/", { headers: { cookie: portalCookie } })).text(), />Probe</);
  assert.equal(f.received.length, 1);
  await f.grant();
  await f.restartGateway();
  assert.equal((await get(appHost, "/", { headers: { cookie } })).status, 200);
  assert.equal((await get(host, "/_ard/logout", { method: "POST", headers: { cookie: portalCookie, origin: "https://" + host } })).status, 303);
  assert.equal((await get(appHost, "/", { headers: { cookie } })).status, 401);
  const fresh = await session(appHost);
  await f.disable();
  assert.equal((await get(appHost, "/", { headers: { cookie: fresh } })).status, 401);
  assert.equal((await request(f.backendPort, "127.0.0.1", "/", { headers: { cookie } })).status, 401);
  assert.equal((await callback(host, await begin(host))).status, 403);
});
