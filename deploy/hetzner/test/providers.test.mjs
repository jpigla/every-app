import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SignJWT } from "jose";
import { createProviderProxy, parseProviderSettings, PROVIDER_PREFIX } from "../dist/providers.mjs";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const issuer = "https://portal.example.test";
const audience = "every-ard-openseo";
const token = "d".repeat(64);
const dataPath = "/api/integrations/dataforseo/api.dataforseo.com/v3/keywords_data/google_ads/search_volume/live";
const modelsPath = "/api/ai/openrouter/api/v1/chat/completions";

function identity({ aud = audience, org = "ard", sub = "member", exp = "1m" } = {}) {
  return new SignJWT({
    typ: "user", channel: "web", email: "fixture@example.test",
    org_id: org, org_role: "member", actor: { sub }, scopes: [],
  }).setIssuer(issuer).setAudience(aud).setSubject(sub).setJti("test")
    .setProtectedHeader({ alg: "RS256", kid: "everyapp-identity" })
    .setIssuedAt().setExpirationTime(exp).sign(privateKey);
}

const makeRequest = (path, { headers = {}, method = "POST", authority = token, body = "{}" } = {}) =>
  new Request(issuer + PROVIDER_PREFIX + path, {
    method,
    headers: { authorization: `Bearer ${authority}`, "content-type": "application/json", ...headers },
    body: method === "POST" ? body : undefined,
  });

function fixture(values = {}, providerResponse = () => Response.json({ tasks: [] })) {
  const calls = [];
  let allowed = true;
  const proxy = createProviderProxy({
    values: parseProviderSettings(JSON.stringify({ token, ...values })), issuer, audience,
    publicKeys: [publicKey.export({ type: "spki", format: "pem" })],
    mayOpen: (sub) => allowed && sub === "member",
    fetchUpstream: async (target, options) => {
      calls.push({ target: target.href, ...options });
      return providerResponse();
    },
  });
  return { proxy, calls, revoke: () => { allowed = false; } };
}

test("forwards a signed member call, injects only the gateway's provider credential", async () => {
  const { proxy, calls, revoke } = fixture({ DATAFORSEO_API_KEY: "fixture:secret" });
  const headers = { "x-everyapp-identity": await identity(), "x-provider-auth": "never-forward" };
  const result = await proxy(makeRequest(dataPath, { headers }));
  assert.deepEqual(await result.json(), { tasks: [] });
  assert.equal(calls[0].target, "https://api.dataforseo.com/v3/keywords_data/google_ads/search_volume/live");
  assert.equal(calls[0].headers.get("authorization"), `Basic ${Buffer.from("fixture:secret").toString("base64")}`);
  for (const name of ["x-provider-auth", "x-everyapp-identity", "cookie"]) assert.equal(calls[0].headers.has(name), false);
  assert.equal(calls[0].redirect, "manual");
  revoke();
  assert.equal((await proxy(makeRequest(dataPath, { headers }))).status, 403);
  assert.equal(calls.length, 1);
});

test("rejects a wrong app, org, forged identity, and claimed background user", async () => {
  const { proxy, calls } = fixture({ DATAFORSEO_API_KEY: "fixture:secret" });
  for (const [jwt, status] of [
    ["fake", 401], [await identity({ aud: "every-ard-probe" }), 401],
    [await identity({ exp: "0s" }), 401], [await identity({ org: "other" }), 403],
    [await identity({ sub: "out-of-scope" }), 403],
  ]) {
    assert.equal((await proxy(makeRequest(dataPath, { headers: { "x-everyapp-identity": jwt } }))).status, status);
  }
  assert.equal((await proxy(makeRequest(dataPath, { headers: { "x-everyapp-user": "someone" } }))).status, 403);
  assert.equal(calls.length, 0);
});

test("rejects browser ambient credentials before taking the background branch", async () => {
  const { proxy, calls } = fixture();
  for (const options of [{ authority: "bad" }, { headers: { origin: issuer } }, { headers: { cookie: "session=test" } }]) {
    assert.equal((await proxy(makeRequest(dataPath, options))).status, 401);
  }
  assert.equal(calls.length, 0);
});

test("reports unconfigured providers without an upstream call and denies unknown routes", async () => {
  const { proxy, calls } = fixture();
  const status = await proxy(makeRequest("/api/integrations/dataforseo", { method: "GET" }));
  assert.equal((await status.json()).ready, false);
  const unknown = await proxy(makeRequest("/api/integrations/google-workspace", { method: "GET" }));
  assert.equal((await unknown.json()).requested, false);
  const direct = await proxy(makeRequest(dataPath));
  assert.equal(direct.headers.get("x-everyapp-error"), "integration_not_configured");
  for (const path of [
    "/api/integrations/dataforseo/unknown.example.test/v3/",
    "/api/integrations/treg/treg.to/call/other/",
    "/api/ai/openrouter/api/v1/keys",
  ]) assert.equal((await proxy(makeRequest(path))).status, 403);
  assert.equal(calls.length, 0);
});

test("proxies AI streaming for app background work without forwarding upstream cookies", async () => {
  const { proxy, calls } = fixture({ OPENROUTER_API_KEY: "fixture-key" }, () =>
    new Response("data: [DONE]\n\n", { headers: {
      "content-type": "text/event-stream", "set-cookie": "cookie=provider",
    } }));
  const result = await proxy(makeRequest(modelsPath));
  assert.equal(await result.text(), "data: [DONE]\n\n");
  assert.equal(result.headers.get("set-cookie"), null);
  assert.equal(calls[0].target, "https://openrouter.ai/api/v1/chat/completions");
  assert.equal(calls[0].headers.get("authorization"), "Bearer fixture-key");
});

test("does not follow a provider redirect or pass its location to the app", async () => {
  const { proxy, calls } = fixture({ OPENROUTER_API_KEY: "fixture-key" }, () =>
    Response.redirect("https://redirect.example.test/"));
  const result = await proxy(makeRequest(modelsPath));
  assert.equal(result.headers.get("x-everyapp-error"), "provider_redirect_denied");
  assert.equal(result.headers.get("location"), null);
  assert.equal(calls.length, 1);
});

test("rejects oversized provider requests before upstream invocation", async () => {
  const { proxy, calls } = fixture({ OPENROUTER_API_KEY: "fixture-key" });
  assert.equal((await proxy(makeRequest(modelsPath, { body: "a".repeat(2 * 1024 * 1024 + 1) }))).status, 413);
  assert.equal(calls.length, 0);
});

test("uses the configured treg token only for the DataForSEO relay", async () => {
  const { proxy, calls } = fixture({ TREG_API_TOKEN: "fixture-treg" });
  const result = await proxy(makeRequest("/api/integrations/treg/treg.to/call/dataforseo/serp/google/organic/live/advanced"));
  assert.deepEqual(await result.json(), { tasks: [] });
  assert.equal(calls[0].target, "https://treg.to/call/dataforseo/serp/google/organic/live/advanced");
  assert.equal(calls[0].headers.get("x-treg-token"), "fixture-treg");
});

test("the broker cannot reopen account-wide DataForSEO routes", async () => {
  const { proxy, calls } = fixture({ DATAFORSEO_API_KEY: "fixture:secret", TREG_API_TOKEN: "fixture-treg" });
  for (const path of [
    "/api/integrations/dataforseo/api.dataforseo.com/v3/appendix/user_data",
    "/api/integrations/treg/treg.to/call/dataforseo/appendix/user_data",
  ]) assert.equal((await proxy(makeRequest(path, { method: "GET" }))).status, 403);
  assert.equal(calls.length, 0);
});

test("the proxy settles a reported cost before admitting the next call", async () => {
  let total = 0, upstreamCalls = 0;
  const proxy = createProviderProxy({
    values: { token, DATAFORSEO_API_KEY: "fixture:secret" }, issuer, audience,
    admitProvider: async (id, subject) => {
      assert.equal(id, "dataforseo");
      assert.equal(subject, null);
      if (total >= 10_000) return { denied: "app_monthly_cap_exceeded" };
      return { finish: async (micros) => { total += micros; } };
    },
    fetchUpstream: async () => {
      upstreamCalls++;
      return Response.json({ cost: 0.02, tasks: [] });
    },
  });
  const first = await proxy(makeRequest(dataPath));
  assert.equal(first.status, 200);
  assert.deepEqual(await first.json(), { cost: 0.02, tasks: [] });
  assert.equal(total, 20_000);
  const denied = await proxy(makeRequest(dataPath));
  assert.equal(denied.status, 429);
  assert.equal(denied.headers.get("x-everyapp-error"), "app_monthly_cap_exceeded");
  assert.equal(upstreamCalls, 1);
});

test("failed settlement retries accounting without replaying a charged, bodyless provider response", async () => {
  const prices = [];
  let upstreamCalls = 0;
  const proxy = createProviderProxy({
    values: { token, TREG_API_TOKEN: "fixture:token" }, issuer, audience,
    admitProvider: async () => ({ finish: async (micros) => {
      prices.push(micros);
      if (prices.length === 1) throw new Error("temporary fixture error");
    } }),
    fetchUpstream: async () => {
      upstreamCalls++;
      return new Response(null, { status: 429, headers: { "x-treg-cost-micro": "8100" } });
    },
  });
  const result = await proxy(makeRequest("/api/integrations/treg/treg.to/call/dataforseo/v3/keywords_data/google_ads/search_volume/live"));
  assert.equal(result.status, 429);
  assert.deepEqual(prices, [8100,8100]);
  assert.equal(upstreamCalls, 1);
});

test("canceling a streaming response records an unknown charge if usage never arrived", async () => {
  const prices = [];
  const proxy = createProviderProxy({
    values: { token, OPENROUTER_API_KEY: "fixture-token" }, issuer, audience,
    admitProvider: async () => ({ finish: async (micros) => { prices.push(micros); } }),
    fetchUpstream: async () => new Response(new ReadableStream({
      start(controller) { controller.enqueue(Buffer.from('data: {"choices":[]}\n\n')); },
    }), { headers: { "content-type": "text/event-stream" } }),
  });
  const result = await proxy(makeRequest(modelsPath));
  assert.equal(result.status, 200);
  await result.body.cancel();
  assert.deepEqual(prices, [null]);
});

test("the monthly gate applies to Google reads, without counting them as failed price reports", async () => {
  let allowed = true, connected = true, upstreamCalls = 0, tokenReads = 0;
  const prices = [];
  const proxy = createProviderProxy({
    values: { token }, issuer, memberIssuer: "https://id.example.test",
    google: { access: async () => { tokenReads++; return connected ? "google-fixture" : null; } },
    mayOpen: (user) => user === "member",
    admitProvider: async (id, subject) => {
      assert.equal(id, "google-workspace");
      assert.equal(subject, "member");
      return allowed ? { record: async () => prices.push(0) } : { denied: "app_monthly_cap_exceeded" };
    },
    fetchUpstream: async (_url, req) => {
      upstreamCalls++;
      assert.equal(req.headers.get("authorization"), "Bearer google-fixture");
      return Response.json({ siteEntry: [] });
    },
  });
  const call = () => proxy(makeRequest("/api/integrations/google-workspace/www.googleapis.com/webmasters/v3/sites",
    { method: "GET", headers: { "x-everyapp-user": "member" } }));
  assert.equal((await (await call()).json()).siteEntry.length, 0);
  assert.deepEqual(prices, [0]);
  allowed = false;
  const refused = await call();
  assert.equal(refused.status, 429);
  assert.equal(refused.headers.get("x-everyapp-error"), "app_monthly_cap_exceeded");
  assert.equal(upstreamCalls, 1);
  assert.equal(tokenReads, 1);
  allowed = true;
  connected = false;
  assert.equal((await call()).status, 401);
  assert.deepEqual(prices, [0]);
  assert.equal(upstreamCalls, 1);
});

test("the cap blocks Context but never admits Map Tiles into the OpenSEO dollar ledger", async () => {
  const calls = [];
  const proxy = createProviderProxy({ values: { token, GOOGLE_MAPS_API_KEY: "maps-key", CONTEXT_API_KEY: "context-key" },
    issuer, admitProvider: async (id) => {
      assert.equal(id, "context");
      return { denied: "app_monthly_cap_exceeded" };
    },
    fetchUpstream: async (url) => {
      calls.push(url.hostname);
      return Response.json({ session: "maps-fixture" });
    },
  });
  assert.equal((await proxy(makeRequest("/api/integrations/context/api.context.dev/v1/scrape"))).status, 429);
  assert.equal((await proxy(makeRequest("/api/integrations/google-maps/tile.googleapis.com/v1/createSession"))).status, 200);
  assert.deepEqual(calls, ["tile.googleapis.com"]);
});
