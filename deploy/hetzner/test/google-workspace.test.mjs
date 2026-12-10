import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createGoogleWorkspace, googleStore, GOOGLE_CONNECT, GOOGLE_ACCOUNTS } from "../src/google-workspace.mjs";
import { googleRoute } from "../src/google-routes.mjs";
import { fixture, hasDatabase, issuer } from "./fixture.mjs";

const portal = "https://portal.example.test";
const app = "https://openseo.portal.example.test";
const member = { issuer, subject: "test-subject" };
const scopes = "https://www.googleapis.com/auth/webmasters.readonly https://www.googleapis.com/auth/analytics.readonly";
const values = {
  GOOGLE_WORKSPACE_CLIENT_ID: "fixture-client",
  GOOGLE_WORKSPACE_CLIENT_SECRET: "fixture-secret",
  GOOGLE_OAUTH_STORAGE_KEY: "a".repeat(64),
};

test("workspace grants are bound to browser session and member, encrypted and revocable", { skip: !hasDatabase }, async (t) => {
  const f = await fixture();
  t.after(() => f.close());
  const other = { issuer, subject: "test-other" };
  await f.pool.query("INSERT INTO members VALUES ($1,$2)", [issuer, other.subject]);
  const store = googleStore(f.pool);
  let challenge, profile = "google-subject", refreshes = 0, grant = scopes;
  let pauseExchange;
  const google = createGoogleWorkspace({
    values, portalOrigin: portal, appOrigin: app, store,
    fetchGoogle: async (target, options) => {
      if (target === "https://openidconnect.googleapis.com/v1/userinfo")
        return Response.json({ sub: profile, email: "fixture@example.test", email_verified: true });
      assert.equal(target, "https://oauth2.googleapis.com/token");
      assert.equal(options.redirect, "error");
      assert.equal(options.body.get("client_secret"), values.GOOGLE_WORKSPACE_CLIENT_SECRET);
      if (options.body.get("grant_type") === "authorization_code") {
        if (pauseExchange) await pauseExchange();
        assert.equal(options.body.get("redirect_uri"), portal + GOOGLE_CONNECT + "/callback");
        assert.equal(createHash("sha256").update(options.body.get("code_verifier")).digest("base64url"), challenge);
        return Response.json({ access_token: "fixture-access", refresh_token: "fixture-refresh",
          expires_in: 30, token_type: "Bearer", scope: grant });
      }
      assert.equal(options.body.get("refresh_token"), "fixture-refresh");
      refreshes++;
      return Response.json({ access_token: "refreshed", expires_in: 3600, token_type: "Bearer" });
    },
  });
  async function begin(returnTo) {
    const url = portal + GOOGLE_CONNECT + "?" + new URLSearchParams({ app: "openseo", return: returnTo });
    const consent = await google.browser(new Request(url), member, "session-a");
    assert.equal(consent.status, 200);
    const response = await google.browser(new Request(url, { method: "POST" }), member, "session-a");
    const location = new URL(response.headers.get("location"));
    assert.equal(location.origin, "https://accounts.google.com");
    challenge = location.searchParams.get("code_challenge");
    const params = new URLSearchParams({ state: location.searchParams.get("state"), code: "fixture-code" });
    return new Request(portal + GOOGLE_CONNECT + "/callback?" + params);
  }
  const callback = await begin(app + "/p/alpha?tab=ga4");
  assert.equal((await google.browser(callback, other, "session-a")).status, 400);
  assert.equal((await google.browser(callback, member, "session-b")).status, 400);
  const completed = await google.browser(callback, member, "session-a");
  assert.equal(completed.headers.get("location"), app + "/p/alpha?tab=ga4");
  assert.equal((await google.browser(callback, member, "session-a")).status, 400);
  assert.equal((await (await google.status(member)).json()).connection.label, "fixture@example.test");
  assert.equal((await (await google.status(other)).json()).connection, null);
  const ciphertext = await store.get(member);
  assert.doesNotMatch(ciphertext, /fixture-(refresh|access)/);
  await store.change(other, async () => ({ sealed: ciphertext }));
  await assert.rejects(google.access(other));
  await store.change(other, async () => ({ sealed: null }));
  assert.deepEqual(await Promise.all([google.access(member), google.access(member)]), ["refreshed", "refreshed"]);
  assert.equal(refreshes, 1);

  profile = "other-google-account";
  const switched = await begin(app + "/");
  assert.equal((await google.browser(switched, member, "session-a")).status, 409);
  const removed = await google.browser(new Request(portal + GOOGLE_ACCOUNTS, { method: "POST" }), member, "session-a");
  assert.equal(removed.status, 303);
  assert.equal(await google.access(member), null);
  const unsafe = await begin("https://external.example.test/");
  assert.equal((await google.browser(unsafe, member, "session-a")).headers.get("location"), app + "/");
  grant = "openid";
  const missing = await begin(app + "/");
  assert.equal((await google.browser(missing, member, "session-a")).status, 403);
  grant = scopes + " https://mail.google.com/";
  const excessive = await begin(app + "/");
  assert.equal((await google.browser(excessive, member, "session-a")).status, 403);

  grant = scopes;
  const racing = await begin(app + "/");
  let resume, started;
  const reachedExchange = new Promise((resolve) => { started = resolve; });
  pauseExchange = () => new Promise((resolve) => { resume = resolve; started(); });
  const result = google.browser(racing, member, "session-a");
  await reachedExchange;
  await google.browser(new Request(portal + GOOGLE_ACCOUNTS, { method: "POST" }), member, "session-a");
  resume();
  assert.equal((await result).status, 409);
  assert.equal(await google.access(member), null);
});

test("Google upstream policy admits OpenSEO reads and rejects mutations and alternate credentials", () => {
  for (const [host, path, method] of [
    ["www.googleapis.com", "/webmasters/v3/sites", "GET"],
    ["www.googleapis.com", "/webmasters/v3/sites/https%3A%2F%2Fsite.test%2F/searchAnalytics/query", "POST"],
    ["searchconsole.googleapis.com", "/v1/urlInspection/index:inspect", "POST"],
    ["analyticsdata.googleapis.com", "/v1beta/properties/42:runReport", "POST"],
    ["analyticsadmin.googleapis.com", "/v1alpha/properties/42/dataStreams/5/enhancedMeasurementSettings", "GET"],
  ]) {
    const routed = googleRoute("/api/integrations/google-workspace/" + host + path, "", method, {});
    assert.equal(routed.upstream.href, "https://" + host + path);
    assert.equal(routed.oauth, true);
  }
  assert.equal(googleRoute("/api/integrations/google-workspace/analyticsadmin.googleapis.com/v1beta/properties/42", "", "POST", {}), null);
  assert.equal(googleRoute("/api/integrations/google-workspace/www.googleapis.com/webmasters/v3/sites", "?access_token=other", "GET", {}), null);
  assert.equal(googleRoute("/api/integrations/google-workspace/gmail.googleapis.com/gmail/v1/users/me/messages", "", "GET", {}), null);
});

test("Maps injects the gateway key only for its three documented route shapes", () => {
  const keys = { GOOGLE_MAPS_API_KEY: "fixture-maps" };
  const path = "/api/integrations/google-maps/tile.googleapis.com";
  const tile = googleRoute(path + "/v1/2dtiles/9/10/11", "?session=fixture", "GET", keys);
  assert.equal(tile.upstream.searchParams.get("key"), "fixture-maps");
  assert.equal(tile.upstream.searchParams.get("session"), "fixture");
  assert(googleRoute(path + "/v1/createSession", "", "POST", keys));
  assert(googleRoute(path + "/tile/v1/viewport", "", "GET", keys));
  assert.equal(googleRoute(path + "/v1/createSession", "?key=replacement", "POST", keys), null);
  assert.equal(googleRoute(path + "/v1/3dtiles/root.json", "", "GET", keys), null);
});
