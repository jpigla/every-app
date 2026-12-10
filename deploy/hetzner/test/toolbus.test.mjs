import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { jwtVerify } from "jose";
import { fixture, host, issuer, request, hasDatabase } from "./fixture.mjs";

const origin = "https://" + host;
const callback = "https://client.example.test/oauth/callback";
const verifier = "v".repeat(43);
const schema = { type: "object", properties: {}, additionalProperties: false };
const catalogHash = "sha256:" + "a".repeat(64);

test("workspace MCP reuses the native ToolBus and never exposes another app without its current grant",
  { skip: !hasDatabase }, async (t) => {
    const signed = [];
    const catalogs = [];
    let f;
    async function fetchTools(url, options) {
      const headers = options.headers;
      const app = headers.get("x-forwarded-host").split(".")[0];
      const validate = async (name) => (await jwtVerify(headers.get(name), f.publicKey, {
        issuer: origin, audience: `every-ard-${app}`, algorithms: ["RS256"],
      })).payload;
      assert.equal(headers.has("authorization") || headers.has("cookie"), false);
      if (url.pathname === "/__everyapp/tools/list") {
        catalogs.push(app);
        await validate("x-everyapp-system");
        return Response.json({ v: 1, sdk: "0.4.2", hash: catalogHash, tools: ["read", "write"].map((risk) => ({
          name: risk + "_item", risk, description: risk + " an item", inputSchema: schema,
        })) });
      }
      assert.equal(url.pathname, "/__everyapp/tools/call");
      signed.push({ app, ...(await validate("x-everyapp-identity")) });
      return Response.json({ v: 1, catalogHash, result: { content: [{ type: "text", text: app }] } });
    }
    f = await fixture({ mcpRedirects: [callback], workspaceMcp: true, fetchTools });
    t.after(() => f.close());
    const sid = "s".repeat(43);
    await f.db.openSession(sid, issuer, "test-subject", "fixture@example.test", host);
    const cookie = { cookie: "__Host-ard_session=" + sid };
    const call = (path, opts) => request(f.port, host, path, opts);
    const post = (values, headers = {}) => ({ method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(values).toString() });
    const registration = await call("/_ard/openseo-mcp/register", { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: [callback] }) });
    const { client_id } = await registration.json();
    const auth = "/mcp/authorize?" + new URLSearchParams({ client_id, redirect_uri: callback, response_type: "code",
      state: "bus", code_challenge_method: "S256", code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      scope: "mcp:read mcp:workspace",
    });
    const page = await call(auth, { headers: cookie });
    assert.equal(page.status, 200); // The user can reach Probe, not OpenSEO.
    const consent = /name="consent" value="([^"]+)"/.exec(await page.text())[1];
    const accepted = await call(auth, post({ accept: "yes", consent }, { ...cookie, origin }));
    const code = new URL(accepted.headers.get("location")).searchParams.get("code");
    const result = await call("/_ard/openseo-mcp/token", post({
      client_id, grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: callback,
    }));
    assert.equal(result.status, 200);
    const { access_token, scope } = await result.json();
    assert.equal(scope, "mcp:read mcp:workspace");
    const rpc = async (method, params) => {
      const response = await call("/mcp", { method: "POST", headers: {
        authorization: `Bearer ${access_token}`, "content-type": "application/json", accept: "application/json, text/event-stream",
      }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
      assert.equal(response.status, 200);
      return response.json();
    };
    const list = async () => (await rpc("tools/list", {})).result.tools.map((tool) => tool.name);
    const names = await list();
    assert(names.includes("everyapp_list_apps") && names.includes("everyapp_whoami") && names.includes("probe_read_item"));
    assert(!names.includes("openseo_read_item") && !names.includes("probe_write_item"));
    assert.deepEqual(catalogs, ["probe"]);
    assert(!names.includes("everyapp_workspace_show"));
    assert.equal((await rpc("tools/call", { name: "everyapp_workspace_show", arguments: {} })).error.code, -32602);
    await f.pool.query("INSERT INTO group_members VALUES ($1,'test-subject','workspace-admin')", [issuer]);
    const adminNames = await list();
    assert(adminNames.includes("everyapp_workspace_show"));
    assert(!adminNames.includes("everyapp_workspace_invite"));
    assert.equal((await rpc("tools/call", { name: "everyapp_workspace_show", arguments: {} }))
      .result.structuredContent.organization.id, "ard");
    await f.pool.query("DELETE FROM group_members WHERE issuer=$1 AND group_name='workspace-admin'", [issuer]);
    assert(!(await list()).includes("everyapp_workspace_show"));
    await f.pool.query("INSERT INTO group_members VALUES ($1,'test-subject','probe-admin')", [issuer]);
    const probe = await rpc("tools/call", { name: "probe_read_item", arguments: {} });
    assert.equal(probe.result.content[0].text, "probe");
    assert.equal(signed[0].sub, "test-subject");
    assert.equal(signed[0].chan, "mcp");
    assert.equal(signed[0].org_role ?? signed[0].org?.role, "admin");
    assert.deepEqual(signed[0].scopes, ["mcp:read"]);
    assert.equal((await rpc("tools/call", { name: "probe_write_item", arguments: {} })).error.code, -32602);
    assert.equal(signed.length, 1);
    await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,'test-subject')", [issuer]);
    await f.pool.query("INSERT INTO group_members VALUES ($1,'test-subject','openseo-admin')", [issuer]);
    assert((await list()).includes("openseo_read_item"));
    await rpc("tools/call", { name: "openseo_read_item", arguments: {} });
    assert.equal(signed[1].app, "openseo");
    assert.equal(signed[1].orgRole ?? signed[1].org_role ?? signed[1].org?.role, "admin");
    await f.revoke();
    assert(!(await list()).includes("probe_read_item"));
    assert.equal((await rpc("tools/call", { name: "probe_read_item", arguments: {} })).error.code, -32602);
  });
