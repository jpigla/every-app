import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { jwtVerify } from "jose";
import { fixture, host, issuer, request, hasDatabase } from "./fixture.mjs";

const origin = "https://" + host;
const callback = "https://client.example.test/oauth/callback";
const verifier = "v".repeat(43);
const schema = { type: "object", properties: {}, additionalProperties: false };
const uiUri = "ui://openseo/research-v1.html";
const uiMime = "text/html;profile=mcp-app";
const clientMeta = { "io.modelcontextprotocol/clientCapabilities": {
  extensions: { "io.modelcontextprotocol/ui": { mimeTypes: [uiMime] } },
} };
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
        return Response.json({ v: 1, sdk: "0.4.2", hash: catalogHash, tools: [
          ...["read", "write"].map((risk) => ({ name: risk + "_item", risk, description: risk + " an item", inputSchema: schema })),
          ...(app === "openseo" ? [
            { name: "get_search_console_performance", risk: "read", description: "GSC", inputSchema: schema },
            { name: "get_serp_results", risk: "write", description: "SERP", inputSchema: schema },
          ] : []),
        ] });
      }
      assert.equal(url.pathname, "/__everyapp/tools/call");
      signed.push({ app, ...(await validate("x-everyapp-identity")) });
      return Response.json({ v: 1, catalogHash, result: { content: [{ type: "text", text: app }] } });
    }
    const widgets = [];
    async function widgetRpc(rpc, identity, headers) {
      assert(!headers.authorization && !headers.cookie && !headers.origin);
      assert.equal(identity.sub, "test-subject");
      assert.deepEqual(identity.scopes, ["mcp", "mcp:read"]);
      assert.deepEqual(rpc.params._meta, clientMeta);
      widgets.push(rpc.method);
      if (rpc.method === "tools/list") return { tools: [
        { name: "openseo_get_search_console_performance", inputSchema: schema },
        { name: "openseo_show_search_console_performance", inputSchema: schema, _meta: { ui: { resourceUri: uiUri } } },
        { name: "openseo_get_serp_results", inputSchema: schema },
        { name: "openseo_show_serp_results", inputSchema: schema, _meta: { ui: { resourceUri: uiUri } } },
        { name: "some_other_tool", inputSchema: schema },
      ] };
      if (rpc.method === "resources/read") return { contents: [{ uri: rpc.params.uri, mimeType: uiMime, text: "<head></head>" }] };
      if (rpc.method === "tools/call") return { content: [{ type: "text", text: "widget" }], structuredContent: { resultId: "fake" } };
      throw new Error("Unexpected RPC");
    }
    f = await fixture({ mcpRedirects: [callback], workspaceMcp: true, fetchTools, widgetRpc });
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
    let activeToken = access_token;
    const rpc = async (method, params, extraHeaders = {}) => {
      const response = await call("/mcp", { method: "POST", headers: {
        authorization: `Bearer ${activeToken}`, "content-type": "application/json", accept: "application/json, text/event-stream", ...extraHeaders,
      }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
      const json = await response.json();
      assert(response.status === 200 || (json.error && [400, 404].includes(response.status)), JSON.stringify(json));
      return json;
    };
    const list = async () => (await rpc("tools/list", {})).result.tools.map((tool) => tool.name);
    const names = await list();
    assert(names.includes("everyapp_list_apps") && names.includes("everyapp_whoami") && names.includes("probe_read_item"));
    assert(!names.includes("openseo_read_item") && !names.includes("probe_write_item"));
    assert.deepEqual(catalogs, ["probe"]);
    const uiRpc = (method, params = {}) => rpc(method, { ...params, _meta: { ...clientMeta,
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": { name: "widget-test", version: "1" },
    } }, { "mcp-protocol-version": "2026-07-28", "mcp-method": method,
      ...(params.name || params.uri ? { "mcp-name": params.name ?? params.uri } : {}),
    });
    const uiList = async () => (await uiRpc("tools/list")).result.tools.map(({ name }) => name);
    assert(!(await uiList()).includes("openseo_show_search_console_performance"));
    assert.deepEqual(widgets, []);
    assert(!names.includes("everyapp_workspace_show"));
    assert.equal((await rpc("tools/call", { name: "everyapp_workspace_show", arguments: {} })).error.code, -32602);
    await f.pool.query("INSERT INTO group_members VALUES ($1,'test-subject','workspace-admin')", [issuer]);
    const adminNames = await list();
    assert(adminNames.includes("everyapp_workspace_show"));
    assert(!adminNames.includes("everyapp_workspace_invite"));
    assert(adminNames.includes("everyapp_workspace_audit") && adminNames.includes("everyapp_signin_show"));
    assert(!adminNames.includes("everyapp_workspace_group_create"));
    const signin = await rpc("tools/call", { name: "everyapp_signin_show", arguments: { id: "oidc" } });
    assert.equal(signin.result.structuredContent.provider.status, "on");
    assert(!JSON.stringify(signin).includes("fixture-secret"));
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
    assert(!(await list()).includes("openseo_show_search_console_performance"));
    const uiNames = await uiList();
    assert(uiNames.includes("openseo_show_search_console_performance"));
    assert(uiNames.includes("probe_read_item"));
    assert(!uiNames.includes("some_other_tool") && !uiNames.includes("openseo_show_serp_results"));
    assert.equal((await uiRpc("resources/list")).result.resources[0].uri, uiUri);
    assert.equal((await uiRpc("resources/read", { uri: uiUri })).result.contents[0].text, "<head></head>");
    assert((await uiRpc("resources/read", { uri: "ui://probe/elsewhere" })).error);
    assert.equal((await uiRpc("tools/call", { name: "openseo_get_search_console_performance", arguments: {} }))
      .result.structuredContent.resultId, "fake");
    assert((await uiRpc("tools/call", { name: "openseo_get_serp_results", arguments: {} })).error);
    assert((await uiRpc("tools/call", { name: "openseo_show_serp_results", arguments: {} })).error);
    assert.deepEqual(widgets, ["tools/list", "resources/read", "tools/call"]);
    await rpc("tools/call", { name: "openseo_read_item", arguments: {} });
    assert.equal(signed[1].app, "openseo");
    assert.equal(signed[1].orgRole ?? signed[1].org_role ?? signed[1].org?.role, "admin");
    await f.pool.query("DELETE FROM app_grants WHERE app_id='openseo'");
    assert(!(await uiList()).includes("openseo_show_search_console_performance"));
    assert((await uiRpc("resources/read", { uri: uiUri })).error);
    assert.equal(widgets.length, 3);
    await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,'test-subject')", [issuer]);
    await f.revoke();
    assert(!(await list()).includes("probe_read_item"));
    assert.equal((await rpc("tools/call", { name: "probe_read_item", arguments: {} })).error.code, -32602);
    const writeUrl = auth.replace("mcp%3Aread", "mcp%3Awrite");
    const writePage = await call(writeUrl, { headers: cookie });
    const writeConsent = /name="consent" value="([^"]+)"/.exec(await writePage.text())[1];
    const writeAccept = await call(writeUrl, post({ accept: "yes", consent: writeConsent }, { ...cookie, origin }));
    const writeCode = new URL(writeAccept.headers.get("location")).searchParams.get("code");
    const writeResult = await call("/_ard/openseo-mcp/token", post({
      client_id, grant_type: "authorization_code", code: writeCode, code_verifier: verifier, redirect_uri: callback,
    }));
    assert.equal(writeResult.status, 200);
    activeToken = (await writeResult.json()).access_token;
    const write = () => rpc("tools/call", { name: "everyapp_call_write",
      arguments: { name: "everyapp_workspace_group_create", arguments: { name: "RPC group" } },
    });
    assert((await write()).result.isError);
    await f.pool.query("INSERT INTO group_members VALUES ($1,'test-subject','workspace-admin')", [issuer]);
    assert.equal((await write()).result.structuredContent.changed, true);
    const audit = await rpc("tools/call", { name: "everyapp_workspace_audit", arguments: {} });
    assert(audit.result.structuredContent.events.some(({ type }) => type === "workspace.group_create"));
    await f.pool.query("DELETE FROM group_members WHERE issuer=$1 AND group_name='workspace-admin'", [issuer]);
    assert((await write()).result.isError);

  });
