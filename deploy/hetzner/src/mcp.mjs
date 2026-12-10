import { createToolBusHttp, fetchAppCatalog, gatewaySurfaceView } from "../../../packages/toolbus/src/index.ts";
import { IDENTITY_HEADER, SYSTEM_HEADER, TOOLS_CALL_PATH, TOOLS_LIST_PATH } from "../../../packages/sdk/src/internal/index.ts";
import { bearer } from "./pat.mjs";
import { mcpBearer } from "./mcp-oauth.mjs";

// The registered address, not the SDK message or external request, selects
// the only backend allowed to receive a signed ToolBus request.
async function invoke(app, request) {
  const path = new URL(request.url).pathname;
  const authHeader = path === TOOLS_LIST_PATH ? SYSTEM_HEADER : path === TOOLS_CALL_PATH ? IDENTITY_HEADER : null;
  if (!authHeader || request.method !== "POST" || !request.headers.has(authHeader)) return new Response(null, { status: 403 });
  const target = new URL(app.upstream);
  target.pathname = path;
  return fetch(target, { method: "POST", redirect: "error", signal: request.signal, duplex: "half",
    headers: { "content-type": "application/json", [authHeader]: request.headers.get(authHeader) }, body: request.body });
}

export function createMcp({ db, settings, signing, apps, oauth, remote }) {
  const cache = new Map(), byId = new Map([...apps.values()].map((app) => [app.appId, app]));
  const serve = createToolBusHttp({
    signing,
    invokeApp: (app, request) => remote?.has(app.appId) ? remote.invoke(app,request) : invoke(byId.get(app.appId), request),
    onCatalogDrift: (app) => { cache.delete(app.appId); remote?.invalidate(app.appId); },
    audit: (event) => console.log("toolbus", event.callId, event.appId ?? "-", event.decision, event.outcome),
  });
  async function catalog(app) {
    if (!app.tools) return null;
    const current = cache.get(app.appId);
    if (current?.until > Date.now()) return current.result;
    const base = { rowId: app.appId, appId: app.appId, name: app.manifest.name,
      audience: app.workerName, baseUrl: `https://${app.hostname}` };
    const result = fetchAppCatalog(base, { signing, timeoutMs: 3000, invoke: (req) => invoke(app, req) })
      .then((snapshot) => snapshot.status === "ok" || snapshot.status === "empty" ?
        { ...base, catalogHash: snapshot.hash, tools: snapshot.tools, instructions: snapshot.instructions } : null)
      .catch(() => null);
    cache.set(app.appId, { until: Date.now() + 30_000, result });
    return result;
  }

  return async (request) => {
    const url = new URL(request.url);
    if (request.headers.has("origin") && request.headers.get("origin") !== url.origin) return new Response(null, { status: 403 });
    if (request.headers.has("cookie")) return new Response(null, { status: 401 });
    const pat = bearer(request);
    const row = pat ? await db.pat(pat, settings.issuer) : await oauth?.credential(mcpBearer(request));
    if (!row) return new Response(null, { status: 401, headers: { "www-authenticate": oauth?.challenge ?? "Bearer" } });
    if (!await db.mayOpen(row, row.app_id) || !byId.has(row.app_id)) return new Response(null, { status: 403 });
    const [record, external] = await Promise.all([catalog(byId.get(row.app_id)),remote?.list(row.app_id)]);
    const visible = [...(record ? [record] : []), ...(external ?? [])];
    const principal = {
      userId: row.subject, email: row.email, organizationId: "ard", orgRole: "member",
      credential: { kind: pat ? "pat" : "oauth", id: row.id }, access: ["*", "mcp:read mcp:write"].includes(row.scope) ? "write" : "read", appScope: "selected",
    };
    return serve(request, gatewaySurfaceView(principal, visible));
  };
}
