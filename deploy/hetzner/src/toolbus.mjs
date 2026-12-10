import { openSeoMcpApp } from "./toolbus-widgets.mjs";
import { workspaceTools } from "./toolbus-workspace.mjs";
import { AsyncLocalStorage } from "node:async_hooks";
import { IDENTITY_HEADER, SYSTEM_HEADER, TOOLS_CALL_PATH, TOOLS_LIST_PATH } from "@every-app/sdk/internal";
import { createToolBusHttp, fetchAppCatalog, gatewaySurfaceView } from "@every-app/toolbus";

export function createWorkspaceToolBus({ key, issuer, apps, db, appRole, forwardOpenSeoMcp, providerValues, google, settings, invitationMailer, fetchTools = fetch }) {
  const available = [...apps.values()].filter((app) => app.appId === "openseo" || app.tools || app.mcpTools);
  if (available.length > 16) throw new Error("Too many ToolBus apps");
  const registry = new Map(available.map((app) => [app.appId, app]));
  const signing = { privateKeyPem: key, issuer };
  const snapshots = new Map();
  const caller = new AsyncLocalStorage();

  // Only contract endpoints, only the configured private target, no request
  // cookies, no client bearer and no redirects. Both signing headers come
  // from the native ToolBus, not the inbound HTTP request.
  function invoke(app, request) {
    const { pathname, search } = new URL(request.url);
    if (request.method !== "POST" || search || ![TOOLS_LIST_PATH, TOOLS_CALL_PATH].includes(pathname)) {
      return new Response(null, { status: 404 });
    }
    const target = new URL(pathname, app.upstream);
    const headers = new Headers({ "content-type": "application/json",
      "x-forwarded-host": app.hostname, "x-forwarded-proto": "https" });
    for (const name of [IDENTITY_HEADER, SYSTEM_HEADER]) {
      const value = request.headers.get(name);
      if (value) headers.set(name, value);
    }
    return fetchTools(target, { method: "POST", headers, body: request.body, duplex: "half",
      signal: request.signal, redirect: "error" });
  }

  function snapshot(app) {
    const previous = snapshots.get(app.appId);
    if (previous?.until > Date.now()) return previous.promise;
    const base = { appId: app.appId, audience: app.workerName, baseUrl: "https://" + app.hostname };
    const entry = { until: Date.now() + 60_000 };
    entry.promise = fetchAppCatalog(base, { signing, timeoutMs: 3000, invoke: (req) => invoke(app, req) })
      .then((catalog) => ["ok", "empty"].includes(catalog.status) ? {
        ...base, rowId: app.appId, name: app.manifest.name,
        catalogHash: catalog.hash, tools: catalog.tools, instructions: catalog.instructions,
      } : null)
      .catch(() => null);
    snapshots.set(app.appId, entry);
    return entry.promise;
  }

  const allowedApps = async (member, connection) => {
    const decisions = await Promise.all(available.map((app) => db.mayOpen(member, app.appId, connection)));
    return available.filter((_, index) => decisions[index]);
  };
  const workspace = workspaceTools(db, apps, () => caller.getStore()?.member, { issuer, providerValues, google, settings, invitationMailer });
  function audit({ appId, tool, callId, decision, reason, outcome, risk }) {
    console.info(JSON.stringify({ evt: "toolbus.call", appId, callId, decision, reason, outcome }));
    const context = caller.getStore();
    if (context) context.events.push({ appId, tool: risk && reason !== "unknown_tool" ? tool : null, decision, outcome, risk });
  }
  const handler = createToolBusHttp({
    signing, workspace,
    mcpApp(request, body, view) {
      const member = caller.getStore()?.member;
      const configured = registry.get("openseo");
      const entry = view.apps.find(({ appId }) => appId === "openseo");
      if (member && entry && configured && forwardOpenSeoMcp) {
        return openSeoMcpApp(request, body, view, async (incoming) =>
          await appRole(member, configured) === entry.appRole
            ? forwardOpenSeoMcp(incoming, member)
            : new Response(null, { status: 403 }), audit);
      }
    },
    invokeApp: async (app, incoming) => {
      const member = caller.getStore()?.member;
      const configured = registry.get(app.appId);
      if (!member || !configured || !await db.mayOpen(member, app.appId) ||
          await appRole(member, configured) !== app.appRole) return new Response(null, { status: 403 });
      return invoke(configured, incoming);
    },
    audit,
  });
  return {
    mayConnect: async (member, connection) =>
      ["owner", "admin"].includes(await db.workspaceRole(member, connection)) || (await allowedApps(member, connection)).length > 0,
    async serve(request, member) {
      const entries = await allowedApps(member);
      const orgRole = await db.workspaceRole(member);
      if (!orgRole || (!entries.length && orgRole === "member")) return new Response(null, { status: 403 });
      const results = await Promise.all(entries.map(async (app) => {
        const catalog = await snapshot(app);
        return catalog && { ...catalog, appRole: await appRole(member, app) };
      }));
      const unavailable = entries.filter((_, index) => !results[index]).map((app) => ({
        appId: app.appId, name: app.manifest.name, reason: "App-Toolkatalog nicht verfügbar",
      }));
      const principal = {
        userId: member.subject, email: member.email, organizationId: "ard",
        organizationName: "ARD SEO-Toolbox",
        orgRole, appScope: "all",
        credential: { kind: "oauth", id: member.client_id },
        access: member.scope === "mcp:read" ? "read" : "write",
      };
      const context = { member, events: [] };
      const response = await caller.run(context, () =>
        handler(request, gatewaySurfaceView(principal, results.filter(Boolean), {
          unavailable, workspace: true, workspaceSupports: workspace.supports,
        })));
      for (const event of context.events) {
        try { await db.admin.activity(member, event); }
        catch { console.warn(JSON.stringify({ evt: "toolbus.audit_write_failed" })); }
      }
      return response;
    },
  };
}
