import { tryMailInvitation } from "./invitation-mail.mjs";
import { WorkspaceRefusal } from "./workspace-admin-store.mjs";

const pack = (data) => ({ content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data });
const refusal = (text) => ({ isError: true, content: [{ type: "text", text }] });
const providerSettings = [
  ["dataforseo", "DataForSEO", "api_key", ["DATAFORSEO_API_KEY"]],
  ["treg", "treg", "api_key", ["TREG_API_TOKEN"]],
  ["context", "Context.dev", "api_key", ["CONTEXT_API_KEY"]],
  ["openrouter", "OpenRouter", "ai", ["OPENROUTER_API_KEY"]],
  ["google-maps", "Google Map Tiles", "api_key", ["GOOGLE_MAPS_API_KEY"]],
  ["google-workspace", "Google Workspace", "oauth_client",
    ["GOOGLE_WORKSPACE_CLIENT_ID", "GOOGLE_WORKSPACE_CLIENT_SECRET", "GOOGLE_OAUTH_STORAGE_KEY"]],
];
const signinIds = ["google", "microsoft", "github", "apple", "cloudflare", "oidc"];

function settingsStatus(names, values, showState = true) {
  return names.map((name) => ({ name, ...(showState ? { set: Boolean(values?.[name]) } : {}) }));
}

export function workspaceTools(db, apps, caller, { issuer, providerValues, google, settings, invitationMailer } = {}) {
  const configuredApps = new Map([...apps.values()].map((app) => [app.appId, app]));
  const appIds = [...configuredApps.keys()];
  const knownApp = (id) => {
    const app = configuredApps.get(id);
    if (!app) throw new WorkspaceRefusal("Unknown workspace app.");
    return app;
  };
  const signIn = (id) => id === "oidc" ? {
    id, status: settings ? "on" : "off", broker: "authentik", redirectUri: issuer + "/_ard/callback",
    settings: settingsStatus(["issuer", "id", "secret"], settings),
  } : { id, status: "off", scope: "gateway-only", brokerStatus: "unknown", managedAt: "authentik", settings: [] };
  const handlers = new Map([
    ["workspace_show", async (member) => ({
      organization: { id: "ard", name: "ARD SEO-Toolbox", slug: "ard" },
      role: await db.workspaceRole(member), email: { configured: Boolean(invitationMailer) }, linkedDev: "off", composio: "off",
      counts: { ...(await db.workspaceCounts(member.issuer)), apps: apps.size },
    })],
    ["workspace_invite", async (member, args) => {
      const result = await db.admin.change(member, "invite", args, appIds);
      return { ...result, mailed: await tryMailInvitation(db, member, result.invitation, invitationMailer) };
    }],
    ["workspace_users", async (member) => ({ members: await db.workspaceMembers(member.issuer), invitations: await db.invites.list(member.issuer) })],
    ["workspace_groups", async (member) => ({ groups: await db.workspaceGroups(member.issuer) })],
    ["workspace_apps", () => ({
      apps: [...apps.values()].map(({ appId, manifest, status, tools, mcpTools }) =>
        ({ id: appId, appId, name: manifest.name, status, everyone: false, mcpTools: appId === "openseo" || tools || mcpTools })),
    })],
    ["workspace_app_access", async (member, { app }) => {
      const configured = knownApp(app);
      return { app: { id: app, everyone: false },
        members: await db.admin.access(member, app, app === "openseo" ? "openseo-admin" : configured.adminGroup) };
    }],
    ["workspace_group_members", (member, { group }) => db.admin.groupMembers(member, group)],
    ["workspace_group_apps", (member, { group }) => db.admin.groupApps(member, group, appIds)],
    ["workspace_activity", (member, args) => db.admin.audit(member, args, true)],
    ["workspace_usage", async (member, { month }) => {
      const usage = await db.usage.report(member, month, appIds.filter((id) => id === "openseo"));
      if (!usage) throw new WorkspaceRefusal("Invalid UTC month.");
      return usage;
    }],
    ["workspace_audit", (member, args) => db.admin.audit(member, args, false)],
    ["signin_list", () => ({ providers: signinIds.map(signIn), password: false, access: false, outerRing: false })],
    ["signin_show", (_, { id }) => ({ provider: signIn(id) })],
    ["provider_list", (_, _args, admin) => ({
      providers: apps.size && appIds.includes("openseo") ? providerSettings.map(([id, name, kind, names]) => ({
        id, name, kind, settings: settingsStatus(names, providerValues, admin),
        ...(id === "google-workspace" ? { redirectUri: issuer + "/connect/google-workspace/callback", apps: ["openseo"] } : {}),
      })) : [],
      presets: [],
    })],
  ]);
  if (google) {
    handlers.set("provider_connections", async (member, { all, provider }, admin) => {
      if (all && !admin) throw new WorkspaceRefusal("Workspace access denied.");
      if (provider && provider !== "google-workspace") return { connections: [] };
      const rows = await db.admin.googleConnections(member, all === true);
      const connections = [];
      // Bounded query, and no refresh or external API calls while listing.
      for (const row of rows) {
        const { connection } = await (await google.status(row)).json();
        if (connection) connections.push({ id: row.id, provider: "google-workspace", user: row.subject,
          apps: await db.mayOpen(row, "openseo") ? ["openseo"] : [], label: connection.label,
          scopes: connection.scopes, status: connection.ready ? "active" : "expired", via: "oauth" });
      }
      return { connections };
    });
    handlers.set("provider_disconnect", (member, args) => {
      if (args.app || (!args.connection && args.provider !== "google-workspace") ||
          (args.connection && args.provider)) throw new WorkspaceRefusal("Select a Google Workspace connection or provider. Per-app disconnect is not supported.");
      return db.admin.disconnectGoogle(member, args);
    });
  }
  for (const action of ["app_access_set", "group_create", "group_set", "group_delete", "group_members_set",
    "group_apps_set", "deactivate", "reactivate", "remove", "role", "uninvite", "app_cap", "cap_default"]) {
    handlers.set("workspace_" + action, (member, args) => db.admin.change(member, action, args, appIds));
  }

  return {
    supports: (name) => handlers.has(name),
    async run(name, args, principal) {
      const member = caller();
      if (!member || principal.userId !== member.subject) return refusal("Workspace access denied.");
      const admin = await db.isWorkspaceAdmin(member);
      if (!admin && !name.startsWith("provider_")) return refusal("Workspace access denied.");
      const handler = handlers.get(name);
      if (!handler) return refusal("Tool is not available on Hetzner.");
      try { return pack(await handler(member, args, admin)); }
      catch (error) {
        if (error instanceof WorkspaceRefusal) return refusal(error.message);
        throw error;
      }
    },
  };
}
