const pack = (data) => ({ content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data });

export function workspaceTools(db, apps, caller) {
  const handlers = new Map([
    ["workspace_show", async (member) => ({
      organization: { id: "ard", name: "ARD SEO-Toolbox", slug: "ard" },
      role: "admin", email: { configured: false }, linkedDev: "off", composio: "off",
      counts: { ...(await db.workspaceCounts(member.issuer)), pendingInvitations: 0, apps: apps.size },
    })],
    ["workspace_users", async (member) => ({ members: await db.workspaceMembers(member.issuer), invitations: [] })],
    ["workspace_groups", async (member) => ({ groups: await db.workspaceGroups(member.issuer) })],
    ["workspace_apps", () => ({
      apps: [...apps.values()].map(({ appId, manifest, status, tools, mcpTools }) =>
        ({ id: appId, appId, name: manifest.name, status, everyone: false, mcpTools: appId === "openseo" || tools || mcpTools })),
    })],
  ]);
  return {
    supports: (name) => handlers.has(name),
    async run(name, _args, principal) {
      const member = caller();
      if (!member || principal.userId !== member.subject || !await db.isWorkspaceAdmin(member)) {
        return { isError: true, content: [{ type: "text", text: "Workspace access denied." }] };
      }
      const handler = handlers.get(name);
      return handler ? pack(await handler(member)) :
        { isError: true, content: [{ type: "text", text: "Tool is not available on Hetzner." }] };
    },
  };
}
