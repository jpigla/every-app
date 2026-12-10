import { randomUUID } from "node:crypto";
import { oauthStore } from "../src/workspace-mcp-oauth.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { fixture, host, issuer, hasDatabase } from "./fixture.mjs";
import { workspaceTools } from "../src/toolbus-workspace.mjs";

const actor = { issuer, subject: "test-subject" };
const target = { issuer, subject: "managed-member" };
const memberIssuer = "https://different-id.example.test";

test("workspace changes are realm-bound, audited and revoke sessions before reactivation",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture();
    t.after(() => f.close());
    const change = (action, args, member = actor) => f.db.admin.change(member, action, args, ["probe", "other"]);
    const query = (sql, args) => f.pool.query(sql, args);
    await query("INSERT INTO members (issuer,subject,verified_email) VALUES ($1,$2,'target@test.example'),($3,$2,'target@test.example')",
      [issuer, target.subject, memberIssuer]);
    await assert.rejects(change("group_create", { name: "Newsroom" }), /denied/);
    await query("INSERT INTO group_members VALUES ($1,$2,'workspace-admin')", [issuer, actor.subject]);
    await assert.rejects(change("group_members_set", { group: "workspace-admin", add: [target.subject] }), /Operator-managed/);
    const { id } = await change("group_create", { name: "Newsroom" });
    await assert.rejects(change("group_create", { name: "newsroom" }), /already in use/);
    await change("group_set", { group: id, name: "ARD Newsroom", description: "Test group" });
    assert((await f.db.workspaceGroups(issuer)).some((group) => group.id === id && group.name === "ARD Newsroom"));
    assert(!(await f.db.workspaceGroups(memberIssuer)).some((group) => group.id === id));
    await assert.rejects(change("group_apps_set", { group: id, apps: ["not-in-registry"] }), /Unknown workspace app/);
    await change("group_apps_set", { group: id, apps: ["probe"] });
    await change("group_members_set", { group: id, add: ["target@test.example"] });
    assert(await f.db.mayOpen(target, "probe"));
    assert(!(await f.db.mayOpen({ ...target, issuer: memberIssuer }, "probe")));
    await change("app_access_set", { app: "other", add: [target.subject] });
    await assert.rejects(change("app_access_set", { app: "other", users: [], add: [target.subject] }), /not both/);
    assert(await f.db.mayOpen(target, "other"));
    await query("INSERT INTO group_members VALUES ($1,$2,'probe-admin')", [issuer, target.subject]);
    const probe = (await f.db.admin.access(actor, "probe", "probe-admin")).find(({ id }) => id === target.subject);
    assert.deepEqual([probe.hasAccess, probe.effectiveAccess, probe.admin, probe.viaGroups], [false, true, true, [id]]);
    await change("group_delete", { group: id });
    assert(!(await f.db.mayOpen(target, "probe")));
    assert(await f.db.mayOpen(target, "other"));
    const session = "t".repeat(43);
    await f.db.openSession(session, issuer, target.subject, "target@test.example", host);
    await f.db.openSession(session + "u", memberIssuer, target.subject, "target@test.example", host);
    const identity = { ...target, email: "target@test.example" };
    const pat = "p".repeat(43);
    assert(await f.db.createPat(identity, { id: randomUUID(), value: pat, label: "test", appId: "other", scope: "mcp:read" }));
    const appClient = { id: "app-client", app: "other", write: false };
    const redirect = "https://client.test/callback";
    const appAccess = "legacy-access";
    assert(await f.db.createMcpOauthCode(identity, { client: appClient, redirect, challenge: "test-hash", scope: "mcp:read" }, "legacy-code"));
    assert(await f.db.exchangeMcpOauthCode({ issuer, client: appClient, token: appAccess, id: randomUUID(),
      challenge: "test-hash", redirect, code: "legacy-code" }));
    const oauth = oauthStore(f.pool);
    const workspace = { clientId: "workspace-client", redirectUri: redirect, challenge: "test-hash",
      scope: "mcp:read", workspace: true, offline: true };
    assert(await oauth.beginConsent(identity, "test-tag"));
    assert(await oauth.completeConsent(identity, "test-tag", workspace, "workspace-code"));
    const access = "workspace-access", refresh = "workspace-refresh";
    assert(await oauth.redeem(issuer, { ...workspace, code: "workspace-code" }, { access, refresh }, () => true));
    assert(await f.db.pat(pat, issuer));
    assert(await f.db.mcpOauthToken(appAccess, issuer));
    assert(await oauth.find(issuer, access));
    await query("UPDATE openseo_mcp_refresh SET rotate_after=now() WHERE issuer=$1 AND subject=$2", [issuer, target.subject]);
    const rotated = { access: "second-access", refresh: "second-refresh" };
    assert(await oauth.rotate(issuer, { oldRefresh: refresh, clientId: workspace.clientId }, rotated, () => true));
    assert.equal(await oauth.find(issuer, access), undefined);
    assert(await oauth.find(issuer, rotated.access));
    await assert.rejects(change("deactivate", { user: actor.subject }), /own membership/);
    await change("deactivate", { user: target.subject });
    assert(!(await f.db.mayOpen(target, "other")));
    assert(!(await f.db.session(session, host, issuer)));
    await change("reactivate", { user: target.subject });
    assert(await f.db.mayOpen(target, "other"));
    assert(!(await f.db.session(session, host, issuer)));
    assert(await f.db.session(session + "u", host, memberIssuer));
    assert.equal(await f.db.pat(pat, issuer), null);
    assert.equal(await f.db.mcpOauthToken(appAccess, issuer), null);
    assert.equal(await oauth.find(issuer, rotated.access), undefined);
    const retry = { access: "third-access", refresh: "third-refresh" };
    for (const oldRefresh of [rotated.refresh, refresh]) {
      assert.equal(await oauth.rotate(issuer, { oldRefresh, clientId: workspace.clientId }, retry, () => true), null);
    }
    const freshSession = "f".repeat(43);
    assert(await f.db.openSession(freshSession, issuer, target.subject, identity.email, host));
    assert(await f.db.session(freshSession, host, issuer));
    await assert.rejects(change("remove", { user: target.subject, confirm: false }), /confirmation/);
    await f.db.admin.activity(actor, { appId: "probe", tool: "probe_read_note", decision: "allowed", outcome: "ok", risk: "read" });
    const first = await f.db.admin.audit(actor, { limit: 1 }, false);
    const second = await f.db.admin.audit(actor, { limit: 1, before: first.nextBefore }, false);
    assert.equal(first.events[0].type, "workspace.reactivate");
    assert.equal(second.events[0].type, "workspace.deactivate");
    assert.equal((await f.db.admin.audit(actor, { type: "tool.*" }, false)).events[0].target, "probe_read_note");
    assert.equal((await f.db.admin.audit(actor, { app: "probe", risk: "read", decision: "allowed" }, true)).calls.length, 1);
    assert.deepEqual((await f.db.admin.audit({ ...actor, issuer: memberIssuer }, {}, false)).events, []);
    assert.deepEqual((await f.db.admin.audit(actor, { type: "workspace_.*" }, false)).events, []);
    await change("remove", { user: target.subject, confirm: true });
    assert.equal(await f.db.admin.findMember(issuer, target.subject), null);
  });

test("provider status and disconnect expose no secret and do not cross users",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture();
    t.after(() => f.close());
    await f.pool.query("INSERT INTO members (issuer,subject) VALUES ($1,$2)", [issuer,target.subject]);
    const { rows } = await f.pool.query(`INSERT INTO openseo_google_grants (issuer,subject,sealed)
      VALUES ($1,$2,'never-return-ciphertext'),($1,$3,'not-the-caller') RETURNING connection_id,subject`,
    [issuer, actor.subject, target.subject]);
    await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,$2)", [issuer, actor.subject]);
    let current = actor;
    const tools = workspaceTools(f.db, new Map([["app",{ appId: "openseo" }]]), () => current, {
      issuer: "https://" + host,
      providerValues: { OPENROUTER_API_KEY: "never-return-secret" },
      google: { status: async () => Response.json({ connection: { label: "fixture", scopes: ["readonly"], ready: true } }) },
    });
    const run = (name, args = {}) => tools.run(name, args, { userId: current.subject });
    assert(!JSON.stringify(await run("provider_list")).includes("never-return-secret"));
    assert(!(await run("provider_list")).structuredContent.providers[0].settings[0].set);
    assert((await run("provider_connections", { all: true })).isError);
    const other = rows.find(({ subject }) => subject === target.subject).connection_id;
    const mine = rows.find(({ subject }) => subject === actor.subject).connection_id;
    const own = (await run("provider_connections")).structuredContent.connections;
    assert.deepEqual(own.map(({ id }) => id), [mine]);
    assert.deepEqual(own[0].apps, ["openseo"]);
    assert((await run("provider_disconnect", { connection: other })).isError);
    assert((await run("provider_disconnect", { user: target.subject, provider: "google-workspace" })).isError);
    assert((await run("provider_disconnect", { connection: mine, app: "openseo" })).isError);
    assert.equal((await run("provider_disconnect", { connection: mine })).structuredContent.revoked, false);
    assert.equal((await run("provider_connections")).structuredContent.connections.length, 0);
    current = target;
    assert.equal((await run("provider_connections")).structuredContent.connections[0].id, other);
    current = actor;
    await f.pool.query("INSERT INTO group_members VALUES ($1,$2,'workspace-admin')", [issuer,actor.subject]);
    assert.equal((await run("provider_connections", { all: true })).structuredContent.connections[0].id, other);
    assert.equal((await run("provider_disconnect", { connection: other, user: target.subject })).structuredContent.disconnected, true);
    assert.equal((await f.db.admin.audit(actor, { type: "provider.disconnected" }, false)).events.length, 2);
  });
