import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fixture, hasDatabase, issuer } from "./fixture.mjs";

const sanitize = await readFile(new URL("../ops/sanitize-restored.sql", import.meta.url), "utf8");

test("restore sanitization clears saved sessions, MCP credentials and consent but keeps members",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture();
    t.after(() => f.close());
    await f.db.openSession("old-session", issuer, "test-subject", "old@example.test", "portal.example.test");
    await f.pool.query(`INSERT INTO openseo_mcp_tokens (issuer,subject,email,token_hash)
      VALUES ($1,'test-subject','old@example.test','old-token')`, [issuer]);
    await f.pool.query(`INSERT INTO openseo_mcp_oauth_grants
      (issuer,subject,email,secret_hash,client_id,scope,expires_at)
      VALUES ($1,'test-subject','old@example.test','old-grant','client','mcp:read',now()+interval '1 hour')`, [issuer]);
    await f.pool.query(`INSERT INTO openseo_mcp_refresh
      (issuer,subject,email,secret_hash,client_id,scope,family,expires_at)
      VALUES ($1,'test-subject','old@example.test','old-refresh','client','mcp:read',gen_random_uuid(),now()+interval '1 hour')`, [issuer]);
    await f.pool.query(`INSERT INTO openseo_mcp_pending_consent (issuer,subject,secret_hash)
      VALUES ($1,'test-subject','old-consent')`, [issuer]);
    await f.pool.query(`INSERT INTO workspace_invites (id,issuer,email,role,invited_by,code_hash)
      VALUES (gen_random_uuid(),$1,'invite@example.test','member','test-subject','old-code')`, [issuer]);
    await f.pool.query("INSERT INTO workspace_provider_caps VALUES ($1,'openseo',10000,false)", [issuer]);
    await (await f.db.usage.admit(issuer, "openseo", "treg")).finish(100);
    await f.db.usage.admit(issuer, "openseo", "treg");
    await f.pool.query(sanitize);
    for (const table of ["sessions", "openseo_mcp_tokens", "openseo_mcp_oauth_grants",
      "openseo_mcp_refresh", "openseo_mcp_pending_consent", "workspace_invites"]) {
      assert.equal((await f.pool.query("SELECT count(*)::int AS n FROM " + table)).rows[0].n, 0);
    }
    assert.equal((await f.pool.query("SELECT count(*)::int AS n FROM members")).rows[0].n, 1);
    const report = await f.db.usage.report({ issuer }, undefined, ["openseo"]);
    assert.equal(report.apps[0].costMicros, 100);
    assert.equal(report.apps[0].needsReconciliation, true);
    assert.equal((await f.db.usage.admit(issuer, "openseo", "treg")).denied, "app_usage_reconciliation_required");
    assert.equal(report.apps[0].monthlyCostCapMicros, 10_000);
    // A snapshot before the new migrations does not contain these tables.
    await f.pool.query("DROP TABLE openseo_mcp_pending_consent, openseo_mcp_refresh, workspace_invites, workspace_provider_inflight");
    await f.pool.query(sanitize);
  });
