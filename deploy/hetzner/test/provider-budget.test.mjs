import { randomUUID } from "node:crypto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { fixture, hasDatabase, issuer } from "./fixture.mjs";
import { providerCost } from "../src/provider-budget.mjs";

test("the metering parser accepts only provider-reported prices with bounded buffers", () => {
  const meter = providerCost("openrouter", "text/event-stream; charset=utf-8");
  for (const fragment of ['data: {"choices":[{"delta":{"content":"cost 9"}}]}\n\n',
    'data: {"usage":{"co', 'st":0.012}}\n\ndata: [DONE]\n']) meter.chunk(Buffer.from(fragment));
  assert.equal(meter.end(), 12_000);
  const largeStream = providerCost("openrouter", "text/event-stream");
  largeStream.chunk(Buffer.from('data:' + "x".repeat(90_000) + '\ndata: {"usage":{"cost":0.001}}\n'));
  assert.equal(largeStream.end(), 1_000);
  const dfs = providerCost("dataforseo", "application/json");
  dfs.chunk(Buffer.from('{"other":{"cost":0.9},"cost":0.011,"result":"' + "x".repeat(100_000)));
  assert.equal(dfs.end(), 11_000);
  assert.equal(providerCost("treg", "application/json", "12000").end(), 12_000);
  const missing = providerCost("openrouter", "application/json");
  missing.chunk(Buffer.from('{"usage":{"cost":"0"}}'));
  assert.equal(missing.end(), null);
});

test("monthly caps inherit, override, serialize concurrent calls and keep issuer usage separate",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture();
    t.after(() => f.close());
    const admin = { issuer, subject: "test-subject" };
    const update = (action, args) => f.db.admin.change(admin, action, args, ["openseo","probe"]);
    await assert.rejects(update("cap_default", { costUsd: 0.01 }), /denied/);
    await f.pool.query("INSERT INTO group_members VALUES ($1,$2,'workspace-admin')", [issuer,admin.subject]);
    await assert.rejects(update("app_cap", { app: "probe", costUsd: 0.01 }), /not use a metered provider/);
    await assert.rejects(update("cap_default", { costUsd: 0.013 }), /Invalid cap/);
    assert.equal((await update("cap_default", { costUsd: 0.01 })).defaultMonthlyCostCapMicros, 10_000);
    const admit = (useIssuer = issuer) => f.db.usage.admit(useIssuer, "openseo", "openrouter", admin.subject);
    const reservations = await Promise.all([admit(), admit()]);
    const lease = reservations.find((entry) => entry.finish);
    assert.equal(reservations.filter((entry) => entry.denied === "rate_limited").length, 1);
    // Values are provider-reported after the request, so one call can cross the cap.
    await lease.finish(13_000);
    await lease.finish(50_000);
    assert.equal((await admit()).denied, "app_monthly_cap_exceeded");
    const report = await f.db.usage.report(admin, undefined, ["openseo"]);
    assert.equal(report.apps[0].costMicros, 13_000);
    assert.equal(report.apps[0].paused, true);
    assert.equal(report.apps[0].costCapSource, "default");
    assert.equal(report.providers[0].calls, 1);
    const otherIssuer = "https://other-oidc.example.test";
    await (await admit(otherIssuer)).finish(null);
    const otherReport = await f.db.usage.report({ issuer: otherIssuer }, undefined, ["openseo"]);
    assert.equal(otherReport.apps[0].costMicros, 0);
    assert.equal(otherReport.providers[0].unpricedCalls, 1);
    assert.equal((await update("app_cap", { app: "openseo", unlimited: true })).capUnlimited, true);
    await (await admit()).finish(0);
    await update("app_cap", { app: "openseo", costUsd: null });
    assert.equal((await admit()).denied, "app_monthly_cap_exceeded");
    const audit = await f.db.admin.audit(admin, { type: "cap.reached" }, false);
    assert.deepEqual(audit.events.map(({ appId }) => appId), ["openseo"]);
  });

test("unknown costs or a lost settlement pause capped traffic until operator reconciliation",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture();
    t.after(() => f.close());
    await f.pool.query("INSERT INTO workspace_provider_caps VALUES ($1,'openseo',10000,false)", [issuer]);
    const admit = () => f.db.usage.admit(issuer, "openseo", "openrouter");
    await (await admit()).finish(null);
    const month = (await f.db.usage.report({ issuer }, undefined, ["openseo"])).month;
    const reconcile = (extra, receipt = randomUUID()) => f.pool.query("SELECT reconcile_workspace_provider_usage($1,'openseo',$2,$3,$4) AS ok",
      [issuer, month, extra, receipt]).then(({ rows }) => rows[0].ok);
    assert.equal((await admit()).denied, "app_usage_reconciliation_required");
    const receipt = randomUUID();
    assert.equal(await reconcile(100, receipt), true);
    assert.equal(await reconcile(100, receipt), true);
    assert.equal(await reconcile(200, receipt), false);
    assert.equal((await f.db.usage.report({ issuer }, month, ["openseo"])).apps[0].costMicros, 100);
    await admit(); // Simulate process loss before the receipt can settle.
    assert.equal(await reconcile(0), false);
    await f.pool.query("UPDATE workspace_provider_inflight SET expires_at=now()-interval '1 second' WHERE issuer=$1", [issuer]);
    assert.equal((await admit()).denied, "app_usage_reconciliation_required");
    assert.equal(await reconcile(500), true);
    assert.equal((await f.db.usage.report({ issuer }, month, ["openseo"])).apps[0].costMicros, 600);
    assert((await admit()).finish);
  });

test("uncounted-provider admission cannot leave a reconciliation lease", { skip: !hasDatabase }, async (t) => {
  const f = await fixture();
  t.after(() => f.close());
  await f.pool.query("INSERT INTO workspace_provider_caps VALUES ($1,'openseo',10000,false)", [issuer]);
  const check = () => f.db.usage.admit(issuer, "openseo", "context");
  const stoppedBeforeDispatch = await check();
  assert.equal(typeof stoppedBeforeDispatch.record, "function");
  const dispatched = await check();
  await dispatched.record();
  assert.equal((await f.pool.query("SELECT count(*)::int AS n FROM workspace_provider_inflight")).rows[0].n, 0);
  const known = await f.db.usage.admit(issuer, "openseo", "openrouter");
  await known.finish(10000);
  assert.equal((await check()).denied, "app_monthly_cap_exceeded");
  const report = await f.db.usage.report({ issuer }, undefined, ["openseo"]);
  assert.equal(report.providers.find((row) => row.provider === "context").calls, 1);
});
