import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { fixture, host, issuer, hasDatabase } from "./fixture.mjs";
import { createInvitationMailer, parseInvitationMail } from "../src/invitation-mail.mjs";
import { workspaceTools } from "../src/toolbus-workspace.mjs";

const origin = "https://" + host;
const actor = { issuer, subject: "test-subject" };
const config = { from: "sender@example.test", apiKey: "re_fixture_test_key" };

test("invitation transport accepts only the configured sender and fixed HTTPS endpoint", async () => {
  assert.throws(() => parseInvitationMail(JSON.stringify({ ...config, to: "other@example.test" })));
  assert.throws(() => parseInvitationMail(JSON.stringify({ ...config, from: "fake\r\n@example.test" })));
  const code = "X".repeat(43);
  const mailer = createInvitationMailer(parseInvitationMail(JSON.stringify(config)), origin, async () => true, async (url, opts) => {
    assert.equal(url, "https://api.resend.com/emails");
    assert.equal(opts.redirect, "error");
    assert.equal(opts.headers.authorization, "Bearer " + config.apiKey);
    const message = JSON.parse(opts.body);
    assert.deepEqual(message.to, ["new@example.test"]);
    assert.equal(message.from, config.from);
    assert(message.text.includes(origin + "/_ard/invite") && message.text.includes(code));
    assert(!message.text.includes("?" + code) && !message.text.includes(config.apiKey));
    return Response.json({ accepted: true });
  });
  assert(await mailer({ email: "new@example.test", code }));
  assert.equal(await mailer({ email: "invalid", code }), false);
  assert.equal(await createInvitationMailer(config, origin, async () => true, async () => {
    throw new Error("transport timeout");
  })({ email: "new@example.test", code }), false);
});

test("workspace mail sends after persistence, refuses unauthorized callers and keeps manual handoff on failure",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture();
    t.after(() => f.close());
    const sent = [];
    let accept = true;
    const tools = workspaceTools(f.db, new Map(), () => actor, { issuer: origin, invitationMailer: async (mail) => {
      const row = (await f.pool.query("SELECT code_hash FROM workspace_invites WHERE issuer=$1 AND email=$2",
        [issuer,mail.email])).rows[0];
      assert.equal(row.code_hash, createHash("sha256").update(mail.code).digest("hex"));
      sent.push(mail);
      return accept;
    } });
    const run = (email) => tools.run("workspace_invite", { email }, { userId: actor.subject });
    assert((await run("new@example.test")).isError);
    assert.equal(sent.length, 0);
    await f.pool.query("INSERT INTO group_members VALUES ($1,$2,'workspace-admin')", [issuer,actor.subject]);
    const withoutMail = workspaceTools(f.db, new Map(), () => actor, { issuer: origin });
    assert.equal((await withoutMail.run("workspace_invite", { email: "manual@example.test" }, { userId: actor.subject }))
      .structuredContent.mailed, false);
    const delivered = await run("New@example.test");
    assert.equal(delivered.structuredContent.mailed, true);
    assert.equal(sent[0].email, "new@example.test");
    assert(!JSON.stringify(delivered).includes(sent[0].code));
    assert((await run("new@example.test")).isError);
    assert.equal(sent.length, 1);
    await tools.run("workspace_uninvite", { invitation: delivered.structuredContent.invitation.id }, { userId: actor.subject });
    assert.equal(await f.db.invites.claim({ issuer, subject: "revoked-target", email: "new@example.test" },
      createHash("sha256").update(sent[0].code).digest("hex"), "revoked-session", host), false);
    accept = false;
    const failed = await run("other@example.test");
    assert.equal(failed.structuredContent.mailed, false);
    assert(!JSON.stringify(failed).includes(sent[1].code));
    const replacement = await f.db.invites.rotateCode(actor, failed.structuredContent.invitation.id);
    assert.notEqual(replacement, sent[1].code);
    const redeem = (code) => f.db.invites.claim({ issuer, subject: "invite-target", email: "other@example.test" },
      createHash("sha256").update(code).digest("hex"), "session-hash", host);
    assert.equal(await redeem(sent[1].code), false);
    await tools.run("workspace_uninvite", { invitation: failed.structuredContent.invitation.id }, { userId: actor.subject });
    assert.equal(await redeem(replacement), false);
  });

test("mail allowance reserves attempts before network I/O and serializes the recipient limit",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture();
    t.after(() => f.close());
    let sent = 0;
    const mailer = createInvitationMailer(config, origin, (key) => f.db.invites.reserveMail(issuer, key), async () => {
      sent++;
      return Response.json({}, { status: 503 });
    });
    const recipient = { email: "new@example.test", code: "r".repeat(43) };
    const results = await Promise.all(Array.from({ length: 7 }, () => mailer(recipient)));
    assert(results.every((result) => !result));
    assert.equal(sent, 5);
    const count = await f.pool.query("SELECT count(*)::int AS count FROM workspace_invitation_mail_attempts WHERE issuer=$1", [issuer]);
    assert.equal(count.rows[0].count, 5);
    // A different recipient must not let the installation-wide daily cap be exceeded.
    await f.pool.query(`INSERT INTO workspace_invitation_mail_attempts
      SELECT $1,(now() AT TIME ZONE 'UTC')::date,$2 FROM generate_series(1,1995)`, [issuer,"a".repeat(64)]);
    assert.equal(await mailer({ ...recipient, email: "other@example.test" }), false);
    assert.equal(sent, 5);
  });
