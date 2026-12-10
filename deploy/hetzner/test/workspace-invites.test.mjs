import { test } from "node:test";
import assert from "node:assert/strict";
import { fixture, host, issuer, request, hasDatabase } from "./fixture.mjs";

const actor = { issuer, subject: "test-subject" };
const origin = "https://" + host;
const path = "/_ard/invite";

test("invitation code and verified OIDC identity are both required; cancellation and rotation invalidate codes",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture();
    t.after(() => f.close());
    await f.pool.query("INSERT INTO group_members VALUES ($1,$2,'workspace-admin')", [issuer,actor.subject]);
    const sid = "i".repeat(43);
    await f.db.openSession(sid, issuer, actor.subject, "admin@example.test", host);
    const cookie = "__Host-ard_session=" + sid;
    const change = (action, args) => f.db.admin.change(actor, action, args, ["probe"]);
    const invite = (email, role) => change("invite", { email, role });
    await assert.rejects(invite("admin2@example.test","admin"), /Only an owner/);
    await assert.rejects(invite("admin@example.test"), /conflicting/);
    const { invitation } = await invite("New@example.test");
    assert.equal(invitation.email, "new@example.test");
    await assert.rejects(invite("NEW@example.test"), /conflicting/);
    const post = (values, headers = {}) => request(f.port, host, path, { method: "POST",
      headers: { origin, "content-type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(values).toString(),
    });
    async function release() {
      const result = await post({ id: invitation.id }, { cookie });
      assert.equal(result.status, 200);
      assert.equal(result.headers.get("cache-control"), "no-store");
      return /<pre>([A-Za-z0-9_-]{43})<\/pre>/.exec(await result.text())[1];
    }
    const first = await release(), code = await release();
    assert.notEqual(first, code);
    assert(!JSON.stringify(await f.db.invites.list(issuer)).includes(code));
    assert.equal((await post({ id: invitation.id })).status, 403);
    assert.equal((await post({ id: invitation.id }, { cookie, origin: "https://other.example.test" })).status, 403);
    async function redeem(value, claims) {
      f.claims(claims);
      const begin = await post({ code: value });
      assert.equal(begin.status, 303);
      assert(!begin.headers.get("location").includes(value));
      const callback = new URL(f.authorize(begin.headers.get("location")));
      return request(f.port, host, callback.pathname + callback.search, {
        headers: { cookie: begin.headers.getSetCookie().map((entry) => entry.split(";")[0]).join("; ") },
      });
    }
    const correct = { sub: "new-member", email: "new@example.test" };
    assert.equal((await redeem(first, correct)).status, 403);
    assert.equal((await redeem(code, { ...correct, email: "wrong@example.test" })).status, 403);
    assert.equal((await redeem(code, { ...correct, email_verified: false })).status, 403);
    assert.equal((await redeem(code, correct)).status, 303);
    assert.equal(await f.db.workspaceRole({ issuer, subject: correct.sub }), "member");
    assert.equal(await f.db.mayOpen({ issuer, subject: correct.sub }, "probe"), false);
    assert.equal((await redeem(code, correct)).status, 403);
    const canceled = (await invite("canceled@example.test")).invitation.id;
    const canceledCode = await f.db.invites.rotateCode(actor, canceled);
    await change("uninvite", { invitation: canceled });
    assert.equal((await redeem(canceledCode, { sub: "removed", email: "canceled@example.test" })).status, 403);
    const expired = (await invite("expired@example.test")).invitation.id;
    const expiredCode = await f.db.invites.rotateCode(actor, expired);
    await f.pool.query("UPDATE workspace_invites SET expires_at=now() WHERE id=$1", [expired]);
    assert.equal((await redeem(expiredCode, { sub: "expired", email: "expired@example.test" })).status, 403);
    assert.notEqual((await invite("expired@example.test")).invitation.id, expired);
  });

test("owner bootstrap, role transitions and no self demotion preserve an active owner",
  { skip: !hasDatabase }, async (t) => {
    const f = await fixture();
    t.after(() => f.close());
    const target = { issuer, subject: "next-owner" };
    await f.pool.query("INSERT INTO members (issuer,subject) VALUES ($1,$2)", [issuer,target.subject]);
    await f.pool.query("INSERT INTO group_members VALUES ($1,$2,'workspace-admin')", [issuer,actor.subject]);
    const assign = (user, role, caller = actor) =>
      f.db.admin.change(caller, "role", { user, role }, []);
    await assert.rejects(assign(target.subject, "owner"), /Only an owner/);
    const bootstrap = (who) => f.pool.query("SELECT bootstrap_workspace_owner($1,$2) AS bootstrapped", [issuer,who])
      .then(({ rows }) => rows[0].bootstrapped);
    assert.equal(await bootstrap("missing"), false);
    assert.equal(await bootstrap(actor.subject), true);
    assert.equal(await bootstrap(target.subject), false);
    await assert.rejects(assign(actor.subject, "member"), /own membership/);
    await assign(target.subject, "owner");
    assert.equal(await f.db.workspaceRole(target), "owner");
    await assert.rejects(f.db.admin.change(actor, "deactivate", { user: target.subject }, []), /Privileged/);
    await assign(actor.subject, "member", target);
    assert.equal(await f.db.workspaceRole(actor), "member");
    assert.equal(await f.db.workspaceRole(target), "owner");
  });
