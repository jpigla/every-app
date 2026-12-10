import { test } from "node:test";
import assert from "node:assert/strict";
import { authenticateMcp, mcpStore } from "../src/openseo-mcp.mjs";
import { fixture, hasDatabase, issuer } from "./fixture.mjs";

test("MCP only persists a hash and checks token rotation, expiry and scope of issuer", { skip: !hasDatabase }, async (t) => {
  const f = await fixture();
  t.after(() => f.close());
  const store = mcpStore(f.pool);
  const member = { issuer, subject: "test-subject", email: "fixture@example.test" };
  const first = "ardmcp_" + "a".repeat(43), second = "ardmcp_" + "b".repeat(43);
  const request = (token) => new Request("https://portal.example.test/mcp", {
    headers: { authorization: `Bearer ${token}` },
  });
  await store.issue(member, first);
  const { rows: [stored] } = await f.pool.query("SELECT token_hash FROM openseo_mcp_tokens");
  assert.doesNotMatch(stored.token_hash, /ardmcp_/);
  assert.deepEqual(await authenticateMcp(request(first), issuer, store), member);
  assert.equal(await authenticateMcp(request(first), "https://other.example.test", store), undefined);
  await store.issue(member, second);
  assert.equal(await authenticateMcp(request(first), issuer, store), undefined);
  await f.pool.query("UPDATE openseo_mcp_tokens SET expires_at=now()");
  assert.equal(await authenticateMcp(request(second), issuer, store), undefined);
});


test("transfer directory includes only unambiguous verified emails of eligible members after logout", { skip: !hasDatabase }, async (t) => {
  const f = await fixture();
  t.after(() => f.close());
  const first = { issuer, subject: "test-subject" };
  const duplicate = "test-duplicate";
  await f.pool.query("INSERT INTO members(issuer,subject) VALUES ($1,$2)", [issuer, duplicate]);
  await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,$2),('openseo',$1,$3)", [issuer, first.subject, duplicate]);
  assert.equal(await f.db.openSession("fixture-session", issuer, first.subject, "a@example.test", "portal.example.test"), true);
  await f.db.logout(first);
  assert.deepEqual(await f.db.openseoTransferMembers(issuer), [
    { id: first.subject, email: "a@example.test", name: "", role: "member" },
  ]);
  assert.equal(await f.db.openSession("fixture-duplicate", issuer, duplicate, "A@example.test", "portal.example.test"), true);
  assert.deepEqual(await f.db.openseoTransferMembers(issuer), []);
  await f.pool.query("UPDATE members SET enabled=false WHERE issuer=$1 AND subject=$2", [issuer, duplicate]);
  assert.equal((await f.db.openseoTransferMembers(issuer)).length, 1);
});
