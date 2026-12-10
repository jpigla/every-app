import { test } from "node:test";
import assert from "node:assert/strict";
import { publicReportLimits } from "../src/public-reports.mjs";

test("public slots remain occupied until response consumption or cancellation", async () => {
  const dispatch = publicReportLimits();
  const url = "https://openseo.example.test/s/" + "a".repeat(32);
  const proceed = () => Promise.resolve(new Response(new ReadableStream({ start() {} })));
  const call = () => dispatch(new Request(url), {}, proceed);
  const inflight = await Promise.all(Array.from({ length: 12 }, call));
  assert.equal((await call()).status, 429);
  await inflight[0].body.cancel();
  const replacement = await call();
  assert.equal(replacement.status, 200);
  await Promise.all([...inflight.slice(1), replacement].map((res) => res.body.cancel()));
});

test("incomplete embed uploads time out without forwarding", async () => {
  const dispatch = publicReportLimits(Date.now, 500, 10);
  const token = "b".repeat(32);
  const origin = "https://openseo.example.test";
  const request = new Request(`${origin}/e/${token}/data`, { method: "POST",
    headers: { origin, "content-type": "application/json" }, duplex: "half",
    body: new ReadableStream({ start() {} }),
  });
  const hold = setTimeout(() => {}, 100);
  try {
    assert.equal((await dispatch(request, { token }, () => assert.fail("forwarded stalled upload"))).status, 408);
  } finally { clearTimeout(hold); }
});
