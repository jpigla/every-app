import { chromium, expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { appHost, fixture, host, issuer, listen } from "./fixture.mjs";

test("Chromium: login, per-origin session, launch and revocation", async () => {
  const f = await fixture();
  const temp = await mkdtemp(join(tmpdir(), "ard-browser-"));
  let browser, tls;
  try {
    execFileSync("openssl", ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
      "-subj", "/CN=" + host, "-keyout", join(temp, "key"), "-out", join(temp, "crt")], { stdio: "ignore" });
    tls = https.createServer({ key: await readFile(join(temp, "key")), cert: await readFile(join(temp, "crt")) },
      (incoming, res) => {
        if (incoming.headers.host === new URL(issuer).host && incoming.url.startsWith("/authorize?")) {
          res.writeHead(303, { location: f.authorize(issuer + incoming.url) }).end();
          return;
        }
        const upstream = http.request({ host: "127.0.0.1", port: f.port, path: incoming.url,
          method: incoming.method, headers: incoming.headers }, (result) => {
          res.writeHead(result.statusCode, result.headers);
          result.pipe(res);
        });
        upstream.on("error", () => res.writeHead(502).end());
        incoming.pipe(upstream);
      });
    const port = await listen(tls);
    browser = await chromium.launch({ executablePath: process.env.ARD_TEST_CHROMIUM, args: [`--host-resolver-rules=MAP *.example.test 127.0.0.1:${port}`, "--no-proxy-server"] });
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    await page.goto("https://" + host + "/");
    await expect(page.getByRole("heading", { name: "ARD SEO-Toolbox" })).toBeVisible();
    expect((await context.cookies("https://" + appHost + "/")).length).toBe(0);
    await page.getByRole("link", { name: "Probe" }).click();
    await expect(page.locator("body")).toContainText("EveryApp-Identität");
    expect((await context.cookies()).filter((cookie) => cookie.name === "__Host-ard_session")
      .map((cookie) => cookie.domain).sort()).toEqual([host, appHost].sort());
    await f.revoke();
    expect((await page.reload()).status()).toBe(403);
    await page.goto("https://" + host + "/");
    await expect(page.getByRole("link", { name: "Probe" })).toHaveCount(0);
    await page.getByRole("button", { name: "Aus Toolbox abmelden" }).click();
    await expect(page).toHaveURL("https://" + host + "/_ard/signed-out");
    await expect(page.locator("body")).toContainText("abgemeldet");
  } finally {
    await browser?.close();
    if (tls) await new Promise((resolve) => tls.close(resolve));
    await f.close();
    await rm(temp, { recursive: true, force: true });
  }
});
