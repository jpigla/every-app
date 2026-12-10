import { chromium, expect, test } from "@playwright/test";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { appHost, fixture, host, issuer, listen, request } from "./fixture.mjs";

test("Chromium: portal, offline consent, external embed and invitation", async () => {
  const callback = "https://client.example.test/oauth/callback";
  const f = await fixture({ mcpRedirects: [callback], publicReports: true });
  const embedToken = "e".repeat(32);
  const embedUrl = "https://openseo." + host + "/e/" + embedToken;
  let callbackCookie;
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
        if (incoming.headers.host === new URL(callback).host && incoming.url === "/frame") {
          res.writeHead(200, { "content-type": "text/html" }).end(`<iframe title="OpenSEO" src="${embedUrl}"></iframe>`);
          return;
        }
        if (incoming.headers.host === new URL(callback).host) {
          callbackCookie = incoming.headers.cookie;
          res.writeHead(200).end("MCP callback received");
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

    await f.pool.query("INSERT INTO app_grants VALUES ('openseo',$1,'test-subject')", [issuer]);
    const origin = "https://" + host;
    const client = await request(f.port, host, "/_ard/openseo-mcp/register", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [callback], token_endpoint_auth_method: "none" }),
    });
    expect(client.status).toBe(201);
    const { client_id } = await client.json();
    const authorization = origin + "/mcp/authorize?" + new URLSearchParams({
      client_id, redirect_uri: callback, response_type: "code", state: "browser-test",
      resource: origin + "/mcp", scope: "mcp:read mcp:write offline_access", code_challenge_method: "S256",
      code_challenge: createHash("sha256").update("v".repeat(43)).digest("base64url"),
    });
    await page.goto(authorization);
    await expect(page.getByRole("heading", { name: "Externe OpenSEO-Verbindung" })).toBeVisible();
    await page.getByRole("checkbox", { name: "Verbindung bis zu 30 Tage ohne erneute Anmeldung erlauben" }).check();
    await page.getByRole("button", { name: "Nur Lesezugriff erlauben" }).click();
    await expect(page.locator("body")).toContainText("MCP callback received");
    const result = new URL(page.url());
    expect(result.origin + result.pathname).toBe(callback);
    expect(result.searchParams.get("state")).toBe("browser-test");
    expect(callbackCookie).toBeUndefined();
    const token = await request(f.port, host, "/_ard/openseo-mcp/token", {
      method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", client_id, redirect_uri: callback,
        code: result.searchParams.get("code"), code_verifier: "v".repeat(43) }).toString(),
    });
    expect(token.status).toBe(200);
    const issued = await token.json();
    expect(issued.scope).toBe("mcp:read offline_access");
    expect(issued.refresh_token).toMatch(/^ardrefresh_/);
    const anonymous = await browser.newContext({ ignoreHTTPSErrors: true });
    const external = await anonymous.newPage();
    await external.goto(new URL("/frame", callback).href);
    await expect(external.frameLocator('iframe[title="OpenSEO"]').locator("body"))
      .toContainText("Anonymous widget fixture");
    const forwarded = f.received.find(({ path }) => path.endsWith(embedToken));
    expect(forwarded.headers["x-everyapp-public"]).toBeTruthy();
    expect(forwarded.headers.cookie).toBeUndefined();
    expect(forwarded.headers["x-everyapp-identity"]).toBeUndefined();

    const actor = { issuer, subject: "test-subject" };
    await f.pool.query("INSERT INTO group_members VALUES ($1,$2,'workspace-owner')", [issuer,actor.subject]);
    const { invitation } = await f.db.admin.change(actor, "invite", { email: "browser-invite@example.test" }, []);
    await page.goto(origin + "/_ard/invite");
    await page.getByLabel("Einladungs-ID").fill(invitation.id);
    await page.getByRole("button", { name: "Code erzeugen" }).click();
    const inviteCode = await page.locator("pre").textContent();
    expect(inviteCode).toMatch(/^[a-zA-Z0-9_-]{43}$/);
    f.claims({ sub: "browser-invite", email: "browser-invite@example.test" });
    await external.goto(origin + "/_ard/invite");
    await external.getByLabel("Code", { exact: true }).fill(inviteCode);
    await external.getByRole("button", { name: "Anmelden" }).click();
    await expect(external.getByRole("heading", { name: "ARD SEO-Toolbox" })).toBeVisible();
    expect(await f.db.workspaceRole({ issuer, subject: "browser-invite" })).toBe("member");
  } finally {
    await browser?.close();
    if (tls) await new Promise((resolve) => tls.close(resolve));
    await f.close();
    await rm(temp, { recursive: true, force: true });
  }
});
