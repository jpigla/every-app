import { randomBytes, randomUUID } from "node:crypto";

export const escape = (value) => String(value).replace(/[&<>"']/g, (char) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);

export function bearer(request) {
  return /^Bearer (epat_[a-f0-9]{64})$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? null;
}

const headers = {
  "content-type": "text/html; charset=utf-8",
  "referrer-policy": "same-origin",
  "content-security-policy": "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};
const document = (body) => new Response(
  `<!doctype html><html lang="de"><meta charset="utf-8"><title>Persönliche Zugriffstoken</title>
  <h1>Persönliche Zugriffstoken</h1>${body}<p><a href="/_ard/tokens">Zur Tokenliste</a> · <a href="/">Zum Portal</a></p></html>`,
  { headers },
);
const allowedField = (value) => value && value.length === 1;

export async function readForm(request) {
  if (request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/x-www-form-urlencoded" || !request.body) return null;
  let length = 0;
  let text = "";
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > 4096) { await reader.cancel(); return null; }
      text += decoder.decode(value, { stream: true });
    }
  } finally { reader.releaseLock(); }
  return new URLSearchParams(text + decoder.decode());
}

export async function tokensPage(request, row, { db, apps }) {
  if (request.method === "GET") {
    const tokens = await db.listPats(row);
    const available = (await Promise.all([...apps.values()].map(async (app) =>
      await db.mayOpen(row, app.appId) ? app : null))).filter(Boolean);
    const options = available.map((app) => `<option value="${app.appId}">${escape(app.manifest.name)}</option>`).join("");
    const list = tokens.map((token) => `<li>${escape(token.label)} · ${escape(token.app_id)} ·
      ${escape(token.scope)} · ${escape(token.expires_at.toISOString())}
      ${token.revoked_at ? " · widerrufen" : `<form method="post"><button name="revoke" value="${token.id}">Widerrufen</button></form>`}</li>`).join("");
    return document(`<ul>${list}</ul>${options ? `<form method="post"><label>Name <input name="label" maxlength="80" required></label>
       <label>App <select name="app_id">${options}</select></label>
       <label>Zugriff <select name="scope"><option value="*">App und Tools</option><option value="mcp:read">Nur lesende Tools</option></select></label>
       <button>Token für 30 Tage erstellen</button></form>` : ""}`);
  }
  if (request.method !== "POST") return new Response(null, { status: 405 });
  const form = await readForm(request);
  if (!form) return new Response(null, { status: 400 });
  if (form.has("revoke")) {
    const id = form.get("revoke");
    if (form.size !== 1 || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id)) return new Response(null, { status: 400 });
    if (!await db.revokePat(row, id)) return new Response(null, { status: 404 });
    return new Response(null, { status: 303, headers: { location: "/_ard/tokens" } });
  }
  if (form.size !== 3 || !["label", "app_id", "scope"].every((key) => allowedField(form.getAll(key)))) return new Response(null, { status: 400 });
  const label = form.get("label").trim(), appId = form.get("app_id"), scope = form.get("scope");
  if (!label || label.length > 80 || /[\p{Cc}\p{Cf}]/u.test(label) || !["*", "mcp:read"].includes(scope)) {
    return new Response(null, { status: 400 });
  }
  if (![...apps.values()].some((app) => app.appId === appId) || !await db.mayOpen(row, appId)) return new Response(null, { status: 403 });
  const value = "epat_" + randomBytes(32).toString("hex");
  if (!await db.createPat(row, { id: randomUUID(), value, label, appId, scope })) return new Response(null, { status: 409 });
  return document(`<p>Dieses Token wird nur einmal angezeigt.</p><pre>${value}</pre>`);
}
