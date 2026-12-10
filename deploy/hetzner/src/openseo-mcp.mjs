import { randomBytes } from "node:crypto";
import { MCP_RESOURCE_METADATA } from "./workspace-mcp-oauth.mjs";
import { hash } from "./store.mjs";

export const MCP_SETTINGS = "/_ard/openseo-mcp";
export const MCP_ROUTE = "/mcp";

const html = (body) => new Response(
  '<!doctype html><html lang="de"><meta charset="utf-8"><title>OpenSEO MCP</title>' + body,
  { headers: {
    "content-type": "text/html; charset=utf-8", "cache-control": "no-store",
    "referrer-policy": "same-origin", "content-security-policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  } },
);
export const mcpUnauthorized = (origin) => new Response(null, {
  status: 401, headers: {
    "www-authenticate": 'Bearer realm="OpenSEO MCP"' +
      (origin ? `, resource_metadata="${origin}${MCP_RESOURCE_METADATA}"` : ""),
    "cache-control": "no-store",
  },
});

export function mcpStore(pool) {
  return {
    async issue({ issuer, subject, email }, token) {
      await pool.query(`INSERT INTO openseo_mcp_tokens (issuer, subject, email, token_hash)
        VALUES ($1,$2,$3,$4) ON CONFLICT (issuer, subject) DO UPDATE
        SET token_hash=excluded.token_hash, email=excluded.email, expires_at=now()+interval '30 days'`,
      [issuer, subject, email, hash(token)]);
    },
    async revoke({ issuer, subject }) {
      await pool.query("DELETE FROM openseo_mcp_tokens WHERE issuer=$1 AND subject=$2", [issuer, subject]);
    },
    async find(issuer, token) {
      return (await pool.query(`SELECT issuer, subject, email FROM openseo_mcp_tokens
        WHERE issuer=$1 AND token_hash=$2 AND expires_at>now()`, [issuer, hash(token)])).rows[0];
    },
  };
}

export async function mcpSettings(request, member, store, oauth, canIssue) {
  if (request.method === "GET") return html(`<h1>OpenSEO MCP</h1>
    <p>Ein neues 30-Tage-Token ersetzt das vorherige. Es gilt nur für OpenSEO und übernimmt Ihre aktuellen Rechte.</p>
    ${canIssue ? '<form method="post"><button>Token erstellen</button></form>' : ""}
    <form method="post" action="${MCP_SETTINGS}?revoke=1"><button>Token widerrufen</button></form>
    ${oauth ? `<form method="post" action="${MCP_SETTINGS}?revoke-oauth=1"><button>Alle OAuth-Verbindungen widerrufen</button></form>` : ""}`);
  if (request.method !== "POST") return new Response(null, { status: 405 });
  if (new URL(request.url).searchParams.get("revoke") === "1") {
    await store.revoke(member);
    return html("<p>Das Token wurde widerrufen.</p>");
  }
  if (new URL(request.url).searchParams.get("revoke-oauth") === "1") {
    if (!oauth) return new Response(null, { status: 404 });
    await oauth.revoke(member);
    return html("<p>Alle OpenSEO OAuth-Verbindungen wurden widerrufen.</p>");
  }
  if (!canIssue) return new Response(null, { status: 403 });
  const token = "ardmcp_" + randomBytes(32).toString("base64url");
  await store.issue(member, token);
  return html(`<h1>OpenSEO MCP</h1><p>Jetzt einmalig kopieren und wie ein Passwort behandeln:</p><pre>${token}</pre>`);
}

export async function authenticateMcp(request, issuer, store) {
  if (request.headers.has("origin") || request.headers.has("cookie")) return null;
  const match = /^Bearer (ardmcp_[A-Za-z0-9_-]{43})$/.exec(request.headers.get("authorization") ?? "");
  return match && store.find(issuer, match[1]);
}
