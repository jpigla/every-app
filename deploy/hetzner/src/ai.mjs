import { readFile } from "node:fs/promises";
import { createPublicKey } from "node:crypto";
import { IDENTITY_HEADER, verifyIdentityJwt } from "../../../packages/sdk/src/internal/index.ts";

const providers = {
  openai: "https://api.openai.com/v1",
  openrouter: "https://openrouter.ai/api/v1",
  groq: "https://api.groq.com/openai/v1",
  mistral: "https://api.mistral.ai/v1",
};
const appConfigError = () => { throw new Error("Invalid app AI allowlist"); };
export function parseAiPolicy(policy) {
  if (!policy || typeof policy !== "object" || Array.isArray(policy) ||
      !Object.keys(policy).every((key) => ["providers", "dailyRequests", "default"].includes(key)) ||
      !Number.isInteger(policy.dailyRequests) || policy.dailyRequests < 1 || policy.dailyRequests > 10000 ||
      (policy.default !== undefined && typeof policy.default !== "boolean") ||
      !policy.providers || typeof policy.providers !== "object" || Array.isArray(policy.providers)) appConfigError();
  for (const [provider, models] of Object.entries(policy.providers)) {
    if (!Object.hasOwn(providers, provider) || !Array.isArray(models) || !models.length || models.length > 50 ||
        models.some((model) => !validModel(model))) appConfigError();
  }
  return policy;
}

export async function loadAiConfig(directory) {
  const keys = new Map();
  async function optional(name) {
    try { return (await readFile(new URL(name, directory), "utf8")).trim(); }
    catch (error) { if (error.code !== "ENOENT") throw error; }
  }
  for (const name of Object.keys(providers)) {
    const value = await optional(`ai-${name}-key`);
    if (value) {
      if (!/^[\x21-\x7e]{8,2048}$/.test(value)) throw new Error("Invalid AI provider key file");
      keys.set(name, value);
    }
  }
  const contents = await optional("ai-default.json");
  const defaultModel = contents ? JSON.parse(contents) : null;
  if (defaultModel && (!Object.hasOwn(providers, defaultModel.provider) || !validModel(defaultModel.model) ||
      (defaultModel.embeddings !== undefined && !validModel(defaultModel.embeddings)))) throw new Error("Invalid AI default");
  return { keys, defaultModel };
}

const validModel = (model) => typeof model === "string" && /^[A-Za-z0-9][A-Za-z0-9_./:@-]{0,199}$/.test(model) && model !== "default";
const reply = (status, code) => Response.json({ error: code }, { status });

async function readJson(request) {
  if (!request.body || request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") return null;
  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0, text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 128 * 1024) { await reader.cancel(); return null; }
      text += decoder.decode(value, { stream: true });
    }
    const decoded = JSON.parse(text + decoder.decode());
    return decoded && typeof decoded === "object" && !Array.isArray(decoded) ? decoded : null;
  } catch { return null; }
  finally { reader.releaseLock(); }
}

// Deliberately first-party, fixed origins. Do not follow redirects, forward
// user-supplied headers, or offer management endpoints of a provider.
export function createAi({ baseHost, apps, db, settings, key, config, mcpClients, fetcher = fetch }) {
  const issuer = `https://${baseHost}`;
  const publicKeys = [createPublicKey(key).export({ format: "pem", type: "spki" })];
  return async (request) => {
    const url = new URL(request.url);
    const app = apps.get(url.host);
    if (!app || !settings) return reply(404, "not_found");
    if (request.headers.has("origin") || request.headers.has("cookie")) return reply(403, "invalid_binding_request");
    let user;
    try {
      user = await verifyIdentityJwt(request.headers.get(IDENTITY_HEADER) ?? "", {
        issuer, publicKeys, audience: app.workerName,
      });
    } catch { return reply(401, "identity_required"); }
    if (user.orgId !== "ard" || !await db.mayOpen({ issuer: settings.issuer, subject: user.id }, app.appId)) return reply(403, "no_app_access");
    if (user.actor.sub.startsWith("pat:") && !await db.activePatFor(
      user.actor.sub.slice(4), settings.issuer, user.id, app.appId)) return reply(401, "identity_revoked");
    if (user.actor.sub.startsWith("oauth:")) {
      const row = await db.activeMcpOauthTokenFor(user.actor.sub.slice(6), settings.issuer, user.id, app.appId);
      const client = row && mcpClients?.get(row.client_id);
      if (!client || client.app !== app.appId || (row.scope !== "mcp:read" && !client.write)) return reply(401, "identity_revoked");
    }
    const path = /^\/api\/ai\/([a-z]+)\/v1\/(chat\/completions|embeddings)$/.exec(url.pathname);
    if (request.method !== "POST" || !path || url.search) return reply(404, "ai_route_not_allowed");
    if (!app.ai) return reply(403, "provider_not_allowed");
    const input = await readJson(request);
    if (!input) return reply(400, "invalid_ai_request");
    let [, provider, route] = path;
    let model = input.model;
    if (provider === "default") {
      if (!app.ai.default) return reply(403, "provider_not_allowed");
      if (!config.defaultModel) return reply(503, "ai_default_not_configured");
      provider = config.defaultModel.provider;
      if (model === undefined || model === "default") model = route === "embeddings" ? config.defaultModel.embeddings : config.defaultModel.model;
    }
    const models = app.ai.providers[provider];
    if (!Object.hasOwn(providers, provider) || !Array.isArray(models) || !models.includes(model)) return reply(403, "provider_or_model_not_allowed");
    const secret = config.keys.get(provider);
    if (!secret) return reply(503, "ai_provider_not_configured");
    // Disallow arbitrary provider flags (batching, remote URLs, routing,
    // persistent response storage). Only these text-inference fields pass.
    let body;
    if (route === "embeddings") {
      if (typeof input.input !== "string" || !input.input.length || input.input.length > 16000) return reply(400, "invalid_ai_request");
      body = { model, input: input.input };
    } else {
      if (!Array.isArray(input.messages) || !input.messages.length || input.messages.length > 50 ||
          input.messages.some((m) => !m || !["user", "assistant", "system", "developer"].includes(m.role) ||
            typeof m.content !== "string")) return reply(400, "invalid_ai_request");
      body = { model, messages: input.messages.map(({ role, content }) => ({ role, content })), stream: input.stream === true };
      const tokenBudget = input.max_completion_tokens ?? input.max_tokens;
      body[provider === "openai" ? "max_completion_tokens" : "max_tokens"] =
        Number.isSafeInteger(tokenBudget) && tokenBudget > 0 ? Math.min(tokenBudget, 1024) : 1024;
      if (provider === "openai") body.store = false;
    }
    if (!await db.consumeAiQuota(app.appId, app.ai.dailyRequests)) return reply(429, "app_daily_request_limit");
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(45_000)]);
    try {
      const response = await fetcher(`${providers[provider]}/${route}`, { method: "POST", redirect: "error", signal,
        headers: { "content-type": "application/json", authorization: `Bearer ${secret}` }, body: JSON.stringify(body) });
      const type = response.headers.get("content-type")?.split(";", 1)[0].trim();
      if (!response.ok || !["application/json", "text/event-stream"].includes(type)) {
        await response.body?.cancel();
        return reply(response.status === 429 ? 429 : 502, "ai_provider_refused");
      }
      return new Response(response.body, { headers: { "content-type": type } });
    } catch { return reply(502, "ai_provider_unavailable"); }
  };
}
