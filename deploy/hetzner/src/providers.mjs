import { providerCost, providerReportsPrice } from "./provider-budget.mjs";
import { timingSafeEqual } from "node:crypto";
import {
  CATALOG, GATEWAY_ERROR_HEADER, IDENTITY_HEADER, ORG_HEADER, USER_HEADER,
  authorizationFor, isAccountWidePath, parseIntegrationProxyPath, verifyIdentity,
} from "@every-app/sdk/internal";

import { googleRoute } from "./google-routes.mjs";

export const PROVIDER_PREFIX = "/_ard/providers/openseo";
export const OPENSEO_ID = "openseo";
export const PORTAL_ORG = "ard";
const apiKeyProviders = new Set(["dataforseo", "treg", "context"]);
const readPaths = {
  dataforseo: /^\/v3\//,
  treg: /^\/call\/dataforseo\//,
  context: /^\/v1\//,
};
const googleSettings = ["GOOGLE_WORKSPACE_CLIENT_ID", "GOOGLE_WORKSPACE_CLIENT_SECRET", "GOOGLE_OAUTH_STORAGE_KEY"];
const secretNames = ["DATAFORSEO_API_KEY", "TREG_API_TOKEN", "CONTEXT_API_KEY", "OPENROUTER_API_KEY",
  "GOOGLE_MAPS_API_KEY", ...googleSettings];

export function parseProviderSettings(json) {
  const values = JSON.parse(json);
  if (!values || typeof values !== "object" || Array.isArray(values) ||
      !/^[0-9a-f]{64}$/.test(values.token ?? "")) throw new Error("Invalid OpenSEO provider settings");
  for (const [name, value] of Object.entries(values)) {
    if (name !== "token" && (!secretNames.includes(name) || typeof value !== "string" ||
        !value.trim() || /[^\x20-\x7e]/.test(value))) throw new Error("Invalid OpenSEO provider key");
  }
  if (googleSettings.some((key) => values[key]) &&
      (!googleSettings.every((key) => values[key]) || !/^[0-9a-f]{64}$/.test(values.GOOGLE_OAUTH_STORAGE_KEY))) {
    throw new Error("Google OAuth requires client ID, client secret and a 256-bit storage key");
  }
  return values;
}

function refusal(status, code, message = code) {
  return Response.json({ error: code, message }, {
    status, headers: { [GATEWAY_ERROR_HEADER]: code, "cache-control": "no-store" },
  });
}

function validToken(presented, token) {
  const expected = `Bearer ${token}`;
  return presented?.length === expected.length &&
    timingSafeEqual(Buffer.from(presented, "latin1"), Buffer.from(expected));
}

function resolveUpstream(path, search, method, values) {
  const ai = CATALOG.get("openrouter");
  if (path.startsWith("/api/ai/openrouter/")) {
    const endpoint = path.slice("/api/ai/openrouter".length);
    if (method !== "POST" || search || !ai.inferenceRoutes.includes(endpoint)) return null;
    return { upstream: new URL(endpoint, ai.origin), auth: authorizationFor(ai, values), isAi: true, id: "openrouter" };
  }
  const route = parseIntegrationProxyPath(path, search);
  if (route?.kind !== "api_key" || !apiKeyProviders.has(route.id) ||
      !route.capability.readMethods.includes(method) ||
      !/^\/[a-zA-Z0-9_./-]+$/.test(route.upstream.pathname) ||
      !readPaths[route.id].test(route.upstream.pathname) ||
      isAccountWidePath(route.capability, route.upstream.pathname)) return null;
  if (route.id === "treg" && isAccountWidePath(CATALOG.get("dataforseo"),
      route.upstream.pathname.replace(/^\/call\/dataforseo\//, "/v3/"))) return null;
  return { upstream: route.upstream, auth: authorizationFor(route.capability, values), isAi: false, id: route.id };
}

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const UPLOAD_TIMEOUT_MS = 8_000;
async function boundedBody(request) {
  if (!request.body) return null;
  const reader = request.body.getReader();
  let deadline;
  const timeout = new Promise((_, reject) => {
    deadline = setTimeout(() => {
      reject(new DOMException("Provider upload timed out", "TimeoutError"));
      void reader.cancel().catch(() => {});
    }, UPLOAD_TIMEOUT_MS);
  });
  const read = async () => {
    let bytes = 0;
    const chunks = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return Buffer.concat(chunks, bytes);
      bytes += value.byteLength;
      if (bytes > MAX_BODY_BYTES) {
        void reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  };
  try { return await Promise.race([read(), timeout]); }
  finally { clearTimeout(deadline); }
}

export function createProviderProxy({ values, issuer, memberIssuer, publicKeys, audience, mayOpen, google, listTransferMembers, canPublishEmbed, admitProvider, fetchUpstream = fetch }) {
  // Bound demand on paid providers while streaming without buffering responses.
  let active = 0;
  let receiving = 0;
  return async (request) => {
    if (!values) return refusal(503, "gateway_not_configured");
    if (request.headers.has("origin") || request.headers.has("cookie") ||
        !validToken(request.headers.get("authorization"), values.token)) {
      return refusal(401, "unauthenticated");
    }
    const url = new URL(request.url);
    const path = url.pathname.slice(PROVIDER_PREFIX.length);
    const identity = request.headers.get(IDENTITY_HEADER);
    const namedUser = request.headers.get(USER_HEADER);
    if (request.method === "GET" && !url.search && path === "/api/integrations/embeds/creator") {
      if (!canPublishEmbed || identity || !namedUser || namedUser.length > 255 ||
          /[\x00-\x1f]/.test(namedUser) || request.headers.has(ORG_HEADER)) {
        return refusal(403, "invalid_attribution");
      }
      return Response.json({ allowed: await canPublishEmbed(namedUser) },
        { headers: { "cache-control": "no-store" } });
    }
    const googlePath = path === "/api/integrations/google-workspace" ||
      path.startsWith("/api/integrations/google-workspace/");
    if (request.headers.has(ORG_HEADER) || (request.headers.has(USER_HEADER) &&
        (!googlePath || identity || !namedUser || namedUser.length > 255 || /[\x00-\x1f]/.test(namedUser)))) {
      return refusal(403, "invalid_attribution");
    }
    let subject = namedUser;
    if (identity) {
      let user;
      try {
        ({ user } = await verifyIdentity(identity, { issuer, publicKeys, audience }));
      } catch {
        return refusal(401, "invalid_identity");
      }
      if (user.orgId !== PORTAL_ORG ||
          !(user.channel === "web" || (user.channel === "api" && user.scopes.includes("mcp")) ||
            (user.channel === "mcp" && user.scopes.includes("mcp:read")))) {
        return refusal(403, "no_app_access");
      }
      subject = user.id;
    }
    if (subject && !await mayOpen(subject)) return refusal(403, "no_app_access");
    const googleMember = subject && { issuer: memberIssuer, subject };
    // Only the app credential, without an ambient cookie or user JWT, can
    // address the connector of the member saved on an authorized OpenSEO project.
    const match = /^\/api\/integrations\/([a-z-]+)$/.exec(path);
    if (request.method === "GET" && match && !url.search) {
      const id = match[1];
      if (id === "google-workspace" && google) return google.status(googleMember);
      const requested = apiKeyProviders.has(id);
      const configured = requested && authorizationFor(CATALOG.get(id), values) !== null;
      return Response.json({ requested, configured, ready: configured, settings: [], setup: null, command: null });
    }
    if (request.method === "GET" && !url.search && path === "/api/integrations/members/list" && listTransferMembers && !subject) {
      return Response.json({ members: await listTransferMembers() }, { headers: { "cache-control": "no-store" } });
    }
    const route = googleRoute(path, url.search, request.method, values) ??
      resolveUpstream(path, url.search, request.method, values);
    if (!route) return refusal(403, "invalid_provider_route");
    if (route.oauth && (!google || !googleMember)) return refusal(403, "google_connection_required");
    if (!route.oauth && !route.auth) return refusal(503, route.isAi ? "ai_provider_not_configured" : "integration_not_configured");
    let body;
    if (request.method === "POST") {
      if (!/^application\/json(?:\s*;|$)/i.test(request.headers.get("content-type") ?? "")) {
        return refusal(415, "json_required");
      }
      if (receiving >= 8) return refusal(429, "rate_limited");
      receiving++;
      try {
        body = await boundedBody(request);
      } catch {
        return refusal(408, "provider_upload_failed");
      } finally {
        receiving--;
      }
      if (!body?.length) return refusal(413, "body_missing_or_too_large");
    }
    if (active >= 12) return refusal(429, "rate_limited");
    active++;

    let handedOff = false, lease, metering, dispatched = false;
    let released = false;
    const release = () => {
      if (!released) { released = true; active--; }
    };
    async function settle() {
      if (!lease) return;
      const { finish, discard, record } = lease;
      lease = null;
      if (!dispatched) {
        try { await discard?.(); }
        catch { console.warn(JSON.stringify({ evt: "provider.budget_release_failed" })); }
        return;
      }
      if (record) {
        try { await record(); }
        catch { console.warn(JSON.stringify({ evt: "provider.usage_write_failed" })); }
        return;
      }
      if (!finish) return;
      const price = metering?.end() ?? null;
      // The receipt is idempotent even if the first write committed but
      // its response was lost. Do not retry the actual provider request.
      for (let attempt = 0; attempt < 2; attempt++) {
        try { await finish(price); return; }
        catch { if (attempt === 1) console.warn(JSON.stringify({ evt: "provider.budget_settlement_failed" })); }
      }
    }
    try {
      if (admitProvider && !route.maps) {
        lease = await admitProvider(route.id, subject);
        if (lease.denied) return refusal(429, lease.denied, lease.denied === "app_monthly_cap_exceeded"
          ? "OpenSEO reached its UTC monthly cap for provider-reported spend."
          : lease.denied === "app_usage_reconciliation_required"
            ? "OpenSEO has unverified provider costs. The operator must reconcile them before metered calls can resume."
            : "A metered provider call is already running.");
      }
      const headers = new Headers(route.auth?.headers);
      let access;
      if (route.oauth) {
        access = await google.access(googleMember);
        if (!access) return refusal(401, "google_connection_required");
        headers.set("authorization", `Bearer ${access}`);
      }
      const accept = request.headers.get("accept");
      if (accept) headers.set("accept", accept);
      if (body) headers.set("content-type", "application/json");
      dispatched = true;
      const response = await fetchUpstream(route.upstream, {
        method: request.method, body, headers, redirect: "manual",
        signal: AbortSignal.any([request.signal, AbortSignal.timeout(90_000)]),
      });
      if (route.oauth && response.status === 401) {
        await google.invalidateAccess(googleMember, access);
      }
      const contentType = response.headers.get("content-type") ?? "";
      if (lease?.finish && providerReportsPrice(route.id)) metering = providerCost(route.id, contentType, response.headers.get("x-treg-cost-micro"));
      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel();
        return refusal(502, "provider_redirect_denied");
      }
      const tile = route.maps && /^image\/(?:png|jpeg|webp)$/.test(contentType);
      if (response.body && !tile && !/^(application\/(?:[\w.+-]*\+)?json|text\/event-stream)(?:\s*;|$)/i.test(contentType)) {
        await response.body.cancel();
        return refusal(502, "unexpected_provider_response");
      }
      const safe = new Headers({ "cache-control": "no-store", "x-content-type-options": "nosniff" });
      if (contentType) safe.set("content-type", contentType);
      if (tile) {
        const age = /(?:^|,\s*)max-age=(\d+)/.exec(response.headers.get("cache-control") ?? "")?.[1];
        if (age) safe.set("x-ard-tile-max-age", age);
      }
      for (const name of ["retry-after", "x-treg-cost-micro", "x-treg-error"]) {
        const value = response.headers.get(name);
        if (value) safe.set(name, value);
      }
      if (!response.body) return new Response(null, { status: response.status, headers: safe });
      const reader = response.body.getReader();
      const result = new Response(new ReadableStream({
        async pull(controller) {
          try {
            const { done, value } = await reader.read();
            if (!done) { metering?.chunk(value); controller.enqueue(value); return; }
            await settle();
            release();
            controller.close();
          } catch (error) {
            await settle();
            release();
            controller.error(error);
          }
        },
        async cancel(reason) {
          release();
          try { await reader.cancel(reason); } finally { await settle(); }
        },
      }), { status: response.status, headers: safe });
      handedOff = true;
      return result;
    } catch {
      return refusal(502, "provider_unreachable");
    } finally {
      if (!handedOff) { await settle(); release(); }
    }
  };
}
