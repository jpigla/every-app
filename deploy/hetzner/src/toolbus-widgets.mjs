import { CLIENT_CAPABILITIES_META_KEY } from "@modelcontextprotocol/server";

const MIME = "text/html;profile=mcp-app";
const UI = "io.modelcontextprotocol/ui";
const RESOURCE = { uri: "ui://openseo/research-v1.html", name: "OpenSEO research", mimeType: MIME };
const PAIRS = new Map([
  ["openseo_show_search_console_performance", "openseo_get_search_console_performance"],
  ["openseo_show_serp_results", "openseo_get_serp_results"],
]);
const SOURCES = new Set(PAIRS.values());

async function boundedRpc(response) {
  if (!response.ok || !response.headers.get("content-type")?.startsWith("application/json") || !response.body) {
    await response.body?.cancel();
    throw new Error("OpenSEO MCP unavailable");
  }
  const reader = response.body.getReader();
  try {
    let count = 0;
    const chunks = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      count += value.byteLength;
      if (count > 2 * 1024 * 1024) throw new Error("OpenSEO MCP response exceeds the limit");
      chunks.push(value);
    }
    const message = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if (message.jsonrpc !== "2.0" || message.id !== 1 || !message.result || message.error) {
      throw new Error("OpenSEO MCP request failed");
    }
    return message.result;
  } finally { await reader.cancel().catch(() => {}); }
}

export function openSeoMcpApp(request, body, view, forward, audit) {
  const mimeTypes = body?.params?._meta?.[CLIENT_CAPABILITIES_META_KEY]?.extensions?.[UI]?.mimeTypes;
  if (!Array.isArray(mimeTypes) || !mimeTypes.includes(MIME) ||
      !view.apps.some(({ appId }) => appId === "openseo")) return undefined;

  const handles = (name, allowed) => SOURCES.has(name)
    ? allowed.has(name)
    : PAIRS.has(name) && allowed.has(PAIRS.get(name));
  async function rpc(method, params = {}) {
    // Use OpenSEO's stateless compatibility transport internally. Never copy
    // client-supplied headers, method names, metadata or resource URLs.
    const msg = { jsonrpc: "2.0", id: 1, method, params: { ...params,
      _meta: { [CLIENT_CAPABILITIES_META_KEY]: { extensions: { [UI]: { mimeTypes: [MIME] } } } },
    } };
    const upstream = new Request(new URL("/mcp", request.url), { method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify(msg), signal: AbortSignal.any([request.signal, AbortSignal.timeout(method === "tools/call" ? 30_000 : 3_000)]),
    });
    return boundedRpc(await forward(upstream));
  }
  return {
    resource: RESOURCE,
    handles,
    async tools(allowed) {
      try {
        const { tools } = await rpc("tools/list");
        return tools.filter((tool) => handles(tool.name, allowed) &&
          (!PAIRS.has(tool.name) || tool._meta?.ui?.resourceUri === RESOURCE.uri));
      } catch {
        // A widget outage must not remove the ordinary ToolBus catalog.
        return [];
      }
    },
    async call(name, args) {
      const risk = name === "openseo_get_serp_results" ? "write" : "read";
      const event = { appId: "openseo", tool: name, decision: "allowed", risk };
      try {
        const result = await rpc("tools/call", { name, arguments: args });
        audit({ ...event, outcome: result.isError ? "tool_error" : "ok" });
        return result;
      } catch {
        audit({ ...event, outcome: "app_error" });
        throw new Error("OpenSEO MCP request failed");
      }
    },
    async read() {
      const { contents } = await rpc("resources/read", { uri: RESOURCE.uri });
      if (contents?.length !== 1 || contents[0].uri !== RESOURCE.uri ||
          contents[0].mimeType !== MIME || typeof contents[0].text !== "string") {
        throw new Error("Unexpected OpenSEO MCP resource");
      }
      return { contents };
    },
  };
}
