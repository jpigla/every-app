import https from "node:https";
import { BlockList, isIPv4 } from "node:net";
import { Readable } from "node:stream";
import { RemoteMcpClient, normalizeCatalog, normalizeRemoteCatalog } from "../../../packages/toolbus/src/index.ts";
import { catalogHash, IDENTITY_HEADER, TOOLS_CALL_PATH, TOOLS_PROTOCOL_VERSION } from "../../../packages/sdk/src/internal/index.ts";

const blocked = new BlockList();
// IPv4 only. Exclude special-use, private, loopback, link-local, multicast,
// shared address space, and documentation/benchmark addresses.
for (const [prefix, bits] of [
  ["0.0.0.0",8],["10.0.0.0",8],["100.64.0.0",10],["127.0.0.0",8],["169.254.0.0",16],
  ["172.16.0.0",12],["192.0.0.0",24],["192.0.2.0",24],["192.88.99.0",24],["192.168.0.0",16],
  ["198.18.0.0",15],["198.51.100.0",24],["203.0.113.0",24],["224.0.0.0",3],
]) blocked.addSubnet(prefix,bits,"ipv4");
const ID = /^[a-z][a-z0-9-]{0,40}$/;
const DNS = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TOOL = /^[A-Za-z0-9_.-]{1,128}$/;
const TOKEN = /^[A-Za-z0-9._~+\/=-]{8,2048}$/;
const fail = () => { throw new Error("Invalid remote MCP provider configuration"); };

export async function parseRemoteMcp(json, apps, readSecret) {
  const values = JSON.parse(json);
  if (!Array.isArray(values) || values.length > 30) fail();
  const byApp = new Map([...apps.values()].map((app) => [app.appId, app]));
  const seen = new Set(byApp.keys());
  const providers = new Map();
  for (const { id, app, name, url, ipv4, tools, bearerFile } of values) {
    if (typeof id !== "string" || !ID.test(id) || id === "everyapp" || seen.has(id) ||
        !byApp.get(app)?.tools || typeof name !== "string" || !name.trim() || name.length > 80 ||
        typeof url !== "string" || url.length > 1024 || typeof ipv4 !== "string" || !isIPv4(ipv4) || blocked.check(ipv4,"ipv4") ||
        !Array.isArray(tools) || !tools.length || tools.length > 50 ||
        tools.some((tool) => typeof tool !== "string" || !TOOL.test(tool)) || new Set(tools).size !== tools.length) fail();
    const endpoint = new URL(url);
    if (endpoint.protocol !== "https:" || !DNS.test(endpoint.hostname) || isIPv4(endpoint.hostname) ||
        endpoint.port || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) fail();
    let token;
    if (bearerFile !== undefined) {
      if (bearerFile !== `mcp-provider-${id}-token`) fail();
      token = (await readSecret(bearerFile)).trim();
      if (!TOKEN.test(token)) fail();
    }
    const list = providers.get(app) ?? [];
    if (list.length >= 3) fail();
    list.push({ id,name,url:endpoint.href,ipv4,tools:new Set(tools),token });
    providers.set(app,list);
    seen.add(id);
  }
  return providers;
}

export function pinnedMcpFetch(provider, send = https.request) {
  const endpoint = new URL(provider.url);
  return async (request) => {
    if (request.url !== endpoint.href || request.method !== "POST") throw new Error("Unexpected MCP provider request");
    const headers = {};
    for (const name of ["accept","content-type","mcp-method","mcp-name","mcp-protocol-version","mcp-session-id"]) {
      if (request.headers.has(name)) headers[name] = request.headers.get(name);
    }
    if (provider.token) headers.authorization = "Bearer " + provider.token;
    headers.host = endpoint.host;
    const body = await request.text();
    headers["content-length"] = Buffer.byteLength(body);
    return new Promise((resolve,reject) => {
      // Dial the operator-pinned address. TLS still verifies the configured
      // hostname via SNI. There is no DNS lookup, proxy, or redirect here.
      const call = send({ hostname:provider.ipv4, servername:endpoint.hostname, port:443, path:endpoint.pathname,
        headers, method:"POST", signal:request.signal, rejectUnauthorized:true, agent:false }, (incoming) => {
        const status = incoming.statusCode;
        if (!status || status < 200) { incoming.destroy(); reject(new Error("Invalid MCP provider HTTP response")); return; }
        const responseHeaders = {};
        for (const name of ["content-type","mcp-session-id"]) {
          if (typeof incoming.headers[name] === "string") responseHeaders[name] = incoming.headers[name];
        }
        try {
          const noBody = [204,205,304].includes(status);
          if (noBody) incoming.resume();
          resolve(new Response(noBody ? null : Readable.toWeb(incoming),{status,headers:responseHeaders}));
        } catch { incoming.destroy(); reject(new Error("Invalid MCP provider HTTP response")); }
      });
      call.on("error",reject);
      call.end(body);
    });
  };
}

export function remoteMcpAdapters(providersByApp, transport = pinnedMcpFetch) {
  const byId = new Map(), cache = new Map();
  for (const providers of providersByApp.values()) for (const provider of providers) byId.set(provider.id,provider);
  const remoteClient = (provider) => new RemoteMcpClient({
    url:provider.url,fetch:transport(provider),secrets:provider.token ? [provider.token] : [],
    headers:provider.token ? { authorization:"Bearer "+provider.token } : {},
    listTimeoutMs:3000,callTimeoutMs:7000,
  });
  async function snapshot(provider) {
    const current = cache.get(provider.id);
    if (current?.until > Date.now()) return current.result;
    const result = (async () => {
      const listing = await remoteClient(provider).listTools(AbortSignal.timeout(4000));
      if (listing.truncated || (provider.token && JSON.stringify(listing).includes(provider.token))) return null;
      const allowed = listing.tools.filter((tool) => provider.tools.has(tool.name) &&
        tool.annotations?.readOnlyHint === true && tool.annotations?.destructiveHint !== true &&
        tool.inputSchema?.type === "object");
      const normalized = normalizeRemoteCatalog(provider.id,provider.name,allowed,{risk:"read",tools:Object.create(null)});
      const hash = await catalogHash({tools:normalized.tools});
      const checked = normalizeCatalog(provider.id,{v:TOOLS_PROTOCOL_VERSION,hash,sdk:"remote",tools:normalized.tools});
      if (checked.status !== "ok") return null;
      return { map:normalized.map, app:{ rowId:provider.id,appId:provider.id,audience:`every-ard-remote-${provider.id}`,
        name:provider.name,baseUrl:"https://remote.invalid",catalogHash:hash,tools:checked.tools } };
    })().catch(() => null);
    cache.set(provider.id,{until:Date.now()+30_000,result});
    return result;
  }

  return {
    has: (id) => byId.has(id),
    invalidate: (id) => cache.delete(id),
    async list(id) {
      const entries = await Promise.all((providersByApp.get(id) ?? []).map(snapshot));
      return entries.filter(Boolean).map((entry) => entry.app);
    },
    async invoke(app, request) {
      const provider = byId.get(app.appId);
      if (!provider || request.method !== "POST" || new URL(request.url).pathname !== TOOLS_CALL_PATH ||
          !request.headers.has(IDENTITY_HEADER)) return new Response(null,{status:403});
      const unavailable = () => Response.json({v:TOOLS_PROTOCOL_VERSION,error:{code:"upstream_failed",message:"Remote MCP provider unavailable"}},{status:502});
      try {
        const input = await request.json();
        const current = await snapshot(provider);
        if (!current || current.app.catalogHash !== app.catalogHash) return unavailable();
        const tool = current.app.tools.find((item) => item.name === input.name && item.risk === "read");
        const name = tool && current.map.get(tool.name);
        if (!name || !provider.tools.has(name) || !input.arguments || Array.isArray(input.arguments) ||
            typeof input.arguments !== "object") return new Response(null,{status:403});
        // New MCP transport state for each invocation, not shared across callers.
        // Never send the signed app identity, browser session, or caller token upstream.
        const result = await remoteClient(provider).callTool(name,input.arguments,request.signal);
        if (provider.token && JSON.stringify(result).includes(provider.token)) return unavailable();
        if (result.content.some((entry) => entry.type !== "text" || typeof entry.text !== "string")) return unavailable();
        return Response.json({v:TOOLS_PROTOCOL_VERSION,catalogHash:app.catalogHash,result:{
          content:result.content.map(({text}) => ({type:"text",text})),
          ...(result.structuredContent ? {structuredContent:result.structuredContent} : {}),
          ...(result.isError === true ? {isError:true} : {}),
        }});
      } catch { return unavailable(); }
    },
  };
}
