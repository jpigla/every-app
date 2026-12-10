import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import { parseApps, parseRemoteMcp, pinnedMcpFetch, remoteMcpAdapters } from "../dist/gateway.mjs";
import { fixture, hasDatabase, host, request } from "./fixture.mjs";

const provider = { id:"metrics", app:"probe", name:"Metrics", url:"https://vendor.example.test/mcp", ipv4:"8.8.8.8",
  tools:["read_metrics","unsafe_read","write_metrics"], bearerFile:"mcp-provider-metrics-token" };
const secret = "fixture-secret-token";
const apps = parseApps(host,'[{"id":"probe","name":"Probe","target":"http://10.1.1.1","tools":true}]');
const parse = (data) => parseRemoteMcp(JSON.stringify(data),apps,async () => secret);

test("external MCP configuration rejects non-public or ambiguous targets",async () => {
  for (const change of [{ ipv4:"127.0.0.1" },{ ipv4:"169.254.169.254" },{ ipv4:"100.64.5.6" },{ ipv4:"::1" },
    { ipv4:"10.1.1.1" },{ ipv4:"172.16.0.1" },{ ipv4:"192.168.10.1" },{ ipv4:"198.19.0.1" },
    { url:"http://vendor.example.test/mcp" },{ url:"https://1.1.1.1/mcp" },{ url:"https://vendor.example.test:8443/mcp" },
    { url:"https://vendor.example.test/mcp?token=anything" },{ url:"https://user@vendor.example.test/mcp" },
    { id:"probe" },{ app:"unknown" },{ bearerFile:"../../identity.pem" }]) {
    await assert.rejects(parse([{...provider,...change}]));
  }
  await assert.rejects(parse([provider,provider]));
  assert.equal((await parse([provider])).get("probe")[0].url,provider.url);
});

test("MCP transport dials a pinned IPv4 with TLS hostname checking and an isolated header allowlist", async () => {
  const descriptor = (await parse([provider])).get("probe")[0];
  const seen = [];
  const send = (opts, callback) => {
    const call = new EventEmitter();
    call.end = (body) => {
      seen.push({opts,body});
      const incoming = Readable.from([Buffer.from("redirect ignored")]);
      incoming.statusCode = 302;
      incoming.headers = { location:"https://other.example.test", "content-type":"text/plain", "set-cookie":"source=bad" };
      callback(incoming);
    };
    return call;
  };
  const fetcher = pinnedMcpFetch(descriptor,send);
  const check = await fetcher(new Request(provider.url,{
    method:"POST",body:"{}",headers:{ "content-type":"application/json","x-everyapp-identity":"caller",
      cookie:"private=1",authorization:"Bearer do-not-forward" },
  }));
  assert.equal(check.status,302);
  await check.text();
  assert.equal(check.headers.get("location"),null);
  assert.equal(check.headers.get("set-cookie"),null);
  assert.equal(seen[0].opts.hostname,provider.ipv4);
  assert.equal(seen[0].opts.servername,"vendor.example.test");
  assert.equal(seen[0].opts.rejectUnauthorized,true);
  assert.equal(seen[0].opts.path,"/mcp");
  assert.deepEqual(seen[0].opts.headers,{ "content-type":"application/json",authorization:"Bearer "+secret,
    host:"vendor.example.test","content-length":2 });
  await assert.rejects(fetcher(new Request("https://other.example.test/mcp",{method:"POST"})));
  assert.equal(seen.length,1);
});

test("MCP exposes only approved remote reads for the bound app; provider credential and ACL are isolated", { skip: !hasDatabase }, async (t) => {
  let exposeSecret = false, redirect = false;
  const seen = [];
  const upstream = () => async (req) => {
    const body = await req.json();
    seen.push({url:req.url,headers:req.headers,body});
    if (redirect) return new Response(null,{status:302,headers:{location:"https://other.example.test"}});
    if (body.method === "tools/list") return Response.json({jsonrpc:"2.0",id:body.id,result:{
      tools:[
        ["read_metrics",{readOnlyHint:true}],["unlisted",{readOnlyHint:true}],["unsafe_read",{readOnlyHint:true,destructiveHint:true}],
        ["write_metrics",{readOnlyHint:false}],
      ].map(([name,annotations])=>({name,annotations,description:name,inputSchema:{type:"object",properties:{},additionalProperties:false}})),
    }});
    return Response.json({jsonrpc:"2.0",id:body.id,result:{content:[{type:"text",text:exposeSecret ? secret : "metric response"}]}});
  };
  const remote = remoteMcpAdapters(await parse([provider]),upstream);
  const f = await fixture({remote});
  t.after(() => f.close());
  const first = await request(f.port,host,"/_ard/login");
  const callback = new URL(f.authorize(first.headers.get("location")));
  const done = await request(f.port,host,callback.pathname+callback.search,{headers:{
    cookie:first.headers.getSetCookie()[0].split(";")[0],
  }});
  const cookie = done.headers.getSetCookie()[0].split(";")[0];
  const created = await request(f.port,host,"/_ard/tokens",{method:"POST",headers:{cookie,origin:"https://"+host,
    "content-type":"application/x-www-form-urlencoded"},body:"label=test&app_id=probe&scope=mcp%3Aread"});
  const token = (await created.text()).match(/epat_[a-f0-9]{64}/)?.[0];
  assert.ok(token);
  const headers = {authorization:"Bearer "+token,accept:"application/json, text/event-stream","content-type":"application/json"};
  const mcp = (method,params) => request(f.port,host,"/mcp",{method:"POST",headers,body:JSON.stringify({jsonrpc:"2.0",id:1,method,params})});
  const info = await mcp("initialize",{protocolVersion:"2025-11-25",capabilities:{},clientInfo:{name:"fixture",version:"1"}});
  assert.equal(info.status,200);
  headers["mcp-session-id"] = info.headers.get("mcp-session-id");
  headers["mcp-protocol-version"] = "2025-11-25";
  const list = (await (await mcp("tools/list",{})).json()).result.tools.map((item)=>item.name);
  assert.ok(list.includes("probe_read_note"));
  assert.deepEqual(list.filter((name)=>name.startsWith("metrics_")),["metrics_read_metrics"],JSON.stringify({list,seen:seen.map(x=>x.body.method)}));
  const call = (name,args={}) => mcp("tools/call",{name,arguments:args});
  await call("metrics_write_metrics");
  await call("metrics_read_metrics",{excess:true});
  assert.equal(seen.filter((item)=>item.body.method==="tools/call").length,0);
  assert.equal((await (await call("metrics_read_metrics")).json()).result.content[0].text,"metric response");
  exposeSecret = true;
  const refusal = await (await call("metrics_read_metrics")).text();
  assert.doesNotMatch(refusal,/fixture-secret-token/);
  assert.match(refusal,/isError/);
  redirect = true;
  const denied = await (await call("metrics_read_metrics")).text();
  assert.match(denied,/isError/);
  assert.ok(seen.length >= 4);
  for (const request of seen) {
    assert.equal(request.url,provider.url);
    assert.equal(request.headers.get("authorization"),"Bearer "+secret);
    assert.equal(request.headers.get("cookie"),null);
    assert.equal(request.headers.get("x-everyapp-identity"),null);
  }
  await f.revoke();
  const before = seen.length;
  assert.equal((await call("metrics_read_metrics")).status,403);
  assert.equal(seen.length,before);
});
