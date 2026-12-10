import { build } from "esbuild";
import { fileURLToPath } from "node:url";

const path = (url) => fileURLToPath(new URL(url, import.meta.url));

await build({
  entryPoints: { gateway: "src/gateway.mjs", probe: "src/probe.mjs" },
  bundle: true,
  platform: "node",
  target: "node22",
  format: "esm",
  outdir: "dist",
  outExtension: { ".js": ".mjs" },
  external: ["pg", "openid-client", "ws", "@modelcontextprotocol/server"],
  nodePaths: [path("node_modules")],
  alias: { "@every-app/sdk/internal": path("../../packages/sdk/src/internal/index.ts") },
});
