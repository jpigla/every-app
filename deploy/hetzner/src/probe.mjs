import http from "node:http";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { verifyIdentityJwt } from "../../../packages/sdk/src/internal/identity.ts";

export function probeHandler({ issuer, publicKeys }) {
  return async (req, res) => {
    try {
      await verifyIdentityJwt(req.headers["x-everyapp-identity"] ?? "", {
        publicKeys, issuer, audience: "every-ard-probe",
      });
      res.writeHead(200, {
        "content-type": "text/plain; charset=utf-8",
      }).end("EveryApp-Identität am privaten HTTP-Dienst bestätigt.\n");
    } catch {
      res.writeHead(401).end();
    }
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const publicKeys = [await readFile("/run/probe/identity-public.pem", "utf8")];
  const issuer = `https://${process.env.PORTAL_HOST}`;
  http.createServer(probeHandler({ issuer, publicKeys })).listen(8080, "0.0.0.0");
}
