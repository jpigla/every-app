import http from "node:http";
import { readFile } from "node:fs/promises";
import { verifyIdentityJwt } from "../../../packages/sdk/src/internal/identity.ts";

const publicKeys = [await readFile("/run/probe/identity-public.pem", "utf8")];
http.createServer(async (req, res) => {
  try {
    await verifyIdentityJwt(req.headers["x-everyapp-identity"] ?? "", {
      publicKeys, issuer: `https://${process.env.PORTAL_HOST}`, audience: "every-ard-probe",
    });
    res.writeHead(200, {
      "content-type": "text/plain; charset=utf-8",
    }).end("EveryApp-Identität am privaten HTTP-Dienst bestätigt.\n");
  } catch {
    res.writeHead(401).end();
  }
}).listen(8080, "0.0.0.0");
