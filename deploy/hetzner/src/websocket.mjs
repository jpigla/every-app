import http from "node:http";
import { createHash } from "node:crypto";

const MAX_SOCKETS = 64;
const HANDSHAKE_TIMEOUT = 5000;
// Do not keep a connection beyond the signed identity's 120s lifetime.
const SOCKET_LIFETIME = 110_000;
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

export function socketHandler(handler, validHost) {
  const clients = new Set();
  let closing = false;
  const upgrade = async (incoming, client, head) => {
    const reject = (status) => {
      if (!client.destroyed) client.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    };
    client.on("error", () => client.destroy());
    const host = incoming.headers.host;
    const key = incoming.headers["sec-websocket-key"];
    if (!validHost(host) || incoming.headersDistinct.host?.length !== 1 ||
        incoming.method !== "GET" || incoming.headers.upgrade?.toLowerCase() !== "websocket" ||
        incoming.headers["sec-websocket-version"] !== "13" ||
        !/^[A-Za-z0-9+/]{22}==$/.test(key ?? "") ||
        !incoming.url?.startsWith("/agents/") || incoming.url.includes("\\") ||
        incoming.headers.origin !== `https://${host}` ||
        incoming.headers["content-length"] !== undefined || incoming.headers["transfer-encoding"] !== undefined) {
      return reject(400);
    }
    const url = new URL(`https://${host}${incoming.url}`);
    if (!url.pathname.startsWith("/agents/")) return reject(400);
    if (closing) return reject(503);
    if (clients.size >= MAX_SOCKETS) return reject(429);
    clients.add(client);
    let backend;
    let attempt;
    let handshakeDeadline;
    const deadline = setTimeout(() => client.destroy(), SOCKET_LIFETIME);
    client.once("close", () => {
      clients.delete(client);
      clearTimeout(deadline);
      clearTimeout(handshakeDeadline);
      backend?.destroy();
      attempt?.destroy();
    });
    client.pause();
    try {
      const request = new Request(url, { headers: incoming.headers });
      const result = await handler(request, false, (outgoing, app) => {
        if (client.destroyed) return new Response(null, { status: 408 });
        const target = new URL(app.upstream);
        target.pathname = url.pathname;
        target.search = url.search;
        const protocols = outgoing.headers.get("sec-websocket-protocol");
        const headers = {
          connection: "Upgrade", upgrade: "websocket", origin: url.origin,
          "sec-websocket-version": "13", "sec-websocket-key": key,
          "x-forwarded-host": host, "x-forwarded-proto": "https",
          "x-everyapp-identity": outgoing.headers.get("x-everyapp-identity"),
          ...(protocols ? { "sec-websocket-protocol": protocols } : {}),
        };
        attempt = http.request(target, { headers });
        handshakeDeadline = setTimeout(() => attempt.destroy(new Error("Handshake timed out")), HANDSHAKE_TIMEOUT);
        attempt.once("error", () => { if (!backend) reject(502); });
        attempt.once("response", (response) => {
          clearTimeout(handshakeDeadline);
          response.destroy();
          reject(response.statusCode === 401 || response.statusCode === 403 ? response.statusCode : 502);
        });
        attempt.once("upgrade", (response, socket, upstreamHead) => {
          clearTimeout(handshakeDeadline);
          if (client.destroyed) { socket.destroy(); return; }
          const accept = createHash("sha1").update(key + WS_GUID).digest("base64");
          const protocol = response.headers["sec-websocket-protocol"];
          if (response.statusCode !== 101 || response.headers.upgrade?.toLowerCase() !== "websocket" ||
              response.headers["sec-websocket-accept"] !== accept || response.headers["sec-websocket-extensions"] ||
              (protocol && !protocols?.split(",").map((value) => value.trim()).includes(protocol))) {
            socket.destroy();
            reject(502);
            return;
          }
          backend = socket;
          backend.on("error", () => backend.destroy());
          backend.once("close", () => client.destroy());
          client.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
            `Sec-WebSocket-Accept: ${accept}\r\n` +
            (protocol ? `Sec-WebSocket-Protocol: ${protocol}\r\n` : "") + "\r\n");
          if (head.length) backend.write(head);
          if (upstreamHead.length) client.write(upstreamHead);
          client.pipe(backend);
          backend.pipe(client);
        });
        attempt.end();
        // Internal acknowledgement. The real upgrade is relayed above.
        return new Response(null, { status: 204 });
      });
      if (result.status !== 204) {
        await result.body?.cancel();
        reject([400, 401, 403, 404].includes(result.status) ? result.status : 503);
      }
    } catch { reject(503); }
  };
  return {
    upgrade,
    close() {
      closing = true;
      for (const client of clients) client.destroy();
    },
  };
}
