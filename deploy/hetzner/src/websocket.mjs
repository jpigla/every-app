import { WebSocket, WebSocketServer } from "ws";

const MAX_MESSAGE = 1024 * 1024;
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const VALID_KEY = /^[A-Za-z0-9+/]{22}==$/;

export function attachWebSockets(server, toRequest, authorize, { recheckMs = 5_000 } = {}) {
  const selected = new WeakMap();
  const options = { maxPayload: MAX_MESSAGE, perMessageDeflate: false };
  const clients = new Set();
  const wss = new WebSocketServer({ ...options, noServer: true, clientTracking: false,
    handleProtocols: (_, req) => selected.get(req) || false });
  const reject = (socket, code, word) => {
    if (!socket.destroyed) socket.end(`HTTP/1.1 ${code} ${word}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  };
  server.on("upgrade", (incoming, socket, head) => {
    socket.on("error", () => socket.destroy());
    if (!authorize) return socket.destroy();
    // Reject invalid handshakes before contacting an app.
    if (incoming.method !== "GET" || incoming.headers.upgrade?.toLowerCase() !== "websocket" ||
        !incoming.headers.connection?.split(",").some((v) => v.trim().toLowerCase() === "upgrade") ||
        incoming.headers["sec-websocket-version"] !== "13" ||
        !VALID_KEY.test(incoming.headers["sec-websocket-key"] ?? "") ||
        incoming.headersDistinct["sec-websocket-key"]?.length !== 1) return reject(socket, 400, "Bad Request");
    const protocolHeader = incoming.headers["sec-websocket-protocol"];
    const protocols = protocolHeader === undefined ? [] : protocolHeader.split(",").map((v) => v.trim());
    if (protocols.length > 8 || !protocols.every((v) => v.length <= 128 && TOKEN.test(v)) ||
        new Set(protocols).size !== protocols.length) return reject(socket, 400, "Bad Request");
    if (clients.size >= 128) return reject(socket, 503, "Service Unavailable");
    clients.add(socket);
    socket.once("close", () => clients.delete(socket));
    socket.pause();
    const timeout = setTimeout(() => socket.destroy(), 12_000);
    socket.once("close", () => clearTimeout(timeout));

    void (async () => {
      const request = toRequest(incoming);
      if (!request) return reject(socket, 400, "Bad Request");
      const result = await authorize(request);
      if (socket.destroyed) return;
      if (!result.target) return reject(socket, result.status, "Upgrade Refused");
      const upstream = new WebSocket(result.target, protocols, { ...options, headers: result.headers,
        handshakeTimeout: 5_000, followRedirects: false });
      let downstream, checker, closing, expiry, revoking = false;
      const stop = () => {
        clearInterval(checker);
        clearTimeout(closing);
        clearTimeout(expiry);
        upstream.terminate();
        downstream?.terminate();
        socket.destroy();
      };
      socket.once("close", stop);
      upstream.on("error", () => {
        if (revoking) return;
        if (!downstream) return reject(socket, 502, "Bad Gateway");
        stop();
      });
      upstream.once("open", () => {
        if (socket.destroyed) return stop();
        selected.set(incoming, upstream.protocol);
        try {
          wss.handleUpgrade(incoming, socket, head, (client) => {
            downstream = client;
            clearTimeout(timeout);
            let checking = false;
            const revoke = () => {
              if (revoking) return;
              revoking = true;
              clearInterval(checker);
              // Stop app traffic immediately, but send a WS close frame before
              // tearing down TCP (TLS intermediaries may mask a bare reset).
              upstream.terminate();
              client.close(1008, "Access revoked");
              closing = setTimeout(stop, 2000);
            };
            if (result.lifetimeMs) expiry = setTimeout(stop, result.lifetimeMs);
            checker = setInterval(async () => {
              if (checking) return;
              checking = true;
              try { if (!await result.stillAllowed()) revoke(); }
              catch { revoke(); } finally { checking = false; }
            }, recheckMs);
            const forward = (receiver) => (data, binary) => {
              if (revoking) return;
              if (receiver.readyState !== WebSocket.OPEN || receiver.bufferedAmount > MAX_MESSAGE) return stop();
              receiver.send(data, { binary }, (error) => { if (error) stop(); });
            };
            upstream.on("message", forward(client));
            client.on("message", forward(upstream));
            client.on("error", stop);
            client.on("close", stop);
            socket.resume();
          });
        } catch { stop(); }
      });
      upstream.on("close", () => { if (downstream && !revoking) stop(); });
    })().catch(() => reject(socket, 503, "Service Unavailable"));
  });
  const drain = () => { for (const socket of clients) socket.destroy(); };
  server.on("close", drain);
  return drain;
}
