const share = /^\/s\/[A-Za-z0-9_-]{32}(?:\/(?:raw|og\.png)?)?$/;
const embed = /^\/e\/[A-Za-z0-9_-]{32}(?:\/(?:rankings|search-console))?\/?$/;
const data = /^\/e\/([A-Za-z0-9_-]{32})\/data$/;
const assets = new Set(["/report-widgets/v1.js", "/favicon.ico", "/android-chrome-512x512.png"]);

export function reportRoute(path, method) {
  const match = data.exec(path);
  if (match) return method === "POST" ? { token: match[1] } : null;
  if (method !== "GET") return null;
  if (embed.test(path)) return { frame: true };
  return share.test(path) || assets.has(path) ? {} : null;
}

function readWithDeadline(reader, signal) {
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason);
    if (signal.aborted) return abort();
    signal.addEventListener("abort", abort, { once: true });
    reader.read().then(resolve, reject).finally(() => signal.removeEventListener("abort", abort));
  });
}

function trackBody(body, signal, release) {
  const reader = body.getReader();
  let stopped = false;
  function finish() {
    if (stopped) return;
    stopped = true;
    signal.removeEventListener("abort", abort);
    release();
  }
  let controller;
  function abort() {
    if (stopped) return;
    finish();
    controller.error(signal.reason);
    void reader.cancel(signal.reason).catch(() => {});
  }
  return new ReadableStream({
    start(target) {
      controller = target;
      if (signal.aborted) abort();
      else signal.addEventListener("abort", abort, { once: true });
    },
    async pull(target) {
      try {
        const { done, value } = await reader.read();
        if (stopped) return;
        if (done) {
          finish();
          target.close();
        } else target.enqueue(value);
      } catch (error) {
        if (stopped) return;
        finish();
        target.error(error);
      }
    },
    cancel(reason) {
      finish();
      return reader.cancel(reason);
    },
  });
}

export function publicReportLimits(clock = Date.now, timeoutMs = 30_000, uploadTimeoutMs = 5000) {
  let window = 0, hits = 0, active = 0;
  const dataHits = new Map();
  return async (request, route, next) => {
    const current = Math.floor(clock() / 60_000);
    if (window !== current) {
      window = current;
      hits = 0;
      dataHits.clear();
    }
    const tokenHits = dataHits.get(route.token) ?? 0;
    if (active >= 12 || hits >= 600 || (route.token && tokenHits >= 30)) {
      return new Response(null, { status: 429, headers: { "retry-after": "60", "cache-control": "no-store" } });
    }
    active++;
    let streamed = false;
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(timeoutMs)]);
    hits++;
    if (route.token) dataHits.set(route.token, tokenHits + 1);
    try {
      if (route.token) {
        if (request.headers.get("origin") !== new URL(request.url).origin ||
            !/^application\/json(?:;|$)/i.test(request.headers.get("content-type") ?? "")) {
          return new Response(null, { status: 403 });
        }
        const reader = request.body?.getReader();
        const upload = AbortSignal.any([signal, AbortSignal.timeout(uploadTimeoutMs)]);
        try {
          const chunks = [];
          let length = 0;
          while (reader) {
            const { done, value } = await readWithDeadline(reader, upload);
            if (done) break;
            length += value.length;
            if (length > 16_384) {
              void reader.cancel().catch(() => {});
              return new Response(null, { status: 413 });
            }
            chunks.push(value);
          }
          if (!length) return new Response(null, { status: 400 });
          request = new Request(request.url, { method: "POST", headers: request.headers,
            body: Buffer.concat(chunks, length), signal });
        } catch {
          void reader?.cancel().catch(() => {});
          return new Response(null, { status: upload.aborted ? 408 : 400 });
        }
      } else {
        request = new Request(request, { signal });
      }
      const response = await next(request);
      const headers = new Headers(response.headers);
      headers.set("cache-control", "private, no-store");
      headers.set("referrer-policy", "no-referrer");
      headers.set("x-robots-tag", "noindex, nofollow");
      headers.set("x-content-type-options", "nosniff");
      const body = response.body && trackBody(response.body, signal, () => { active--; });
      streamed = Boolean(body);
      return new Response(body, { status: response.status, headers });
    } finally { if (!streamed) active--; }
  };
}
