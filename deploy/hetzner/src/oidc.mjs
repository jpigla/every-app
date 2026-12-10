import { hash } from "./store.mjs";
import * as oidc from "openid-client";
import { randomBytes } from "node:crypto";

export const random = () => randomBytes(32).toString("base64url");
const SESSION = "__Host-ard_session";
const LOGIN = "__Host-ard_login";
const CALLBACK = "/_ard/callback";

export function readCookie(request, name = SESSION) {
  const pairs = (request.headers.get("cookie") ?? "").split(";")
    .map((pair) => pair.trim()).filter((pair) => pair.startsWith(name + "="));
  const value = pairs[0]?.slice(name.length + 1);
  return pairs.length === 1 && /^[A-Za-z0-9_-]{43}$/.test(value) ? value : null;
}

function cookie(name, value, ttl) {
  return `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${ttl}`;
}

export const clearSession = () => cookie(SESSION, "", 0);

export function safeReturn(origin, value) {
  if (!value?.startsWith("/") || value.startsWith("//")) return "/";
  try {
    const url = new URL(value, origin);
    return url.origin === origin && (!url.pathname.startsWith("/_ard/") || ["/_ard/tokens","/_ard/mcp-connections"].includes(url.pathname))
      ? url.pathname + url.search : "/";
  } catch {
    return "/";
  }
}

export function createOidc(settings, db, discover = oidc.discovery) {
  let discovery;
  function configuration() {
    discovery ??= discover(new URL(settings.issuer), settings.id, settings.secret, undefined, { timeout: 5, execute: [oidc.enableNonRepudiationChecks] })
      .then((config) => {
        if (!config.serverMetadata().supportsPKCE()) throw new Error("OIDC issuer must support S256");
        config.timeout = 5;
        return config;
      }).catch((error) => { discovery = undefined; throw error; });
    return discovery;
  }

  return {
    async login(origin, returnTo, invitationHash) {
      const config = await configuration();
      const state = random(), browser = random(), verifier = oidc.randomPKCECodeVerifier(), nonce = random();
      const challenge = await oidc.calculatePKCECodeChallenge(verifier);
      await db.beginLogin(state, browser, new URL(origin).host, verifier, nonce, safeReturn(origin, returnTo), invitationHash);
      const authorization = oidc.buildAuthorizationUrl(config, {
        redirect_uri: origin + CALLBACK, scope: "openid profile email", state, nonce,
        code_challenge_method: "S256", code_challenge: challenge,
      });
      return new Response(null, { status: 303, headers: {
        location: authorization.href, "set-cookie": cookie(LOGIN, browser, 300),
      } });
    },

    async callback(request) {
      const url = new URL(request.url);
      const state = url.searchParams.get("state");
      const browser = readCookie(request, LOGIN);
      if (!browser || !state || !/^[A-Za-z0-9_-]{43}$/.test(state)) {
        return new Response("Ungültige Anmeldung", { status: 400 });
      }
      const attempt = await db.consumeLogin(state, browser, url.host);
      if (!attempt) return new Response("Ungültige Anmeldung", { status: 400 });

      const config = await configuration();
      let claims;
      try {
        const tokens = await oidc.authorizationCodeGrant(config, url, {
          pkceCodeVerifier: attempt.verifier, expectedState: state,
          expectedNonce: attempt.nonce, idTokenExpected: true,
        });
        claims = tokens.claims();
      } catch {
        return new Response("Anmeldung fehlgeschlagen", { status: 401 });
      }
      if (!claims || claims.iss !== settings.issuer || typeof claims.sub !== "string" ||
          !claims.sub || typeof claims.email !== "string" || claims.email_verified !== true) {
        return new Response("Verifizierte E-Mail-Adresse erforderlich", { status: 403 });
      }
      const session = random();
      const opened = attempt.invitation_hash
        ? await db.invites.claim({ issuer: claims.iss, subject: claims.sub, email: claims.email },
          attempt.invitation_hash, hash(session), url.host)
        : await db.openSession(session, claims.iss, claims.sub, claims.email, url.host);
      if (!opened) {
        return new Response("Keine Freigabe für das Portal", { status: 403 });
      }
      const headers = new Headers({ location: safeReturn(url.origin, attempt.return_to) });
      headers.append("set-cookie", cookie(SESSION, session, 1800));
      headers.append("set-cookie", cookie(LOGIN, "", 0));
      return new Response(null, { status: 303, headers });
    },
  };
}
