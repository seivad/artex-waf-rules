import { createRemoteJWKSet, jwtVerify } from "jose";
import page from "./index.html";
import client from "./report.client.js";
import { queryEvents, ReportError } from "./analytics.js";

const baseHeaders = {
  "Cache-Control": "private, no-store, max-age=0",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "X-Robots-Tag": "noindex, nofollow",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
};

function reply(text, status, type = "text/plain", extra = {}) {
  return new Response(text, {
    status,
    headers: { ...baseHeaders, "Content-Type": type + "; charset=utf-8", ...extra },
  });
}

async function authorized(request, env, url) {
  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!token || url.protocol !== "https:" || url.host !== env.APP_HOST ||
      !env.APP_HOST || env.APP_HOST.endsWith(".workers.dev") ||
      env.APP_HOST === "waf-report.example.com" ||
      !/^[a-z0-9][a-z0-9-]*\.cloudflareaccess\.com$/.test(env.TEAM_DOMAIN) ||
      env.TEAM_DOMAIN === "replace-me.cloudflareaccess.com" ||
      !/^[a-f0-9]{64}$/i.test(env.ACCESS_AUD)) return false;

  const issuer = "https://" + env.TEAM_DOMAIN;
  const keys = createRemoteJWKSet(new URL(issuer + "/cdn-cgi/access/certs"));
  try {
    const { payload } = await jwtVerify(token, keys, {
      algorithms: ["RS256"], issuer, audience: env.ACCESS_AUD,
      requiredClaims: ["exp", "iat", "sub", "email"],
    });
    return payload.type === "app" && typeof payload.email === "string" && !!payload.email;
  } catch {
    return false;
  }
}

async function readFilter(request) {
  // HTTP/2 requests can omit Content-Length. Enforce the limit on actual bytes.
  if (!request.body) throw new ReportError("Missing JSON body.");
  const bytes = new Uint8Array(2048);
  let size = 0;
  for await (const chunk of request.body) {
    if (chunk.length > bytes.length - size) throw new ReportError("Request too large.", 413);
    bytes.set(chunk, size);
    size += chunk.length;
  }
  try {
    return JSON.parse(new TextDecoder().decode(bytes.subarray(0, size)));
  } catch {
    throw new ReportError("Invalid JSON");
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!(await authorized(request, env, url))) return reply("Forbidden", 403);
    if (url.pathname === "/" && request.method === "GET") {
      const nonce = crypto.randomUUID();
      const html = page.replaceAll("__NONCE__", nonce).replace("__CLIENT__", () => client);
      return reply(html, 200, "text/html", {
        "Content-Security-Policy": [
          "default-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'none'",
          "connect-src 'self'", "script-src 'nonce-" + nonce + "'", "style-src 'nonce-" + nonce + "'",
        ].join("; "),
      });
    }
    if (url.pathname !== "/api/report") return reply("Not found", 404);
    if (request.method !== "POST") return reply("POST required", 405, "text/plain", { Allow: "POST" });
    if (request.headers.get("Origin") !== url.origin ||
        request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/json") {
      return reply("Same-origin JSON required", 403);
    }
    try {
      const result = await queryEvents(env, await readFilter(request));
      return reply(JSON.stringify(result), 200, "application/json");
    } catch (e) {
      if (e instanceof ReportError) return reply(e.message, e.status);
      console.error(JSON.stringify({ message: "Analytics request failed" }));
      return reply("Analytics unavailable. Try again or check the Worker configuration.", 502);
    }
  },
};
