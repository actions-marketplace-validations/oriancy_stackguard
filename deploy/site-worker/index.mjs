// Serves site/ as-is with strict Grade A+ security headers and deterministic /go/* 302 checkout/install redirects.
const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'sha256-7agNj98gaeIFadD5Bz67ZHC5taMxrQfVo6GFyIjtCww=' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self'; font-src 'self'; connect-src 'self' https://api.polar.sh https://cloudflareinsights.com https://waitlist.oriancy.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self' https://buy.polar.sh https://waitlist.oriancy.com"
};

const GO_REDIRECTS = {
  "/go/team": "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF?discount_code=FOUNDING",
  "/go/pro-team": "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF?discount_code=FOUNDING",
  "/go/stackguard-team": "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF?discount_code=FOUNDING",
  "/go/founding": "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF?discount_code=FOUNDING",
  "/go/agency": "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF?discount_code=FOUNDING&utm_content=agency",
  "/go/stackblueprint": "https://stackblueprint.oriancy.com/#kits",
  "/go/solo": "https://buy.polar.sh/polar_cl_J6TytmtWdq3JO9G8bSFp3F1WDjXFwAsrcxGHB3FglYe",
  "/go/pro-solo": "https://buy.polar.sh/polar_cl_J6TytmtWdq3JO9G8bSFp3F1WDjXFwAsrcxGHB3FglYe",
  // Legacy Quartet links redirect cleanly to StackGuard Pro pricing (Quartet discontinued)
  "/go/quartet": "https://stackguard.oriancy.com/#pricing",
  "/go/quartet-solo": "https://stackguard.oriancy.com/#pricing",
  "/go/quartet-team": "https://stackguard.oriancy.com/#pricing",
  "/go/openvsx": "https://open-vsx.org/extension/oriancy/stackguard",
  "/go/vsix": "https://github.com/oriancy/stackguard/releases/latest",
  "/go/github": "https://github.com/oriancy/stackguard",
  "/go/report": "https://stackguard.oriancy.com/sample-audit-report.html"
};

const EMAIL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const TRACKING_KEYS = ["utm_source", "utm_medium", "utm_campaign", "utm_content"];
const TRACKING_VALUE_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const DISCOUNT_CODE_RE = /^[A-Za-z0-9_-]{2,32}$/;
const POLAR_BOT_UA_RE = /\b(?:GPTBot|ClaudeBot|Claude-SearchBot|OAI-SearchBot|PerplexityBot|Bytespider|AhrefsBot|SemrushBot|MJ12bot|DotBot|PetalBot|Baiduspider|YandexBot|Sogou|DataForSeoBot|CCBot|Amazonbot|Meta-ExternalAgent|Scrapy|Barkrowler|BLEXBot|HeadlessChrome|Googlebot|Bingbot|Applebot|DuckDuckBot|Qwantify|ia_archiver|Slackbot|Discordbot|Twitterbot|facebookexternalhit|LinkedInBot|WhatsApp|TelegramBot|SkypeUriPreview|Mimecast|Proofpoint|Barracuda|SafeLinks|UrlScan|UptimeRobot|Pingdom|Chrome-Lighthouse|GTmetrix|Pagespeed|wget|python-requests|httpx|aiohttp|Go-http-client|axios|undici|node-fetch|libwww|okhttp)\b/i;

function isPrefetchOrPreview(request) {
  const sp = `${request.headers.get("sec-purpose") || ""} ${request.headers.get("purpose") || ""} ${request.headers.get("x-purpose") || ""} ${request.headers.get("x-moz") || ""}`;
  return /\b(?:prefetch|prerender|preview)\b/i.test(sp);
}

function isPolarHost(hostname) {
  return hostname === "buy.polar.sh" || hostname === "polar.sh";
}

function normalizeCustomerEmail(raw) {
  if (typeof raw !== "string") return null;
  const cleaned = raw.trim().toLowerCase();
  if (!cleaned || cleaned.length > 254 || /[\r\n\s]/.test(cleaned)) return null;
  if (!EMAIL_RE.test(cleaned)) return null;
  const [, domain] = cleaned.split("@");
  if (!domain || domain.length > 253 || domain.includes("..")) return null;
  const tld = domain.split(".").pop();
  if (!tld || tld.length < 2 || !/^[a-z0-9-]+$/.test(tld)) return null;
  return cleaned;
}

function buildRedirectLocation(baseLocation, incomingUrl) {
  const targetUrl = new URL(baseLocation);
  if (isPolarHost(targetUrl.hostname)) {
    const customerEmail = normalizeCustomerEmail(incomingUrl.searchParams.get("customer_email"));
    if (customerEmail && !targetUrl.searchParams.has("customer_email")) {
      targetUrl.searchParams.set("customer_email", customerEmail);
    }
    const discountCode = incomingUrl.searchParams.get("discount_code") ?? "";
    if (DISCOUNT_CODE_RE.test(discountCode) && !targetUrl.searchParams.has("discount_code")) {
      targetUrl.searchParams.set("discount_code", discountCode.toUpperCase());
    }
    for (const key of TRACKING_KEYS) {
      const val = incomingUrl.searchParams.get(key) ?? "";
      if (TRACKING_VALUE_RE.test(val) && !targetUrl.searchParams.has(key)) {
        targetUrl.searchParams.set(key, val);
      }
    }
    const shortSource = incomingUrl.searchParams.get("s") ?? "";
    if (TRACKING_VALUE_RE.test(shortSource) && !targetUrl.searchParams.has("utm_source")) {
      targetUrl.searchParams.set("utm_source", shortSource);
    }
  }
  return targetUrl.href;
}

function cacheControlFor(pathname) {
  if (pathname.endsWith(".html")) return "public, max-age=300, stale-while-revalidate=3600";
  if (/\.(?:m?js|css|svg|png|jpe?g|webp|ico|woff2?|mp4|webm)$/i.test(pathname)) {
    return "public, max-age=86400, stale-while-revalidate=604800";
  }
  if (/\.(?:xml|txt|json)$/i.test(pathname)) {
    return "public, max-age=3600, stale-while-revalidate=86400";
  }
  return null;
}

// Cloudflare Web Analytics manual setup snippet (canonical type="module" format, T-09a).
// Must stay in sync with the site's Web Analytics manual snippet; the zone's Web Analytics
// site (auto_install=false, manual setup) accepts this snippet's POSTs to cloudflareinsights.com.
const CF_BEACON = '<script type="module" src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon=\'{"token":"b9c413e460e449f4b9055a131f9f585e"}\'></script>';
async function withBeacon(resp, headers, method) {
  if (
    method === "HEAD" ||
    resp.status === 101 ||
    resp.status === 204 ||
    resp.status === 205 ||
    resp.status === 304 ||
    !(headers.get("content-type") || "").toLowerCase().includes("text/html")
  ) {
    return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers });
  }
  headers.delete("content-length");
  const html = await resp.text();
  const out = html.includes("static.cloudflareinsights.com/beacon.min.js")
    ? html
    : html.replace(/<\/body>/i, `${CF_BEACON}\n</body>`);
  return new Response(out, { status: resp.status, statusText: resp.statusText, headers });
}

const BADGE_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="210" height="22" role="img" aria-label="StackGuard: 74 Rules · 0-Egress"><title>StackGuard: 74 Rules · 0-Egress</title><rect width="84" height="22" rx="4" fill="#141413"/><rect x="80" width="130" height="22" rx="4" fill="#166534"/><rect x="80" width="6" height="22" fill="#166534"/><g fill="#F7F5F0" text-anchor="middle" font-family="ui-sans-serif,system-ui,-apple-system,sans-serif" font-size="11" font-weight="600"><text x="42" y="15">StackGuard</text><text x="145" y="15">74 Rules · 0-Egress</text></g></svg>`;

const LEGACY_REDIRECT_HOSTS = new Set(["runnerproof.oriancy.com", "leastproof.oriancy.com"]);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol === "http:") {
      const httpsUrl = new URL(url.href);
      httpsUrl.protocol = "https:";
      return new Response(null, {
        status: 301,
        headers: {
          Location: httpsUrl.href,
          "Cache-Control": "public, max-age=3600",
        },
      });
    }
    const cleanPath = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, "") : url.pathname;
    if (LEGACY_REDIRECT_HOSTS.has(url.hostname.toLowerCase())) {
      const target =
        cleanPath === "/checker" ||
        cleanPath === "/checker.html" ||
        cleanPath === "/github-actions-security-scanner.html" ||
        cleanPath === "/fix-github-actions-permissions-write-all.html"
          ? "https://stackguard.oriancy.com/checker.html"
          : "https://stackguard.oriancy.com/";
      const headers = new Headers(SECURITY_HEADERS);
      headers.set("Location", target);
      headers.set("Cache-Control", "public, max-age=3600");
      return new Response(null, { status: 301, headers });
    }
    if (cleanPath === "/benchmark" || cleanPath === "/benchmark.html") {
      const headers = new Headers(SECURITY_HEADERS);
      headers.set("Location", "https://stackguard.oriancy.com/n8n-mcp-security-benchmark-2026.html");
      headers.set("Cache-Control", "public, max-age=3600");
      return new Response(null, { status: 301, headers });
    }
    if (cleanPath === "/badge.svg" || cleanPath === "/badge") {
      const headers = new Headers({
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": "public, max-age=86400, stale-while-revalidate=604800",
        "X-Content-Type-Options": "nosniff",
        "Access-Control-Allow-Origin": "*",
      });
      return new Response(request.method === "HEAD" ? null : BADGE_SVG, { status: 200, headers });
    }
    if (Object.prototype.hasOwnProperty.call(GO_REDIRECTS, cleanPath)) {
      const headers = new Headers(SECURITY_HEADERS);
      headers.set("Cache-Control", "no-store");
      headers.set("Referrer-Policy", "no-referrer");
      headers.set("X-Robots-Tag", "noindex, nofollow");
      const ua = request.headers.get("user-agent") || "";
      const targetHref = buildRedirectLocation(GO_REDIRECTS[cleanPath], url);
      const isPolar = isPolarHost(new URL(targetHref).hostname);
      if (isPolar && isPrefetchOrPreview(request)) {
        return new Response(null, { status: 204, headers });
      }
      if ((request.method === "GET" || request.method === "HEAD") && POLAR_BOT_UA_RE.test(ua)) {
        return new Response(null, { status: 403, headers });
      }
      headers.set("Location", targetHref);
      return new Response(null, { status: 302, headers });
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      const headers = new Headers(SECURITY_HEADERS);
      headers.set("Allow", "GET, HEAD");
      headers.set("Cache-Control", "no-store");
      return new Response("Method Not Allowed", { status: 405, headers });
    }
    if (url.pathname === "/") url.pathname = "/index.html";
    const resp = await env.ASSETS.fetch(new Request(url, request));
    const headers = new Headers(resp.headers);
    for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
      headers.set(key, value);
    }
    const cc = cacheControlFor(url.pathname);
    if (cc) headers.set("Cache-Control", cc);
    if (url.pathname === "/checker.html" || url.pathname === "/checker") {
      return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers });
    }
    return withBeacon(resp, headers, request.method);
  },
};
