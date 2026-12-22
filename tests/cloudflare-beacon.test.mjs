import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const SITE_DIR = path.join(ROOT, "site");
const WORKER_PATH = path.join(ROOT, "deploy", "site-worker", "index.mjs");

// Canonical Cloudflare Web Analytics manual-setup snippet (T-09a).
// Cloudflare rejects manual-snippet RUM POSTs while the site stays in automatic setup
// (POST https://cloudflareinsights.com/cdn-cgi/rum -> 404 without CORS headers), and the
// dashboard manual snippet is now type="module" (per Cloudflare Web Analytics FAQ).
const BEACON_SRC = "https://static.cloudflareinsights.com/beacon.min.js";
const RUM_TOKEN = "b9c413e460e449f4b9055a131f9f585e";
const CANONICAL_SNIPPET_RE = new RegExp(
  `<script type="module" src="${BEACON_SRC.replace(/[/.]/g, "\\$&")}" data-cf-beacon='\\{"token": ?"${RUM_TOKEN}"\\}'></script>`,
);
const LEGACY_SNIPPET_RE = /<script defer src="https:\/\/static\.cloudflareinsights\.com\/beacon\.min\.js"/;
// Inside index.mjs the snippet lives in a JS string literal: quotes are escaped as \'
const CANONICAL_SOURCE_LITERAL = `<script type="module" src="${BEACON_SRC}" data-cf-beacon=\\'{"token":"${RUM_TOKEN}"}\\'></script>`;

function listSiteHtmlFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      listSiteHtmlFiles(full, acc);
    } else if (entry.name.endsWith(".html")) {
      acc.push(full);
    }
  }
  return acc;
}

test("worker injects the canonical type=module Cloudflare beacon (no legacy defer format)", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const CANONICAL_SOURCE = `<script type="module" src="${BEACON_SRC}" data-cf-beacon='{"token":"${RUM_TOKEN}"}'></script>`;
  const makeEnv = (includesBeacon = false) => ({
    ASSETS: {
      fetch: async () => {
        const html = includesBeacon
          ? `<body>${CANONICAL_SOURCE}<p>x</p></body>`
          : "<!doctype html><html><body><h1>Hi</h1></body></html>";
        return new Response(html, { headers: { "content-type": "text/html; charset=utf-8" } });
      },
    },
  });

  const env = makeEnv();
  const resp = await worker.fetch(new Request("https://stackguard.oriancy.com/"), env);
  const html = await resp.text();
  const matches = html.match(CANONICAL_SNIPPET_RE) ?? [];
  assert.equal(matches.length, 1, "worker must inject exactly one canonical type=module beacon");
  assert.ok(!LEGACY_SNIPPET_RE.test(html), "worker must not inject the legacy defer beacon format");

  assert.ok(
    (resp.headers.get("Content-Security-Policy") || "").includes("https://static.cloudflareinsights.com"),
    "CSP script-src must allow the Cloudflare beacon script host",
  );
  assert.ok(
    (resp.headers.get("Content-Security-Policy") || "").includes("https://cloudflareinsights.com"),
    "CSP connect-src must allow the Cloudflare RUM endpoint",
  );

  // Pages that already embed the canonical snippet must not receive a second one (no double-tracking).
  const env2 = makeEnv(true);
  const resp2 = await worker.fetch(new Request("https://stackguard.oriancy.com/stackguard-vs-trivy-hadolint.html"), env2);
  const html2 = await resp2.text();
  assert.equal((html2.match(CANONICAL_SNIPPET_RE) ?? []).length, 1, "existing canonical beacon must not be duplicated");

  // checker.html stays strictly 0-egress: never served with a beacon.
  const env3 = makeEnv();
  const resp3 = await worker.fetch(new Request("https://stackguard.oriancy.com/checker.html"), env3);
  const html3 = await resp3.text();
  assert.ok(!html3.includes("cloudflareinsights"), "checker.html must never include any Cloudflare beacon (0-egress)");
});

test("worker source pins the canonical beacon constant and never the legacy defer format", () => {
  const src = fs.readFileSync(WORKER_PATH, "utf8");
  assert.ok(src.includes(CANONICAL_SOURCE_LITERAL), "index.mjs CF_BEACON must match the canonical type=module snippet");
  assert.ok(!LEGACY_SNIPPET_RE.test(src), "index.mjs must not contain the legacy defer beacon snippet");
});

test("site HTML pages embed the canonical beacon at most once and never the legacy format", () => {
  const files = listSiteHtmlFiles(SITE_DIR);
  assert.ok(files.length > 10, "expected the full site/ HTML corpus");
  for (const file of files) {
    const html = fs.readFileSync(file, "utf8");
    const canonicalCount = (html.match(CANONICAL_SNIPPET_RE) ?? []).length;
    assert.ok(
      canonicalCount <= 1,
      `${path.relative(ROOT, file)}: canonical beacon must appear at most once (found ${canonicalCount})`,
    );
    assert.ok(
      !LEGACY_SNIPPET_RE.test(html),
      `${path.relative(ROOT, file)}: legacy defer beacon format must not be served (T-09a class defect)`,
    );
    if (path.basename(file) === "checker.html") {
      assert.ok(
        !html.includes("cloudflareinsights") && !html.includes("cdn-cgi/rum"),
        "checker.html must stay 0-egress: no Cloudflare beacon reference at all",
      );
    }
  }
});

test("site/_headers CSP keeps the Cloudflare beacon script and RUM connect hosts", () => {
  const headers = fs.readFileSync(path.join(SITE_DIR, "_headers"), "utf8");
  assert.ok(headers.includes("https://static.cloudflareinsights.com"), "script-src must allow the beacon script");
  assert.ok(headers.includes("https://cloudflareinsights.com"), "connect-src must allow the RUM endpoint");
});

test("site-worker canonical clean-URL 301 allowlist, fail-closed 404, 405 guard, and tracking query cache normalization", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const seenAssetUrls = [];
  const env = {
    ASSETS: {
      fetch: async (req) => {
        seenAssetUrls.push(req.url);
        const p = new URL(req.url).pathname;
        if (p === "/index.html" || p === "/checker.html") {
          return new Response("<!doctype html><body><h1>OK</h1></body>", {
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
  };

  for (const [input, expectedLoc] of [
    ["https://stackguard.oriancy.com/pricing", "https://stackguard.oriancy.com/#pricing"],
    ["https://stackguard.oriancy.com/pricing/", "https://stackguard.oriancy.com/#pricing"],
    ["https://stackguard.oriancy.com/about", "https://stackguard.oriancy.com/"],
    ["https://stackguard.oriancy.com/checker", "https://stackguard.oriancy.com/checker.html"],
    ["https://stackguard.oriancy.com/rules", "https://stackguard.oriancy.com/rules.html"],
    ["https://stackguard.oriancy.com/support", "https://stackguard.oriancy.com/support.html"],
    ["https://stackguard.oriancy.com/mcp-server", "https://stackguard.oriancy.com/mcp-server.html"],
    ["https://stackguard.oriancy.com/sample-audit-report", "https://stackguard.oriancy.com/sample-audit-report.html"],
    ["https://stackguard.oriancy.com/guides/cursor-mcp-security", "https://stackguard.oriancy.com/guides/cursor-mcp-security.html"],
    ["https://stackguard.oriancy.com/vs/checkov", "https://stackguard.oriancy.com/vs/checkov.html"],
    ["https://stackguard.oriancy.com/rules/mcp001", "https://stackguard.oriancy.com/rules/mcp001.html"],
    ["https://stackguard.oriancy.com/rules/N8N022", "https://stackguard.oriancy.com/rules/n8n022.html"],
    ["https://stackguard.oriancy.com/rules/prx016", "https://stackguard.oriancy.com/rules/prx016.html"],
    ["https://stackguard.oriancy.com/rules/dkr018", "https://stackguard.oriancy.com/rules/dkr018.html"],
  ]) {
    const resp = await worker.fetch(new Request(input), env);
    assert.equal(resp.status, 301, `${input} must 301 redirect`);
    assert.equal(resp.headers.get("Location"), expectedLoc, `${input} location mismatch`);
    assert.equal(resp.headers.get("Cache-Control"), "public, max-age=3600");
  }
  assert.equal(seenAssetUrls.length, 0, "clean-URL 301 redirects must not hit env.ASSETS");

  // Fail-closed 404 on unknown slugs, out-of-range rule IDs, and traversal attempts.
  for (const bad of [
    "https://stackguard.oriancy.com/nonexistent-page",
    "https://stackguard.oriancy.com/rules/mcp000",
    "https://stackguard.oriancy.com/rules/mcp019",
    "https://stackguard.oriancy.com/rules/n8n023",
    "https://stackguard.oriancy.com/rules/dkr019",
    "https://stackguard.oriancy.com/rules/prx017",
    "https://stackguard.oriancy.com/rules/..%2Fsecret",
    "https://stackguard.oriancy.com/guides/evil%20path",
  ]) {
    const resp = await worker.fetch(new Request(bad), env);
    assert.equal(resp.status, 404, `${bad} must return 404`);
    assert.equal(resp.headers.get("Location"), null, `${bad} must not redirect`);
    assert.equal(resp.headers.get("Cache-Control"), "public, max-age=300, stale-while-revalidate=60");
  }

  // Non-GET/HEAD rejected with 405 before ASSETS.fetch or /go/* processing.
  seenAssetUrls.length = 0;
  const r405 = await worker.fetch(new Request("https://stackguard.oriancy.com/go/team", { method: "POST", body: "x=1" }), env);
  assert.equal(r405.status, 405);
  assert.equal(r405.headers.get("Allow"), "GET, HEAD");
  assert.equal(seenAssetUrls.length, 0);

  // Tracking query params stripped on internal ASSETS fetch while /go/* still forwards UTMs to Polar.
  seenAssetUrls.length = 0;
  const rUtm = await worker.fetch(
    new Request("https://stackguard.oriancy.com/?utm_source=github&utm_campaign=launch&fbclid=123&mode=mcp"),
    env,
  );
  assert.equal(rUtm.status, 200);
  assert.equal(rUtm.headers.get("Cache-Control"), "public, max-age=300, s-maxage=3600, stale-while-revalidate=86400");
  assert.equal(seenAssetUrls[0], "https://stackguard.oriancy.com/index.html?mode=mcp");

  const rGo = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/team?utm_source=github&s=ignored", {
      headers: { "user-agent": "Mozilla/5.0 Safari/605.1.15" },
    }),
    env,
  );
  assert.equal(rGo.status, 302);
  assert.equal(new URL(rGo.headers.get("Location")).searchParams.get("utm_source"), "github");

  // HEAD on /checker.html returns empty body and zero beacon.
  const rHead = await worker.fetch(new Request("https://stackguard.oriancy.com/checker.html", { method: "HEAD" }), env);
  assert.equal(rHead.status, 200);
  assert.equal(await rHead.text(), "");

  // Every CLEAN_REDIRECTS target (excluding #hash) must exist on disk.
  const workerSrc = fs.readFileSync(WORKER_PATH, "utf8");
  for (const m of workerSrc.matchAll(/\["([^"]+)", `\$\{SITE_ORIGIN\}(\/[^`#]+)`\]/g)) {
    const targetRel = m[2].replace(/^\//, "");
    assert.ok(fs.existsSync(path.join(SITE_DIR, targetRel)), `CLEAN_REDIRECTS target missing on disk: ${targetRel}`);
  }
});

test("RFC 9116 /.well-known/security.txt, disclosure & /pro redirects, /go/pro shield, 404 edge cache, and non-404 no-store", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const securityTxtPath = path.join(SITE_DIR, ".well-known", "security.txt");
  assert.ok(fs.existsSync(securityTxtPath), "site/.well-known/security.txt must exist on disk");
  const securityTxtBody = fs.readFileSync(securityTxtPath, "utf8");

  // Validate RFC 9116 required & recommended fields on disk.
  assert.match(securityTxtBody, /^Contact:\s*mailto:security@oriancy\.com$/m);
  assert.match(securityTxtBody, /^Canonical:\s*https:\/\/stackguard\.oriancy\.com\/\.well-known\/security\.txt$/m);
  assert.match(securityTxtBody, /^Policy:\s*https:\/\/stackguard\.oriancy\.com\/support\.html$/m);
  assert.match(securityTxtBody, /^Preferred-Languages:\s*en,\s*fr$/m);
  const expiresMatch = securityTxtBody.match(/^Expires:\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)$/m);
  assert.ok(expiresMatch, "security.txt must declare an RFC 3339 UTC Expires timestamp");
  assert.ok(Date.parse(expiresMatch[1]) > Date.now(), "security.txt Expires must be in the future");

  // Validate site/_headers rule: /*.txt supplies Cache-Control once (Cloudflare appends matching rules),
  // and /.well-known/security.txt pins Content-Type without duplicating Cache-Control.
  const siteHeaders = fs.readFileSync(path.join(SITE_DIR, "_headers"), "utf8");
  assert.match(
    siteHeaders,
    /\/\*\.txt\r?\n\s+Cache-Control:\s*public, max-age=3600, stale-while-revalidate=86400/,
    "site/_headers /*.txt rule must set public Cache-Control for .txt assets",
  );
  assert.match(
    siteHeaders,
    /\/\.well-known\/security\.txt\r?\n\s+Content-Type:\s*text\/plain; charset=utf-8(?:\r?\n|$)/,
    "site/_headers must pin Content-Type for /.well-known/security.txt",
  );
  assert.doesNotMatch(
    siteHeaders,
    /\/\.well-known\/security\.txt\r?\n(?:[ \t]+.+\r?\n)*[ \t]+Cache-Control:/,
    "site/_headers must not duplicate Cache-Control under /.well-known/security.txt (already inherited from /*.txt)",
  );

  const env = {
    ASSETS: {
      fetch: async (req) => {
        const p = new URL(req.url).pathname;
        if (p === "/.well-known/security.txt") {
          return new Response(req.method === "HEAD" ? null : securityTxtBody, {
            status: 200,
            headers: { "content-type": "text/plain; charset=utf-8" },
          });
        }
        if (p === "/sim-403") return new Response("Forbidden", { status: 403 });
        if (p === "/sim-500") return new Response("Internal Error", { status: 500 });
        if (p === "/sim-502") return new Response("Bad Gateway", { status: 502 });
        if (p === "/sim-503") return new Response("Unavailable", { status: 503 });
        if (p === "/html-404-probe") {
          return new Response("<!doctype html><body><h1>Not Found</h1></body>", {
            status: 404,
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        }
        return new Response("Not Found", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
      },
    },
  };

  // 1. GET & HEAD /.well-known/security.txt -> 200 + RFC 9116 body + public Cache-Control + security headers/CSP.
  const secGet = await worker.fetch(new Request("https://stackguard.oriancy.com/.well-known/security.txt"), env);
  assert.equal(secGet.status, 200);
  assert.equal(secGet.headers.get("Content-Type"), "text/plain; charset=utf-8");
  assert.equal(secGet.headers.get("Cache-Control"), "public, max-age=3600, stale-while-revalidate=86400");
  assert.ok((secGet.headers.get("Content-Security-Policy") || "").includes("default-src 'self'"));
  assert.equal(secGet.headers.get("X-Content-Type-Options"), "nosniff");
  const secText = await secGet.text();
  assert.ok(secText.includes("Contact: mailto:security@oriancy.com"));
  assert.ok(!secText.includes("cloudflareinsights"), "security.txt must never have beacon injected");

  const secHead = await worker.fetch(new Request("https://stackguard.oriancy.com/.well-known/security.txt", { method: "HEAD" }), env);
  assert.equal(secHead.status, 200);
  assert.equal(secHead.headers.get("Cache-Control"), "public, max-age=3600, stale-while-revalidate=86400");
  assert.equal(await secHead.text(), "");

  // 2. Disclosure aliases & /pro -> 301 to canonical targets.
  for (const [input, expectedLoc] of [
    ["/security.txt", "https://stackguard.oriancy.com/.well-known/security.txt"],
    ["/security", "https://stackguard.oriancy.com/.well-known/security.txt"],
    ["/security/", "https://stackguard.oriancy.com/.well-known/security.txt"],
    ["/SECURITY.TXT", "https://stackguard.oriancy.com/.well-known/security.txt"],
    ["/responsible-disclosure", "https://stackguard.oriancy.com/.well-known/security.txt"],
    ["/vulnerability-disclosure", "https://stackguard.oriancy.com/.well-known/security.txt"],
    ["/bugbounty", "https://stackguard.oriancy.com/.well-known/security.txt"],
    ["/bug-bounty", "https://stackguard.oriancy.com/.well-known/security.txt"],
    ["/bug-bounty/", "https://stackguard.oriancy.com/.well-known/security.txt"],
    ["/pro", "https://stackguard.oriancy.com/#pricing"],
    ["/pro/", "https://stackguard.oriancy.com/#pricing"],
  ]) {
    const resp = await worker.fetch(new Request(`https://stackguard.oriancy.com${input}`), env);
    assert.equal(resp.status, 301, `GET ${input} must 301 redirect`);
    assert.equal(resp.headers.get("Location"), expectedLoc, `GET ${input} location mismatch`);
    assert.equal(resp.headers.get("Cache-Control"), "public, max-age=3600");
  }

  // 3. /go/pro -> 302 Polar for browser UA, 204 on prefetch/preview, 403 on bots, always no-store + noindex/nofollow.
  const goProBrowser = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/pro", {
      headers: { "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15" },
    }),
    env,
  );
  assert.equal(goProBrowser.status, 302);
  assert.equal(
    goProBrowser.headers.get("Location"),
    "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF?discount_code=FOUNDING",
  );
  assert.equal(goProBrowser.headers.get("Cache-Control"), "no-store");
  assert.equal(goProBrowser.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(goProBrowser.headers.get("Referrer-Policy"), "no-referrer");

  const goProPrefetch = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/pro", {
      headers: {
        "user-agent": "Mozilla/5.0 Chrome/130.0",
        "sec-purpose": "prefetch",
      },
    }),
    env,
  );
  assert.equal(goProPrefetch.status, 204);
  assert.equal(goProPrefetch.headers.get("Location"), null);
  assert.equal(goProPrefetch.headers.get("Cache-Control"), "no-store");
  assert.equal(goProPrefetch.headers.get("X-Robots-Tag"), "noindex, nofollow");

  for (const botUa of ["GPTBot/1.2", "Googlebot/2.1", "curl/8.7.1", "PostmanRuntime/7.43.0", "nuclei/3.3.0"]) {
    const goProBot = await worker.fetch(
      new Request("https://stackguard.oriancy.com/go/pro", {
        headers: { "user-agent": botUa },
      }),
      env,
    );
    assert.equal(goProBot.status, 403, `/go/pro must block ${botUa}`);
    assert.equal(goProBot.headers.get("Location"), null);
    assert.equal(goProBot.headers.get("Cache-Control"), "no-store");
    assert.equal(goProBot.headers.get("X-Robots-Tag"), "noindex, nofollow");
  }
  const goProEmptyCf = new Request("https://stackguard.oriancy.com/go/pro", { headers: { "user-agent": "" } });
  Object.defineProperty(goProEmptyCf, "cf", { value: { country: "FR" } });
  assert.equal((await worker.fetch(goProEmptyCf, env)).status, 403);

  // 4. Static GET/HEAD 404 -> edge-cacheable 5 min (no beacon injected even on HTML 404).
  for (const method of ["GET", "HEAD"]) {
    const r404 = await worker.fetch(new Request("https://stackguard.oriancy.com/nonexistent-probe", { method }), env);
    assert.equal(r404.status, 404);
    assert.equal(r404.headers.get("Cache-Control"), "public, max-age=300, stale-while-revalidate=60");
    if (method === "HEAD") assert.equal(await r404.text(), "");
  }
  const rHtml404 = await worker.fetch(new Request("https://stackguard.oriancy.com/html-404-probe"), env);
  assert.equal(rHtml404.status, 404);
  assert.equal(rHtml404.headers.get("Cache-Control"), "public, max-age=300, stale-while-revalidate=60");
  assert.ok(!(await rHtml404.text()).includes("cloudflareinsights"), "404 HTML must not inject RUM beacon");

  // 5. POST /anything (and other non-GET/HEAD) -> 405 with Cache-Control: no-store.
  for (const method of ["POST", "PUT", "DELETE"]) {
    const r405 = await worker.fetch(new Request("https://stackguard.oriancy.com/anything", { method }), env);
    assert.equal(r405.status, 405, `${method} /anything must return 405`);
    assert.equal(r405.headers.get("Allow"), "GET, HEAD");
    assert.equal(r405.headers.get("Cache-Control"), "no-store");
  }

  // 6. Non-404 upstream errors (403, 5xx) from env.ASSETS.fetch -> strictly Cache-Control: no-store.
  for (const [slug, code] of [
    ["/sim-403", 403],
    ["/sim-500", 500],
    ["/sim-502", 502],
    ["/sim-503", 503],
  ]) {
    const errResp = await worker.fetch(new Request(`https://stackguard.oriancy.com${slug}`), env);
    assert.equal(errResp.status, code);
    assert.equal(errResp.headers.get("Cache-Control"), "no-store", `HTTP ${code} must remain no-store`);
  }
});

test("Les deux URL du badge utilisent le même fichier statique, sans paramètres", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const svg = fs.readFileSync(path.join(SITE_DIR, "badge.svg"), "utf8");
  for (const method of ["GET", "HEAD"]) {
    for (const route of ["/badge?ref=hn", "/badge.svg?noise=1"]) {
      const req = new Request("https://stackguard.oriancy.com" + route, { method });
      const resp = await worker.fetch(req, { ASSETS: { fetch(asset) {
        assert.notEqual(asset, req);
        assert.equal(asset.url, "https://stackguard.oriancy.com/badge.svg");
        assert.equal(asset.method, method);
        return new Response(method === "HEAD" ? null : svg, {
          headers: { "Content-Type": "image/svg+xml", ETag: '"badge"' },
        });
      } } });
      assert.equal(resp.headers.get("ETag"), '"badge"');
      assert.equal(resp.headers.get("Access-Control-Allow-Origin"), "*");
      assert.match(resp.headers.get("Cache-Control"), /s-maxage=86400/);
      assert.equal(await resp.text(), method === "HEAD" ? "" : svg);
    }
  }
});

test("Le Worker préserve les réponses sans corps et ne relance pas une requête en 404", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const config = fs.readFileSync(path.join(ROOT, "deploy/site-worker/wrangler.toml"), "utf8");
  assert.match(config, /run_worker_first\s*=\s*\[[^\]]*"\/\*\.html"/);
  for (const page of ["/", "/checker.html"]) {
    const req = new Request("https://stackguard.oriancy.com" + page);
    const upgrade = { status: 101, webSocket: {} };
    assert.equal(await worker.fetch(req, { ASSETS: { fetch: () => upgrade } }), upgrade);
    for (const status of [204, 205, 304, 404]) {
      let calls = 0;
      const response = await worker.fetch(req, { ASSETS: { fetch(asset) {
        calls++;
        assert.notEqual(asset, req);
        return new Response(null, { status, headers: { "Content-Type": "text/html" } });
      } } });
      assert.equal(calls, 1);
      assert.equal(response.status, status);
      assert.equal(response.body, null);
    }
  }
});

test("Aucun lien Polar pour les préchargements, les outils en ligne de commande et les POST", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  for (const route of ["pro", "team", "pro-team", "stackguard-team", "founding", "agency", "solo", "pro-solo"]) {
    const url = "https://stackguard.oriancy.com/go/" + route;
    for (const method of ["GET", "HEAD"]) {
      for (const purpose of ["Sec-Purpose", "Purpose", null]) {
        const headers = { "User-Agent": "curl/8.7.1" };
        if (purpose) headers[purpose] = "prefetch";
        const response = await worker.fetch(new Request(url, { method, headers }));
        assert.equal(response.status, purpose ? 204 : 403);
        assert.equal(response.headers.get("Cache-Control"), "no-store");
        assert.equal(response.headers.has("Location"), false);
        assert.equal(response.body, null);
      }
    }
    for (const target of [url, url.replace("https:", "http:")]) {
      const response = await worker.fetch(new Request(target, { method: "POST" }));
      assert.equal(response.status, 405);
      assert.equal(response.headers.has("Location"), false);
    }
  }
});

test("T-01 /go/* : 403 sur &amp; brut, attribution ?s=sg-* (utm_source/medium/campaign) et repli Referer même origine", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const browserHeaders = { "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15" };

  // 1. Raw HTML-entity &amp; query key from broken scrapers -> 403 fail-closed
  const rAmp = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/team?s=sg-home&amp;utm_source=bot", { headers: browserHeaders }),
  );
  assert.equal(rAmp.status, 403);
  assert.equal(rAmp.headers.get("Location"), null);
  assert.equal(rAmp.headers.get("Cache-Control"), "no-store");
  assert.equal(rAmp.headers.get("X-Robots-Tag"), "noindex, nofollow");

  // 2. Explicit ?s=sg-* sets utm_source, utm_medium=site, utm_campaign=sg-* while preserving FOUNDING
  const rSg = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/team?s=sg-rule-mcp001", { headers: browserHeaders }),
  );
  assert.equal(rSg.status, 302);
  const sgLoc = new URL(rSg.headers.get("Location"));
  assert.equal(sgLoc.searchParams.get("discount_code"), "FOUNDING");
  assert.equal(sgLoc.searchParams.get("utm_source"), "sg-rule-mcp001");
  assert.equal(sgLoc.searchParams.get("utm_medium"), "site");
  assert.equal(sgLoc.searchParams.get("utm_campaign"), "sg-rule-mcp001");

  // 3. Same-origin Referer fallback when ?s= and utm_source omitted
  const rRef = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/solo", {
      headers: { ...browserHeaders, referer: "https://stackguard.oriancy.com/rules/dkr013.html" },
    }),
  );
  assert.equal(rRef.status, 302);
  const refLoc = new URL(rRef.headers.get("Location"));
  assert.equal(refLoc.searchParams.get("utm_source"), "sg-ref-rule-dkr013");
  assert.equal(refLoc.searchParams.get("utm_medium"), "site");
  assert.equal(refLoc.searchParams.get("utm_campaign"), "sg-ref-rule-dkr013");

  // 4. Cross-origin Referer ignored (no untrusted injection)
  const rCross = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/solo", {
      headers: { ...browserHeaders, referer: "https://evil.example/checker.html" },
    }),
  );
  assert.equal(rCross.status, 302);
  const crossLoc = new URL(rCross.headers.get("Location"));
  assert.equal(crossLoc.searchParams.get("utm_source"), null);
  assert.equal(crossLoc.searchParams.get("utm_campaign"), null);
});

test("Polar Checkout Leak gate: HEAD -> 204, bare edge GET without Sec-Fetch-User/Referer/intent -> 200 interstitial, human click -> 302", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const browserHeaders = { "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0" };

  const rHead = await worker.fetch(new Request("https://stackguard.oriancy.com/go/team", { method: "HEAD", headers: browserHeaders }));
  assert.equal(rHead.status, 204);
  assert.equal(rHead.headers.get("Location"), null);

  const bareEdgeReq = new Request("https://stackguard.oriancy.com/go/team?s=sg-home", { headers: browserHeaders });
  Object.defineProperty(bareEdgeReq, "cf", { value: { colo: "CDG" } });
  const rBare = await worker.fetch(bareEdgeReq);
  assert.equal(rBare.status, 200);
  assert.equal(rBare.headers.get("Location"), null);
  assert.match(await rBare.text(), /intent=click/);

  const humanEdgeReq = new Request("https://stackguard.oriancy.com/go/team?s=sg-home", {
    headers: { ...browserHeaders, "sec-fetch-user": "?1" },
  });
  Object.defineProperty(humanEdgeReq, "cf", { value: { colo: "CDG" } });
  const rHuman = await worker.fetch(humanEdgeReq);
  assert.equal(rHuman.status, 302);
  assert.match(rHuman.headers.get("Location") || "", /^https:\/\/buy\.polar\.sh\//);
});
