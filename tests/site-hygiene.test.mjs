import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const SITE_DIR = path.join(ROOT, "site");

const PRODUCT_VERSION = "0.3.3";
const STALE_VERSIONS = ["0.3.1", "0.3.2"];

function listSiteTextFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      listSiteTextFiles(full, acc);
    } else if (/\.(?:html|txt|xml|js|css)$/.test(entry.name)) {
      acc.push(full);
    }
  }
  return acc;
}

function extractJsonLdSoftwareVersion(html, fileName) {
  const match = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
  if (!match) return null;
  const parsed = JSON.parse(match[1].trim());
  const graph = parsed["@graph"] && Array.isArray(parsed["@graph"]) ? parsed["@graph"] : [parsed];
  const app = graph.find((node) => node["@type"] === "WebApplication" || node["@type"] === "SoftwareApplication");
  if (!app) return null;
  if (app.softwareVersion === undefined) {
    throw new Error(`${fileName} JSON-LD WebApplication node is missing softwareVersion`);
  }
  return app.softwareVersion;
}

function parseRobotsGroups(robots) {
  const groups = new Map();
  let currentAgents = [];
  let lastLineWasDirective = false;
  for (const rawLine of robots.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const uaMatch = line.match(/^user-agent:\s*(.+)$/i);
    if (uaMatch) {
      if (lastLineWasDirective) currentAgents = [];
      currentAgents.push(uaMatch[1].trim());
      lastLineWasDirective = false;
      continue;
    }
    lastLineWasDirective = true;
    for (const agent of currentAgents) {
      if (!groups.has(agent)) groups.set(agent, []);
      groups.get(agent).push(line);
    }
  }
  return groups;
}

test("robots.txt disallows /go/ for User-agent: * AND every explicit User-agent group (RFC 9309)", () => {
  const robots = fs.readFileSync(path.join(SITE_DIR, "robots.txt"), "utf8");
  const groups = parseRobotsGroups(robots);
  assert.ok(groups.size >= 2, "robots.txt must declare at least `*` and one explicit bot group");
  assert.ok(groups.has("*"), "robots.txt must declare a User-agent: * group");
  for (const [agent, directives] of groups) {
    assert.ok(
      directives.some((d) => /^disallow:\s*\/go\/?\s*$/i.test(d)),
      `robots.txt group "User-agent: ${agent}" must contain "Disallow: /go/" (explicit groups do not inherit from *)`,
    );
  }
  assert.match(robots, /Sitemap:\s*https:\/\/stackguard\.oriancy\.com\/sitemap\.xml/);
});

test("sample-audit-report.html is version 0.3.3 with zero stale 0.3.1/0.3.2 references", () => {
  const file = path.join(SITE_DIR, "sample-audit-report.html");
  const html = fs.readFileSync(file, "utf8");
  assert.ok(html.includes(PRODUCT_VERSION), "sample-audit-report.html must reference 0.3.3");
  for (const stale of STALE_VERSIONS) {
    assert.ok(!html.includes(stale), `sample-audit-report.html must not contain stale ${stale}`);
  }
  const version = extractJsonLdSoftwareVersion(html, "sample-audit-report.html");
  if (version !== null) {
    assert.equal(version, PRODUCT_VERSION, "sample-audit-report.html JSON-LD softwareVersion must be 0.3.3");
  }
});

test("all key site pages reference 0.3.3 and carry zero residual 0.3.1/0.3.2 product references", () => {
  const keyPages = [
    "index.html",
    "checker.html",
    "sample-audit-report.html",
    "mcp-security-scanner.html",
    "n8n-security-audit-checklist.html",
    "n8n-workflow-security-audit.html",
    "docker-compose-security-checker.html",
    "caddy-traefik-hardening.html",
    "support.html",
    "llms.txt",
    "llms-full.txt",
    "rss.xml",
  ];
  for (const page of keyPages) {
    const content = fs.readFileSync(path.join(SITE_DIR, page), "utf8");
    assert.ok(content.includes(PRODUCT_VERSION), `${page} must reference ${PRODUCT_VERSION}`);
    for (const stale of STALE_VERSIONS) {
      assert.ok(!content.includes(stale), `${page} must not contain stale product version ${stale}`);
    }
  }
  for (const file of listSiteTextFiles(SITE_DIR)) {
    const content = fs.readFileSync(file, "utf8");
    for (const stale of STALE_VERSIONS) {
      assert.ok(
        !content.includes(stale),
        `${path.relative(SITE_DIR, file)} must not contain stale product version ${stale}`,
      );
    }
  }
});

test("every JSON-LD softwareVersion across site pages is 0.3.3", () => {
  for (const file of listSiteTextFiles(SITE_DIR)) {
    if (!file.endsWith(".html")) continue;
    const html = fs.readFileSync(file, "utf8");
    if (!/<script type="application\/ld\+json">/.test(html)) continue;
    const version = extractJsonLdSoftwareVersion(html, path.relative(SITE_DIR, file));
    if (version !== null) {
      assert.equal(version, PRODUCT_VERSION, `${path.relative(SITE_DIR, file)} JSON-LD softwareVersion must be 0.3.3`);
    }
  }
});

test("sample-audit-report.html CTAs route only via /go/* or on-site pages with zero dead links", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const html = fs.readFileSync(path.join(SITE_DIR, "sample-audit-report.html"), "utf8");
  const hrefs = [...html.matchAll(/href="([^"]+)"/g)].map((m) => m[1]);

  const goHrefs = hrefs.filter((h) => h.startsWith("/go/"));
  assert.ok(goHrefs.length >= 1, "sample-audit-report.html must route Polar CTAs through /go/*");
  assert.ok(
    !hrefs.some((h) => h.startsWith("https://buy.polar.sh")),
    "sample-audit-report.html must not link directly to Polar checkouts (bots follow hrefs; /go/* adds noindex/nofollow)",
  );

  const env = { ASSETS: { fetch: async () => new Response("ok") } };
  for (const go of new Set(goHrefs)) {
    const [pathname] = go.split("?");
    const resp = await worker.fetch(new Request(`https://stackguard.oriancy.com${pathname}`), env);
    assert.equal(resp.status, 302, `CTA ${go} must be a live /go/* 302 redirect, not a dead link`);
    assert.ok(new URL(resp.headers.get("Location")).hostname.length > 0);
  }

  for (const href of new Set(hrefs.filter((h) => h.startsWith("/") && !h.startsWith("/go/")))) {
    const pathname = href.split("#")[0].split("?")[0];
    if (!pathname.endsWith(".html")) continue;
    assert.ok(
      fs.existsSync(path.join(SITE_DIR, pathname.replace(/^\//, ""))),
      `sample-audit-report.html local link ${href} must resolve to an existing site file`,
    );
  }
});

test("site-worker /go/* 302 responses carry X-Robots-Tag: noindex, nofollow and Cache-Control: no-store", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const env = { ASSETS: { fetch: async () => new Response("ok") } };
  const resp = await worker.fetch(new Request("https://stackguard.oriancy.com/go/solo?s=canary"), env);
  assert.equal(resp.status, 302);
  assert.equal(
    resp.headers.get("X-Robots-Tag"),
    "noindex, nofollow",
    "/go/* 302 must send X-Robots-Tag: noindex, nofollow so bots never index or follow Polar checkouts",
  );
  assert.equal(resp.headers.get("Cache-Control"), "no-store");
  const location = new URL(resp.headers.get("Location"));
  assert.equal(location.hostname, "buy.polar.sh");
});

test("site/ carries zero direct buy.polar.sh checkout links outside _headers CSP and JS domain guards, and every /go/* path resolves to a live 302", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const env = { ASSETS: { fetch: async () => new Response("ok") } };

  // 1. Class-wide non-regression: no direct Polar checkout URL anywhere in site/
  //    except the _headers CSP form-action allowlist and the JS hostname parsing guards.
  const ALLOWED_FILES = new Set(["_headers", "checker-ui.js", "scanner-ui.js"]);
  for (const file of listSiteTextFiles(SITE_DIR)) {
    const rel = path.relative(SITE_DIR, file);
    if (ALLOWED_FILES.has(rel)) continue;
    const content = fs.readFileSync(file, "utf8");
    assert.ok(
      !content.includes("https://buy.polar.sh"),
      `${rel} must route Polar checkouts via /go/* redirects (zero direct buy.polar.sh links for bots to follow)`,
    );
  }

  // 2. The two allowed locations stay intentional: CSP form-action target + JS domain guards only.
  const headers = fs.readFileSync(path.join(SITE_DIR, "_headers"), "utf8");
  assert.match(
    headers,
    /form-action[^\n]*https:\/\/buy\.polar\.sh/,
    "_headers CSP form-action must keep the Polar checkout as the only allowed buy.polar.sh reference",
  );
  for (const jsFile of ["checker-ui.js", "scanner-ui.js"]) {
    const content = fs.readFileSync(path.join(SITE_DIR, jsFile), "utf8");
    assert.doesNotMatch(
      content,
      /https:\/\/buy\.polar\.sh\/polar_cl_/,
      `${jsFile} must only keep buy.polar.sh as a hostname parsing guard, never a direct checkout URL`,
    );
    assert.ok(
      content.includes('"/go/"'),
      `${jsFile} must recognize and enrich relative /go/* checkout links`,
    );
  }

  // 3. Zero dead links: every /go/* path referenced across site/ must 302 through the worker.
  const goPaths = new Set();
  for (const file of listSiteTextFiles(SITE_DIR)) {
    const content = fs.readFileSync(file, "utf8");
    for (const match of content.matchAll(/\/go\/[a-z0-9-]+/g)) {
      goPaths.add(match[0]);
    }
  }
  assert.ok(goPaths.size >= 8, `site/ must reference at least 8 distinct /go/* paths, got ${goPaths.size}`);
  for (const required of ["/go/solo", "/go/team", "/go/quartet", "/go/quartet-team"]) {
    assert.ok(goPaths.has(required), `site/ must reference ${required}`);
  }
  for (const go of goPaths) {
    const resp = await worker.fetch(new Request(`https://stackguard.oriancy.com${go}`), env);
    assert.equal(resp.status, 302, `/go path ${go} must be a live worker 302 redirect, not a dead link`);
    assert.equal(resp.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(resp.headers.get("Cache-Control"), "no-store");
  }

  // 4. waitlist.js unlock packs must hit live /go/* redirects (incl. legacy checkout IDs).
  const waitlist = fs.readFileSync(path.join(SITE_DIR, "waitlist.js"), "utf8");
  for (const required of ["/go/runnerproof", "/go/leastproof", "/go/complyproof"]) {
    assert.ok(waitlist.includes(`"${required}"`), `waitlist.js must route ${required} through the worker`);
    const resp = await worker.fetch(new Request(`https://stackguard.oriancy.com${required}`), env);
    assert.equal(resp.status, 302, `${required} must be a live worker 302 redirect`);
    assert.equal(new URL(resp.headers.get("Location")).hostname, "buy.polar.sh");
  }

  // 5. llms.txt / llms-full.txt must expose crawlable absolute /go/* URLs, never buy.polar.sh.
  for (const llmsFile of ["llms.txt", "llms-full.txt"]) {
    const llms = fs.readFileSync(path.join(SITE_DIR, llmsFile), "utf8");
    assert.ok(
      llms.includes("https://stackguard.oriancy.com/go/team"),
      `${llmsFile} must document the absolute /go/team checkout URL`,
    );
    assert.ok(!llms.includes("buy.polar.sh"), `${llmsFile} must not leak direct Polar checkout URLs`);
  }
});

test("site-worker /go/* blocks known search/AI crawler bots with 403 on Polar GET while letting humans and non-Polar /go/* through", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const env = { ASSETS: { fetch: async () => new Response("ok") } };
  for (const ua of ["GPTBot/1.2", "Googlebot/2.1", "ClaudeBot/1.0", "Mozilla/5.0 HeadlessChrome/120.0"]) {
    const blocked = await worker.fetch(
      new Request("https://stackguard.oriancy.com/go/team", { method: "GET", headers: { "user-agent": ua } }),
      env,
    );
    assert.equal(blocked.status, 403, `Expected 403 for ${ua}`);
    assert.equal(blocked.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(blocked.headers.get("Cache-Control"), "no-store");
    assert.equal(blocked.headers.get("Referrer-Policy"), "no-referrer");
  }
  const nonPolar = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/github", { method: "GET", headers: { "user-agent": "Googlebot/2.1" } }),
    env,
  );
  assert.equal(nonPolar.status, 302);
  const human = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/team", {
      method: "GET",
      headers: { "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Safari/605.1.15" },
    }),
    env,
  );
  assert.equal(human.status, 302);
});
