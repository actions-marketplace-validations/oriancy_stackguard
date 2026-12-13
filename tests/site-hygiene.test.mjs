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
