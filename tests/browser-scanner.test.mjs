import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "..");
const BUNDLE_PATH = path.join(ROOT, "site", "scanner-bundle.js");

function loadBrowserBundleInIsolatedSandbox() {
  const code = fs.readFileSync(BUNDLE_PATH, "utf8");
  let networkCallCount = 0;
  const blockedNetwork = () => {
    networkCallCount++;
    throw new Error("Network call forbidden in client-side scanner bundle");
  };
  const sandbox = {
    console,
    performance: globalThis.performance,
    fetch: blockedNetwork,
    XMLHttpRequest: blockedNetwork,
    WebSocket: blockedNetwork,
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: "scanner-bundle.js" });
  return {
    api: sandbox.StackGuardScanner,
    getNetworkCalls: () => networkCallCount,
  };
}

test("Browser scanner bundle loads cleanly with 74 rules and 0 Node/network deps", () => {
  assert.ok(fs.existsSync(BUNDLE_PATH), "site/scanner-bundle.js must exist");
  const { api, getNetworkCalls } = loadBrowserBundleInIsolatedSandbox();
  assert.ok(api, "window.StackGuardScanner must be defined");
  assert.equal(api.TOTAL_RULES, 74);
  assert.equal(api.RULE_CATALOG.length, api.TOTAL_RULES);
  assert.equal(getNetworkCalls(), 0);
});

test("Browser scanner detects vulnerable mcp.json with grouped severities and 0 network calls", () => {
  const { api, getNetworkCalls } = loadBrowserBundleInIsolatedSandbox();
  const report = api.scanConfig(api.SAMPLE_PAYLOADS.mcp.content, "auto");
  assert.equal(report.targetType, "mcp");
  assert.equal(report.bytesSentOverNetwork, 0);
  assert.equal(getNetworkCalls(), 0);
  assert.ok(report.counts.CRITICAL >= 2, `expected >= 2 CRITICAL, got ${report.counts.CRITICAL}`);
  assert.ok(report.counts.HIGH >= 2, `expected >= 2 HIGH, got ${report.counts.HIGH}`);
  assert.ok(report.counts.total >= 8, `expected >= 8 findings, got ${report.counts.total}`);
  assert.ok(report.riskScore >= 80, `expected high riskScore, got ${report.riskScore}`);

  const ids = new Set(report.findings.map((f) => f.ruleId));
  for (const expected of ["MCP001", "MCP002", "MCP005", "MCP006", "MCP007", "MCP010", "MCP016"]) {
    assert.ok(ids.has(expected), `Expected ${expected} in MCP sample findings`);
  }
  for (const f of report.findings) {
    assert.ok(f.line >= 1, `${f.ruleId} must report 1-based line`);
    assert.ok(f.remediation.length > 10, `${f.ruleId} must include remediation`);
  }
});

test("Show HN: pinning the MCP sample clears only MCP002 offline", () => {
  const { api, getNetworkCalls } = loadBrowserBundleInIsolatedSandbox();
  const sample = JSON.parse(api.SAMPLE_PAYLOADS.mcp.content);
  const scan = () => api.scanConfig(JSON.stringify(sample), "auto").findings.map((f) => f.ruleId);
  const before = scan();
  assert.ok(before.includes("MCP002"));
  sample.mcpServers.filesystem.args[1] += "@2.4.3";
  assert.deepEqual(scan(), before.filter((id) => id !== "MCP002"));
  assert.equal(getNetworkCalls(), 0);
});

test("Browser scanner detects vulnerable n8n workflow with grouped severities and 0 network calls", () => {
  const { api, getNetworkCalls } = loadBrowserBundleInIsolatedSandbox();
  const report = api.scanConfig(api.SAMPLE_PAYLOADS.n8n.content, "auto");
  assert.equal(report.targetType, "n8n");
  assert.equal(report.bytesSentOverNetwork, 0);
  assert.equal(getNetworkCalls(), 0);
  assert.ok(report.counts.CRITICAL >= 3, `expected >= 3 CRITICAL, got ${report.counts.CRITICAL}`);
  assert.ok(report.counts.total >= 10, `expected >= 10 findings, got ${report.counts.total}`);

  const ids = new Set(report.findings.map((f) => f.ruleId));
  for (const expected of ["N8N001", "N8N002", "N8N004", "N8N005", "N8N010"]) {
    assert.ok(ids.has(expected), `Expected ${expected} in n8n sample findings`);
  }
});

test("Browser scanner detects vulnerable docker-compose.yml with grouped severities and 0 network calls", () => {
  const { api, getNetworkCalls } = loadBrowserBundleInIsolatedSandbox();
  const report = api.scanConfig(api.SAMPLE_PAYLOADS.docker.content, "auto");
  assert.equal(report.targetType, "docker");
  assert.equal(report.bytesSentOverNetwork, 0);
  assert.equal(getNetworkCalls(), 0);
  assert.ok(report.counts.CRITICAL >= 3, `expected >= 3 CRITICAL, got ${report.counts.CRITICAL}`);
  assert.ok(report.counts.HIGH >= 3, `expected >= 3 HIGH, got ${report.counts.HIGH}`);
  assert.ok(report.counts.total >= 15, `expected >= 15 findings, got ${report.counts.total}`);

  const ids = new Set(report.findings.map((f) => f.ruleId));
  for (const expected of ["DKR001", "DKR002", "DKR003", "DKR006", "DKR009", "DKR012", "DKR015"]) {
    assert.ok(ids.has(expected), `Expected ${expected} in Docker sample findings`);
  }
});

test("Browser scanner detects vulnerable Caddyfile (PRX001..PRX008) with 0 network calls", () => {
  const { api, getNetworkCalls } = loadBrowserBundleInIsolatedSandbox();
  const report = api.scanConfig(api.SAMPLE_PAYLOADS.caddy.content, "auto");
  assert.equal(report.targetType, "proxy");
  assert.equal(report.virtualFile, "Caddyfile");
  assert.equal(report.bytesSentOverNetwork, 0);
  assert.equal(getNetworkCalls(), 0);
  assert.ok(report.counts.CRITICAL >= 3, `expected >= 3 CRITICAL, got ${report.counts.CRITICAL}`);
  const ids = new Set(report.findings.map((f) => f.ruleId));
  for (let i = 1; i <= 8; i++) {
    const id = `PRX${String(i).padStart(3, "0")}`;
    assert.ok(ids.has(id), `Expected ${id} in vulnerable Caddyfile sample findings`);
  }
});

test("Browser scanner detects vulnerable traefik.yml (PRX009..PRX016) with 0 network calls", () => {
  const { api, getNetworkCalls } = loadBrowserBundleInIsolatedSandbox();
  const report = api.scanConfig(api.SAMPLE_PAYLOADS.traefik.content, "auto");
  assert.equal(report.targetType, "proxy");
  assert.equal(report.virtualFile, "traefik.yml");
  assert.equal(report.bytesSentOverNetwork, 0);
  assert.equal(getNetworkCalls(), 0);
  assert.ok(report.counts.CRITICAL >= 5, `expected >= 5 CRITICAL, got ${report.counts.CRITICAL}`);
  const ids = new Set(report.findings.map((f) => f.ruleId));
  for (let i = 9; i <= 16; i++) {
    const id = `PRX${String(i).padStart(3, "0")}`;
    assert.ok(ids.has(id), `Expected ${id} in vulnerable traefik.yml sample findings`);
  }
});

test("Browser scanner reports 0 false positives on clean hardened configs (MCP, Caddyfile, traefik.yml)", () => {
  const { api, getNetworkCalls } = loadBrowserBundleInIsolatedSandbox();
  for (const [key, expectedType] of [
    ["cleanMcp", "mcp"],
    ["cleanCaddy", "proxy"],
    ["cleanTraefik", "proxy"],
  ]) {
    const report = api.scanConfig(api.SAMPLE_PAYLOADS[key].content, "auto");
    assert.equal(report.targetType, expectedType, `${key} targetType`);
    assert.equal(report.counts.total, 0, `${key} should have 0 findings, got: ${report.findings.map((f) => f.ruleId).join(", ")}`);
    assert.equal(report.score, 100);
    assert.equal(report.riskScore, 0);
    assert.equal(report.riskLabel, "CLEAN");
    assert.equal(report.bytesSentOverNetwork, 0);
  }
  assert.equal(getNetworkCalls(), 0);
});

test("Site SEO metadata, JSON-LD, robots.txt, sitemap.xml & Show HN title length are valid", () => {
  const html = fs.readFileSync(path.join(ROOT, "site", "index.html"), "utf8");
  const robots = fs.readFileSync(path.join(ROOT, "site", "robots.txt"), "utf8");
  const sitemap = fs.readFileSync(path.join(ROOT, "site", "sitemap.xml"), "utf8");
  const launchMd = fs.readFileSync(path.join(ROOT, "launch", "launch-posts-organic.md"), "utf8");

  assert.match(html, /<link rel="canonical" href="https:\/\/stackguard\.oriancy\.com\/" \/>/);
  assert.match(html, /property="og:title"/);
  assert.match(html, /name="twitter:card"/);
  assert.match(html, /"@type":\s*"SoftwareApplication"/);
  assert.match(html, /"@type":\s*"FAQPage"/);
  assert.ok(html.includes('href="/go/solo?s=sg-home"'), "index.html Solo CTA must route via /go/solo?s=sg-home");
  assert.ok(html.includes('href="/go/team?s=sg-home"'), "index.html Team CTA must route via /go/team?s=sg-home");
  assert.ok(!html.includes("https://buy.polar.sh"), "index.html must not expose direct Polar checkout links");

  assert.match(robots, /Sitemap:\s*https:\/\/stackguard\.oriancy\.com\/sitemap\.xml/);
  assert.match(sitemap, /https:\/\/stackguard\.oriancy\.com\//);
  assert.match(sitemap, /https:\/\/stackguard\.oriancy\.com\/privacy\.html/);
  assert.match(sitemap, /https:\/\/stackguard\.oriancy\.com\/support\.html/);

  const hnMatch = launchMd.match(/`(Show HN:[^`]+)`/);
  assert.ok(hnMatch, "Show HN title must be present in launch-posts-organic.md");
  assert.ok(
    hnMatch[1].length <= 80,
    `Show HN title must be <= 80 chars, got ${hnMatch[1].length}: ${hnMatch[1]}`,
  );
});

test("Site includes live Pro Output Preview (SARIF/SOC2/CI), $39.20 Founding Team card, Polar bundle and current release & 14-day MoR guarantee", () => {
  const html = fs.readFileSync(path.join(ROOT, "site", "index.html"), "utf8");
  const uiJs = fs.readFileSync(path.join(ROOT, "site", "scanner-ui.js"), "utf8");
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  assert.ok(html.includes('id="scanner-pro-preview"'), "Pro preview container present");
  assert.ok(html.includes("Recommended · AI Agencies &amp; Teams · Founding -20%"), "Team card featured badge present");
  assert.ok(html.includes("stackguard-pro-pack-v0.4.4.zip"), "ZIP v0.4.4 listed at Polar checkout");
  assert.ok(html.includes("37548e9421f1"), "Verified SHA-256 prefix matches live Polar ZIP");
  assert.ok(html.includes("ide/stackguard-0.4.4.vsix"), "Bundled VSIX v0.4.4 matches Polar");
  assert.ok(html.includes("https://github.com/oriancy/stackguard/releases/download/v0.4.4/stackguard-0.4.4.vsix"));
  assert.ok(!html.includes("stackguard-pro-pack-v0.3.4.zip"), "Do not reference stale v0.3.4 ZIP");
  assert.ok(html.includes("14-day no-questions-asked refund"), "14-day refund guarantee present");
  assert.ok(html.includes("Merchant of Record") || html.includes("MoR VAT invoice"), "MoR invoicing present");
  assert.ok(html.includes('data-cta="nav-pro-29"') || html.includes("header-pro-cta"), "Navbar Polar CTA present");
  assert.ok(html.includes("https://github.com/oriancy/stackguard/releases/latest"), "GitHub Release .vsix link present in index.html");
  assert.ok(
    html.includes("https://open-vsx.org/extension/oriancy/stackguard"),
    "Open VSX link present in index.html",
  );
  assert.ok(
    !html.includes("marketplace.visualstudio.com"),
    "Broken 404 VS Marketplace URL removed from index.html",
  );
  assert.ok(
    !html.includes("VS Code Marketplace verification in progress"),
    "Outdated VS Marketplace verification notice removed from index.html",
  );
  assert.ok(uiJs.includes("buildSarifPreview") && uiJs.includes("buildCompliancePreview"), "Live SARIF & compliance preview builders present");
  assert.ok(uiJs.includes("PREVIEW_LINE_LIMIT = 3"), "SARIF/Markdown preview gated to first 3 lines");
  assert.ok(
    uiJs.includes("Unlock Full SARIF & Compliance Pack — $29"),
    "Gated export CTA points to $29 Polar pack",
  );
  assert.ok(uiJs.includes("14-day money-back guarantee"), "14-day guarantee displayed in scanner export gate");
  assert.ok(!uiJs.includes("Copy sample"), "Free full-export Copy button removed from gated preview");
  const proBlockLine = readme.split("\n").findIndex((l) => l.includes("## Free Core (MIT) vs. Pro Pack"));
  assert.ok(proBlockLine > 0 && proBlockLine < 45, `README Free vs Pro Pack block must appear near top (found at line ${proBlockLine + 1})`);
  assert.ok(
    readme.includes("https://github.com/oriancy/stackguard/releases/download/v0.4.4/stackguard-0.4.4.vsix") &&
      readme.includes("https://open-vsx.org/extension/oriancy/stackguard") &&
      readme.includes("https://marketplace.visualstudio.com/items?itemName=oriancy.stackguard"),
    "README links direct v0.4.4 .vsix Release asset, live Open VSX and live VS Code Marketplace listings",
  );
});
