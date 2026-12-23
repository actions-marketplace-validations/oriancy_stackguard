import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "..");
const SITE_DIR = path.join(ROOT, "site");
const POLAR_SOLO = "/go/solo";
const POLAR_TEAM = "/go/team";
const POLAR_SOLO_ABS = "https://stackguard.oriancy.com/go/solo";
const POLAR_TEAM_ABS = "https://stackguard.oriancy.com/go/team";

const EXPECTED_RULE_IDS = [
  "MCP001",
  "MCP002",
  "MCP006",
  "MCP007",
  "MCP011",
  "MCP012",
  "DKR001",
  "DKR002",
  "DKR003",
  "DKR004",
  "DKR009",
  "DKR011",
  "DKR015",
  "DKR017",
];

function loadCheckerContext() {
  const bundleCode = fs.readFileSync(path.join(SITE_DIR, "scanner-bundle.js"), "utf8");
  const uiCode = fs.readFileSync(path.join(SITE_DIR, "checker-ui.js"), "utf8");
  const sandbox = {
    console,
    performance: globalThis.performance,
    document: {
      readyState: "complete",
      getElementById: () => null,
      querySelectorAll: () => [],
      addEventListener: () => {},
    },
    URLSearchParams,
    URL,
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(bundleCode, sandbox, { filename: "scanner-bundle.js" });
  vm.runInNewContext(uiCode, sandbox, { filename: "checker-ui.js" });
  return {
    scanner: sandbox.StackGuardScanner,
    samples: sandbox.StackGuardCheckerSamples,
  };
}

test("checker.html has valid SEO metadata, WebApplication + FAQPage JSON-LD, CSP safety, zero glow, and all 14 verified /rules/<id>.html links", () => {
  const html = fs.readFileSync(path.join(SITE_DIR, "checker.html"), "utf8");
  const sitemap = fs.readFileSync(path.join(SITE_DIR, "sitemap.xml"), "utf8");
  const llms = fs.readFileSync(path.join(SITE_DIR, "llms.txt"), "utf8");
  const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");

  assert.ok(html.includes('<link rel="canonical" href="https://stackguard.oriancy.com/checker.html" />'));
  assert.ok(html.includes('content="https://stackguard.oriancy.com/og.png"'));
  assert.ok(html.includes('href="/favicon.ico"'));
  assert.ok(html.includes('<script defer src="/scanner-bundle.js"></script>'));
  assert.match(html, /<script defer src="\/checker-ui\.js(?:\?v=[0-9a-zA-Z._-]+)?"><\/script>/);
  assert.ok(html.includes("npx @oriancy/stackguard@0.4.4"));
  assert.ok(html.includes("uses: oriancy/stackguard@v0.4.4"));
  assert.ok(html.includes(`href="${POLAR_SOLO}?s=sg-checker"`), "checker.html Solo CTA must route via /go/solo?s=sg-checker");
  assert.ok(html.includes(`href="${POLAR_TEAM}?s=sg-checker"`), "checker.html Team CTA must route via /go/team?s=sg-checker");
  assert.ok(html.includes(POLAR_SOLO_ABS), "checker.html JSON-LD offer url must be the absolute /go/solo URL");
  assert.ok(html.includes(POLAR_TEAM_ABS), "checker.html JSON-LD offer url must be the absolute /go/team URL");
  assert.ok(!html.includes("https://buy.polar.sh"), "checker.html must not expose direct Polar checkout links");

  // 4 one-click preset buttons (MCP, Docker, Nginx, n8n) + hardened
  assert.ok(html.includes('data-checker-sample="vulnMcp"'));
  assert.ok(html.includes('data-checker-sample="vulnDocker"'));
  assert.ok(html.includes('data-checker-sample="vulnN8n"'));
  assert.ok(html.includes('data-checker-sample="hardened"'));

  // CSP compliance: zero inline JS scripts (only application/ld+json) & zero inline event handlers
  const inlineScripts = [...html.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/ld\+json")[^>]*>/gi)];
  assert.equal(inlineScripts.length, 0, "checker.html must not contain inline JS scripts blocked by CSP");
  assert.doesNotMatch(html, /\bon(?:click|input|change|submit|load)=/i, "checker.html must not use inline event handlers");

  // Matte v5.0 design: zero neon glow
  assert.doesNotMatch(html, /radial-gradient\s*\(/i, "checker.html must not use radial-gradient");
  assert.doesNotMatch(html, /(?:box-shadow|text-shadow|drop-shadow)\s*[^;]*0\s+0\s+\d+px/i, "checker.html must not use neon glow shadows");

  // JSON-LD WebApplication + FAQPage
  const ldMatch = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
  assert.ok(ldMatch, "checker.html must include JSON-LD");
  const ld = JSON.parse(ldMatch[1].trim());
  assert.equal(ld["@context"], "https://schema.org");
  const types = new Set(ld["@graph"].map((n) => n["@type"]));
  assert.ok(types.has("WebApplication"), "JSON-LD must include WebApplication");
  assert.ok(types.has("FAQPage"), "JSON-LD must include FAQPage");
  const faq = ld["@graph"].find((n) => n["@type"] === "FAQPage");
  assert.ok(faq.mainEntity.length >= 3, "FAQPage must have >= 3 Q&As");

  // Verify every single /rules/<id>.html link exists in site/rules/ and matches RULE_CATALOG
  const { scanner } = loadCheckerContext();
  const catalogIds = new Set(scanner.RULE_CATALOG.map((r) => r.id));
  const linkedRulePaths = [...new Set([...html.matchAll(/href="(\/rules\/[a-z0-9]+\.html)"/g)].map((m) => m[1]))];
  assert.ok(linkedRulePaths.length >= 14, `Expected >= 14 unique /rules/<id>.html links, got ${linkedRulePaths.length}`);

  for (const id of EXPECTED_RULE_IDS) {
    assert.ok(catalogIds.has(id), `${id} must exist in RULE_CATALOG`);
    const relPath = `/rules/${id.toLowerCase()}.html`;
    assert.ok(html.includes(`href="${relPath}"`), `checker.html must link to ${relPath}`);
    assert.equal(fs.existsSync(path.join(SITE_DIR, "rules", `${id.toLowerCase()}.html`)), true, `Missing site${relPath}`);
  }

  // Sitemap, llms.txt & index.html links
  assert.ok(sitemap.includes("<loc>https://stackguard.oriancy.com/checker.html</loc>"));
  assert.ok(llms.includes("https://stackguard.oriancy.com/checker.html"));
  assert.ok(indexHtml.includes('href="/checker.html"'));
});

test("checker-ui.js sample payloads trigger exact critical MCP & Docker AST rules and score 100 CLEAN on hardened config", () => {
  const { scanner, samples } = loadCheckerContext();
  assert.ok(samples && samples.vulnMcp && samples.vulnDocker && samples.hardened);

  const mcpReport = scanner.scanConfig(samples.vulnMcp.content, "auto");
  assert.equal(mcpReport.targetType, "mcp");
  assert.equal(mcpReport.bytesSentOverNetwork, 0);
  assert.equal(mcpReport.riskLabel, "CRITICAL");
  assert.ok(mcpReport.score < 30, `Expected vulnerable mcp.json score < 30, got ${mcpReport.score}`);
  const mcpIds = new Set(mcpReport.findings.map((f) => f.ruleId));
  for (const id of ["MCP001", "MCP002", "MCP006", "MCP007", "MCP011", "MCP012"]) {
    assert.ok(mcpIds.has(id), `Vulnerable mcp.json sample must trigger ${id}`);
  }

  const dockerReport = scanner.scanConfig(samples.vulnDocker.content, "auto");
  assert.equal(dockerReport.targetType, "docker");
  assert.equal(dockerReport.bytesSentOverNetwork, 0);
  assert.equal(dockerReport.riskLabel, "CRITICAL");
  assert.ok(dockerReport.score < 30, `Expected vulnerable docker-compose.yml score < 30, got ${dockerReport.score}`);
  const dockerIds = new Set(dockerReport.findings.map((f) => f.ruleId));
  for (const id of ["DKR001", "DKR002", "DKR003", "DKR004", "DKR009", "DKR011", "DKR015", "DKR017"]) {
    assert.ok(dockerIds.has(id), `Vulnerable docker-compose.yml sample must trigger ${id}`);
  }

  const n8nReport = scanner.scanConfig(samples.vulnN8n.content, "auto");
  assert.equal(n8nReport.targetType, "n8n");
  assert.equal(n8nReport.bytesSentOverNetwork, 0);
  assert.equal(n8nReport.riskLabel, "CRITICAL");
  assert.ok(n8nReport.findings.some((f) => f.tier === "pro"), "Vulnerable n8n sample must surface Pro-only findings");

  const cleanReport = scanner.scanConfig(samples.hardened.content, "auto");
  assert.equal(cleanReport.targetType, "docker");
  assert.equal(cleanReport.bytesSentOverNetwork, 0);
  assert.equal(cleanReport.score, 100);
  assert.equal(cleanReport.riskLabel, "CLEAN");
  assert.equal(cleanReport.findings.length, 0);
});
