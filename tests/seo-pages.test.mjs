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

function loadScannerApi() {
  const code = fs.readFileSync(path.join(SITE_DIR, "scanner-bundle.js"), "utf8");
  const sandbox = { console, performance: globalThis.performance };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: "scanner-bundle.js" });
  return sandbox.StackGuardScanner;
}

function extractJsonLd(html, fileName) {
  const match = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
  assert.ok(match, `${fileName} must contain a JSON-LD script block`);
  return JSON.parse(match[1].trim());
}

function extractRuleRowIds(html) {
  return [...html.matchAll(/<tr data-rule-id="([A-Z0-9]+)">/g)].map((m) => m[1]);
}

function assertDedicatedScannerPage({ file, canonical, category, expectedCount, defaultSample = category, extraLinks = [] }) {
  const api = loadScannerApi();
  const html = fs.readFileSync(path.join(SITE_DIR, file), "utf8");

  assert.ok(html.includes(`<link rel="canonical" href="${canonical}" />`), `${file} canonical mismatch`);
  assert.ok(html.includes(`data-default-sample="${defaultSample}"`), `${file} must preset default sample ${defaultSample}`);
  assert.ok(html.includes(`data-default-mode="${category}"`), `${file} must preset default mode ${category}`);
  assert.ok(
    html.includes('href="https://github.com/oriancy/stackguard/releases/latest"'),
    `${file} must link to GitHub latest .vsix release`,
  );
  assert.match(html, new RegExp(`href="${POLAR_SOLO}\\?s=sg-[a-z0-9._-]+"`), `${file} must include Polar Solo $29 link via /go/solo?s=sg-*`);
  assert.match(html, new RegExp(`href="${POLAR_TEAM}\\?s=sg-[a-z0-9._-]+"`), `${file} must include Polar Team link via /go/team?s=sg-*`);
  assert.ok(html.includes('<script defer src="/scanner-bundle.js"></script>'), `${file} must load scanner-bundle.js`);
  assert.ok(html.includes('<script defer src="/scanner-ui.js"></script>'), `${file} must load scanner-ui.js`);

  for (const link of extraLinks) {
    assert.ok(html.includes(link), `${file} must include link ${link}`);
  }

  // Validate JSON-LD parses cleanly and includes WebApplication + FAQPage
  const ld = extractJsonLd(html, file);
  assert.equal(ld["@context"], "https://schema.org");
  assert.ok(Array.isArray(ld["@graph"]), `${file} JSON-LD must use @graph`);
  const types = new Set(ld["@graph"].map((n) => n["@type"]));
  assert.ok(types.has("WebApplication"), `${file} JSON-LD must include WebApplication`);
  assert.ok(types.has("FAQPage"), `${file} JSON-LD must include FAQPage`);
  const offers = ld["@graph"].find((n) => n["@type"] === "WebApplication").offers;
  for (const [url, price] of [[POLAR_SOLO_ABS, "29"], [POLAR_TEAM_ABS, "39.20"]]) {
    const offer = offers.find((o) => o.url === url);
    assert.equal(offer?.priceCurrency, "USD", file);
    assert.equal(offer.price, price, file);
  }
  const faq = ld["@graph"].find((n) => n["@type"] === "FAQPage");
  assert.ok(faq.mainEntity.length >= 3, `${file} FAQPage must have >= 3 Q&As`);

  // Verify exact 1-to-1 match with real RULE_CATALOG entries
  const expectedRules = api.RULE_CATALOG.filter((r) => r.category === category);
  assert.equal(expectedRules.length, expectedCount);
  const renderedIds = extractRuleRowIds(html);
  assert.deepEqual(
    renderedIds,
    Array.from(expectedRules, (r) => r.id),
    `${file} must list exact ${expectedCount} ${category} rules with zero missing or invented rules`,
  );

  for (const rule of expectedRules) {
    const escapedTitle = rule.title
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
    assert.ok(html.includes(escapedTitle), `${file} missing exact title for ${rule.id}`);
  }

  return renderedIds;
}

test("MCP dedicated SEO page renders exact 18 real MCP rules, valid JSON-LD, and CTAs", () => {
  assertDedicatedScannerPage({
    file: "mcp-security-scanner.html",
    canonical: "https://stackguard.oriancy.com/mcp-security-scanner.html",
    category: "mcp",
    expectedCount: 18,
    extraLinks: ["https://oriancy.com/"],
  });
});

test("n8n dedicated SEO page renders exact 22 real n8n rules, valid JSON-LD, and StackBlueprint cross-link", () => {
  assertDedicatedScannerPage({
    file: "n8n-workflow-security-audit.html",
    canonical: "https://stackguard.oriancy.com/n8n-workflow-security-audit.html",
    category: "n8n",
    expectedCount: 22,
    extraLinks: ["https://stackblueprint.oriancy.com/", "https://oriancy.com/"],
  });
});

test("Docker dedicated SEO page renders exact 18 real Docker rules, valid JSON-LD, and CTAs", () => {
  assertDedicatedScannerPage({
    file: "docker-compose-security-checker.html",
    canonical: "https://stackguard.oriancy.com/docker-compose-security-checker.html",
    category: "docker",
    expectedCount: 18,
    extraLinks: ["https://oriancy.com/"],
  });
});

test("Caddy & Traefik dedicated SEO page renders exact 16 real PRX rules, valid JSON-LD, and CTAs", () => {
  assertDedicatedScannerPage({
    file: "caddy-traefik-hardening.html",
    canonical: "https://stackguard.oriancy.com/caddy-traefik-hardening.html",
    category: "proxy",
    defaultSample: "caddy",
    expectedCount: 16,
    extraLinks: ["https://oriancy.com/", 'data-sample="caddy"', 'data-sample="traefik"'],
  });
});

test("Union of 4 dedicated scanner pages matches all 74 real RULE_CATALOG rules with 0 invented rules", () => {
  const api = loadScannerApi();
  const files = [
    "mcp-security-scanner.html",
    "n8n-workflow-security-audit.html",
    "docker-compose-security-checker.html",
    "caddy-traefik-hardening.html",
  ];
  const allRendered = files.flatMap((f) =>
    extractRuleRowIds(fs.readFileSync(path.join(SITE_DIR, f), "utf8")),
  );
  const catalogIds = Array.from(api.RULE_CATALOG, (r) => r.id);
  assert.equal(allRendered.length, 74);
  assert.equal(new Set(allRendered).size, 74);
  assert.deepEqual([...allRendered].sort(), [...catalogIds].sort());
});

test("Internal links on index.html and sitemap.xml cover all 4 dedicated scanners and oriancy.com", () => {
  const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
  const sitemap = fs.readFileSync(path.join(SITE_DIR, "sitemap.xml"), "utf8");

  for (const slug of [
    "/mcp-security-scanner.html",
    "/n8n-workflow-security-audit.html",
    "/docker-compose-security-checker.html",
    "/caddy-traefik-hardening.html",
  ]) {
    assert.ok(indexHtml.includes(`href="${slug}"`), `index.html must link to ${slug}`);
    assert.ok(
      sitemap.includes(`<loc>https://stackguard.oriancy.com${slug}</loc>`),
      `sitemap.xml must include https://stackguard.oriancy.com${slug}`,
    );
  }
  assert.ok(indexHtml.includes('href="https://oriancy.com/"'), "index.html must link to https://oriancy.com/");
});

test("All site HTML pages contain 0 personal street address and 0 leaked secrets", () => {
  const htmlFiles = fs.readdirSync(SITE_DIR).filter((f) => f.endsWith(".html"));
  assert.ok(htmlFiles.length >= 6, "Expected at least 6 HTML pages in site/");

  const forbiddenPatterns = [
    { name: "personal street address", re: /\b\d{1,4}\s+(?:rue|avenue|boulevard|all[ée]e|impasse|chemin)\b/i },
    { name: "OpenAI live key", re: /\bsk-(?:proj|live|ant)-[A-Za-z0-9_-]{16,}\b/ },
    { name: "Polar OAT token", re: /\bpolar_oat_[A-Za-z0-9_-]{10,}\b/ },
    { name: "GitHub PAT", re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
    { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
    { name: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
    { name: "Private key PEM", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  ];

  for (const file of htmlFiles) {
    const html = fs.readFileSync(path.join(SITE_DIR, file), "utf8");
    for (const { name, re } of forbiddenPatterns) {
      assert.doesNotMatch(html, re, `${file} must not contain ${name}`);
    }
  }
});

test("site/llms.txt documents all 74 exact rules (18 MCP, 22 n8n, 18 Docker, 16 Proxy), 4 scanners, .vsix, Polar Pro, and 0 secrets/street", () => {
  const api = loadScannerApi();
  const llmsPath = path.join(SITE_DIR, "llms.txt");
  assert.equal(fs.existsSync(llmsPath), true, "Missing site/llms.txt");
  const llms = fs.readFileSync(llmsPath, "utf8");

  assert.ok(llms.startsWith("# StackGuard\n"), "llms.txt must start with '# StackGuard'");
  assert.ok(llms.includes("\n> "), "llms.txt must contain llmstxt.org blockquote summary");
  for (const required of [
    "https://stackguard.oriancy.com/",
    "https://stackguard.oriancy.com/mcp-security-scanner.html",
    "https://stackguard.oriancy.com/n8n-workflow-security-audit.html",
    "https://stackguard.oriancy.com/docker-compose-security-checker.html",
    "https://stackguard.oriancy.com/caddy-traefik-hardening.html",
    "https://github.com/oriancy/stackguard/releases/latest",
    "https://open-vsx.org/extension/oriancy/stackguard",
    POLAR_SOLO_ABS,
    POLAR_TEAM_ABS,
    "$29",
    "$49",
  ]) {
    assert.ok(llms.includes(required), `site/llms.txt missing required entry: ${required}`);
  }

  for (const rule of api.RULE_CATALOG) {
    assert.ok(llms.includes(`\`${rule.id}\``), `site/llms.txt missing rule ID ${rule.id}`);
    assert.ok(llms.includes(rule.title), `site/llms.txt missing exact title for ${rule.id}`);
  }

  const bulletIds = [...llms.matchAll(/^- `((?:MCP|N8N|DKR|PRX)\d{3})`/gm)].map((m) => m[1]);
  assert.equal(bulletIds.length, 74, "site/llms.txt must list exactly 74 rule bullets");
  assert.equal(new Set(bulletIds).size, 74, "site/llms.txt rule bullets must be unique");
  assert.deepEqual([...bulletIds].sort(), Array.from(api.RULE_CATALOG, (r) => r.id).sort());
  const counts = {
    mcp: bulletIds.filter((id) => id.startsWith("MCP")).length,
    n8n: bulletIds.filter((id) => id.startsWith("N8N")).length,
    docker: bulletIds.filter((id) => id.startsWith("DKR")).length,
    proxy: bulletIds.filter((id) => id.startsWith("PRX")).length,
  };
  assert.deepEqual(counts, { mcp: 18, n8n: 22, docker: 18, proxy: 16 });

  assert.doesNotMatch(llms, /\b\d{1,4}\s+(?:rue|avenue|boulevard|all[ée]e|impasse|chemin)\b/i);
  assert.doesNotMatch(llms, /\b(?:sk-(?:proj|live|ant)-[A-Za-z0-9_-]{16,}|polar_oat_[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/);
});

test("Wave 4 remediation guide pages have TechArticle + FAQPage JSON-LD, Polar CTAs, embedded scanners, sitemap, llms.txt & index links (0 Quartet)", () => {
  const guides = [
    {
      file: "fix-mcp-json-hardcoded-secrets.html",
      defaultSample: "mcp",
      defaultMode: "mcp",
      rules: ["MCP001", "MCP002", "MCP003", "MCP004", "MCP005", "MCP006"],
    },
    {
      file: "fix-n8n-unauthenticated-webhooks.html",
      defaultSample: "n8n",
      defaultMode: "n8n",
      rules: ["N8N001", "N8N002", "N8N003", "N8N004", "N8N005", "N8N006"],
    },
    {
      file: "fix-docker-compose-exposed-ports.html",
      defaultSample: "docker",
      defaultMode: "docker",
      rules: ["DKR001", "DKR002", "DKR003", "DKR004", "DKR005", "DKR006"],
    },
    {
      file: "fix-traefik-insecure-api-dashboard.html",
      defaultSample: "traefik",
      defaultMode: "proxy",
      rules: ["PRX001", "PRX009", "PRX010", "PRX011", "PRX012", "PRX013", "PRX014", "PRX015", "PRX016"],
    },
  ];

  const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
  const sitemap = fs.readFileSync(path.join(SITE_DIR, "sitemap.xml"), "utf8");
  const llms = fs.readFileSync(path.join(SITE_DIR, "llms.txt"), "utf8");

  for (const g of guides) {
    const html = fs.readFileSync(path.join(SITE_DIR, g.file), "utf8");
    const canonical = `https://stackguard.oriancy.com/${g.file}`;
    assert.ok(html.includes(`<link rel="canonical" href="${canonical}" />`), `${g.file} canonical mismatch`);
    assert.ok(html.includes(`data-default-sample="${g.defaultSample}"`), `${g.file} missing default sample`);
    assert.ok(html.includes(`data-default-mode="${g.defaultMode}"`), `${g.file} missing default mode`);
    assert.ok(html.includes('data-cta="free-scan"'), `${g.file} missing free-scan hero CTA`);
    assert.ok(html.includes('data-cta="paid-pro"'), `${g.file} missing paid-pro hero CTA`);
    assert.match(html, new RegExp(`href="${POLAR_SOLO}\\?s=sg-[a-z0-9._-]+"`), `${g.file} missing Polar Solo $29 link via /go/solo?s=sg-*`);
    assert.match(html, new RegExp(`href="${POLAR_TEAM}\\?s=sg-[a-z0-9._-]+"`), `${g.file} missing Polar Team $49 link via /go/team?s=sg-*`);
    assert.doesNotMatch(html, /\/go\/quartet|quartet-band|DevSecOps Quartet/i, `${g.file} must not expose discontinued Quartet CTAs`);
    assert.ok(html.includes('<script defer src="/scanner-bundle.js"></script>'), `${g.file} missing scanner-bundle.js`);
    assert.ok(html.includes('<script defer src="/scanner-ui.js"></script>'), `${g.file} missing scanner-ui.js`);
    assert.ok(html.includes("diff-head-bad") && html.includes("diff-head-good"), `${g.file} missing vulnerable vs fixed diff`);

    for (const ruleId of g.rules) {
      assert.ok(html.includes(ruleId), `${g.file} missing rule ${ruleId}`);
    }

    const ld = extractJsonLd(html, g.file);
    assert.equal(ld["@context"], "https://schema.org");
    assert.ok(Array.isArray(ld["@graph"]), `${g.file} JSON-LD must use @graph`);
    const types = new Set(ld["@graph"].map((n) => n["@type"]));
    assert.ok(types.has("TechArticle"), `${g.file} JSON-LD must include TechArticle`);
    assert.ok(types.has("FAQPage"), `${g.file} JSON-LD must include FAQPage`);

    assert.ok(indexHtml.includes(`href="/${g.file}"`), `index.html missing link to /${g.file}`);
    assert.ok(sitemap.includes(`<loc>${canonical}</loc>`), `sitemap.xml missing ${canonical}`);
    assert.ok(llms.includes(canonical), `llms.txt missing ${canonical}`);
  }
});

test("BOFU /vs/* and /guides/* pages have TechArticle + FAQPage JSON-LD, exact canonical, real rules, npx CLI snippet, sitemap & index links", () => {
  const bofuPages = [
    { rel: "vs/checkov.html", rules: ["MCP001", "N8N001", "DKR001", "PRX001"] },
    { rel: "vs/semgrep.html", rules: ["MCP001", "N8N001", "PRX001"] },
    { rel: "vs/snyk-iac.html", rules: ["MCP001", "N8N001", "DKR001", "PRX001"] },
    { rel: "guides/cursor-mcp-security.html", rules: ["MCP001", "MCP002", "MCP006", "MCP008", "MCP010", "MCP012", "MCP016"] },
    { rel: "guides/claude-desktop-mcp-hardening.html", rules: ["MCP001", "MCP002", "MCP007", "MCP008", "MCP009", "MCP013", "MCP016"] },
    { rel: "guides/n8n-self-hosted-security-checklist.html", rules: ["DKR001", "DKR015", "PRX001", "N8N001", "N8N021"] },
  ];

  const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
  const sitemap = fs.readFileSync(path.join(SITE_DIR, "sitemap.xml"), "utf8");

  for (const page of bofuPages) {
    const html = fs.readFileSync(path.join(SITE_DIR, page.rel), "utf8");
    const canonical = `https://stackguard.oriancy.com/${page.rel}`;
    assert.ok(html.includes(`<link rel="canonical" href="${canonical}" />`), `${page.rel} canonical mismatch`);
    assert.ok(html.includes("npx @oriancy/stackguard@0.4.3"), `${page.rel} missing npx @oriancy/stackguard@0.4.3 snippet`);
    assert.match(html, new RegExp(`href="${POLAR_SOLO}\\?s=sg-[a-z0-9._-]+"`), `${page.rel} missing Polar Solo link via /go/solo?s=sg-*`);
    assert.match(html, new RegExp(`href="${POLAR_TEAM}\\?s=sg-[a-z0-9._-]+"`), `${page.rel} missing Polar Team link via /go/team?s=sg-*`);
    assert.ok(html.includes('content="https://stackguard.oriancy.com/og.png"'), `${page.rel} missing og:image`);
    for (const r of page.rules) {
      assert.ok(html.includes(r), `${page.rel} missing verified rule ${r}`);
    }
    const ld = extractJsonLd(html, page.rel);
    assert.equal(ld["@context"], "https://schema.org");
    const types = new Set(ld["@graph"].map((n) => n["@type"]));
    assert.ok(types.has("TechArticle"), `${page.rel} JSON-LD missing TechArticle`);
    assert.ok(types.has("FAQPage"), `${page.rel} JSON-LD missing FAQPage`);
    assert.ok(indexHtml.includes(`href="/${page.rel}"`), `index.html missing link to /${page.rel}`);
    assert.ok(sitemap.includes(`<loc>${canonical}</loc>`), `sitemap.xml missing ${canonical}`);
  }
});
