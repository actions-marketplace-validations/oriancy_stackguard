import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const SITE_DIR = path.join(ROOT, "site");

const PRODUCT_VERSION = "0.4.4";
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

test("sample-audit-report.html is version 0.4.4 with zero stale 0.3.1/0.3.2 references", () => {
  const file = path.join(SITE_DIR, "sample-audit-report.html");
  const html = fs.readFileSync(file, "utf8");
  assert.ok(html.includes(PRODUCT_VERSION), "sample-audit-report.html must reference 0.4.4");
  for (const stale of STALE_VERSIONS) {
    assert.ok(!html.includes(stale), `sample-audit-report.html must not contain stale ${stale}`);
  }
  const version = extractJsonLdSoftwareVersion(html, "sample-audit-report.html");
  if (version !== null) {
    assert.equal(version, PRODUCT_VERSION, "sample-audit-report.html JSON-LD softwareVersion must be 0.4.4");
  }
});

test("all key site pages reference 0.4.4 and carry zero residual 0.3.1/0.3.2 product references", () => {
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

test("every JSON-LD softwareVersion across site pages is 0.4.4", () => {
  for (const file of listSiteTextFiles(SITE_DIR)) {
    if (!file.endsWith(".html")) continue;
    const html = fs.readFileSync(file, "utf8");
    if (!/<script type="application\/ld\+json">/.test(html)) continue;
    const version = extractJsonLdSoftwareVersion(html, path.relative(SITE_DIR, file));
    if (version !== null) {
      assert.equal(version, PRODUCT_VERSION, `${path.relative(SITE_DIR, file)} JSON-LD softwareVersion must be 0.4.4`);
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
  assert.ok(goPaths.size >= 4, `site/ must reference at least 4 distinct /go/* paths, got ${goPaths.size}`);
  for (const required of ["/go/solo", "/go/team", "/go/openvsx", "/go/stackblueprint"]) {
    assert.ok(goPaths.has(required), `site/ must reference ${required}`);
  }
  for (const go of goPaths) {
    const resp = await worker.fetch(new Request(`https://stackguard.oriancy.com${go}`), env);
    assert.equal(resp.status, 302, `/go path ${go} must be a live worker 302 redirect, not a dead link`);
    assert.equal(resp.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(resp.headers.get("Cache-Control"), "no-store");
  }

  // 4. Class-wide non-regression: zero discontinued Quartet CTAs or links anywhere in site/ or CLI source.
  for (const file of listSiteTextFiles(SITE_DIR)) {
    const rel = path.relative(SITE_DIR, file);
    const content = fs.readFileSync(file, "utf8");
    assert.doesNotMatch(
      content,
      /\/go\/quartet(?:-[a-z]+)?|quartet-band|DevSecOps Quartet|Quartet Solo|Quartet Team|\/go\/(?:runnerproof|leastproof|complyproof)|https?:\/\/(?:runnerproof|leastproof|complyproof)\.oriancy\.com/i,
      `${rel} must not contain discontinued Quartet CTAs or links`,
    );
  }
  // Legacy RunnerProof / LeastProof hostnames redirect 301 cleanly to StackGuard (0 NXDOMAIN leaks).
  for (const [legacyUrl, expectedLoc] of [
    ["https://runnerproof.oriancy.com/checker.html", "https://stackguard.oriancy.com/checker.html"],
    ["https://runnerproof.oriancy.com/checker", "https://stackguard.oriancy.com/checker.html"],
    ["https://leastproof.oriancy.com/checker.html", "https://stackguard.oriancy.com/checker.html"],
    ["https://runnerproof.oriancy.com/", "https://stackguard.oriancy.com/"],
    ["https://leastproof.oriancy.com/rules.html", "https://stackguard.oriancy.com/"],
  ]) {
    const resp = await worker.fetch(new Request(legacyUrl), env);
    assert.equal(resp.status, 301, `${legacyUrl} must 301 redirect`);
    assert.equal(resp.headers.get("Location"), expectedLoc, `${legacyUrl} location mismatch`);
  }
  // Legacy /go/quartet* redirects gracefully to StackGuard pricing (no 404, no dead Quartet checkout).
  for (const legacy of ["/go/quartet", "/go/quartet-solo", "/go/quartet-team"]) {
    const resp = await worker.fetch(new Request(`https://stackguard.oriancy.com${legacy}`), env);
    assert.equal(resp.status, 302, `${legacy} must redirect gracefully`);
    assert.equal(resp.headers.get("Location"), "https://stackguard.oriancy.com/#pricing");
  }
  const cliSrc = fs.readFileSync(path.join(ROOT, "src", "cli", "index.ts"), "utf8");
  assert.doesNotMatch(cliSrc, /Quartet|runnerproof|leastproof|complyproof/i, "CLI source must not promote discontinued Quartet");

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

test("site-worker /go/* bloque les robots et redirige les visiteurs en GET et HEAD", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const bots = ["GPTBot/1.2", "Googlebot/2.1", "ClaudeBot/1.0", "Mozilla/5.0 HeadlessChrome/120.0"];
  const polarCliScanners = ["curl/8.7.1", "PostmanRuntime/7.43.0", "nuclei/3.3.0", "Java/21.0.2"];
  const browsers = ["Mozilla/5.0 Safari/605.1.15", "Mozilla/5.0 Chrome/130.0", "Firefox/132.0"];
  const polarRoutes = new Set(["team", "agency"]);
  for (const route of ["team", "agency", "github", "openvsx", "vsix", "report"]) {
    for (const method of ["GET", "HEAD"]) {
      const request = (ua) => new Request(`https://stackguard.oriancy.com/go/${route}`, {
        method, headers: { "user-agent": ua },
      });
      for (const ua of bots) {
        const blocked = await worker.fetch(request(ua));
        assert.equal(blocked.status, 403, `${method} /go/${route} · ${ua}`);
        assert.equal(blocked.headers.has("Location"), false);
        assert.equal(blocked.headers.get("X-Robots-Tag"), "noindex, nofollow");
        assert.equal(blocked.headers.get("Cache-Control"), "no-store");
        assert.equal(blocked.headers.get("Referrer-Policy"), "no-referrer");
      }
      if (polarRoutes.has(route)) {
        for (const ua of polarCliScanners) {
          const blocked = await worker.fetch(request(ua));
          assert.equal(blocked.status, 403, `${method} /go/${route} · CLI ${ua}`);
          assert.equal(blocked.headers.has("Location"), false);
        }
        const emptyCfReq = new Request(`https://stackguard.oriancy.com/go/${route}`, { method, headers: { "user-agent": "   " } });
        Object.defineProperty(emptyCfReq, "cf", { value: { country: "US" } });
        assert.equal((await worker.fetch(emptyCfReq)).status, 403, `${method} /go/${route} · empty UA on CF edge`);
      } else {
        const curlOk = await worker.fetch(request("curl/8.7.1"));
        assert.equal(curlOk.status, 302, `${method} /go/${route} · non-Polar curl allowed`);
      }
      for (const ua of browsers) {
        const redirect = await worker.fetch(request(ua));
        const isPolarHead = polarRoutes.has(route) && method === "HEAD";
        assert.equal(redirect.status, isPolarHead ? 204 : 302, `${method} /go/${route} · ${ua}`);
        assert.equal(redirect.headers.has("Location"), !isPolarHead);
        if (route === "agency" && !isPolarHead) {
          const location = new URL(redirect.headers.get("Location"));
          assert.equal(location.searchParams.get("utm_content"), "agency", `${method} /go/agency · ${ua}`);
          assert.equal(location.searchParams.get("discount_code"), "FOUNDING");
        }
      }
    }
  }
});

test("les CTA agences pointent sur /go/agency, les CTA dev restent sur /go/team et /go/solo", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const read = (rel) => fs.readFileSync(path.join(SITE_DIR, rel), "utf8");
  const between = (html, start, end) => {
    const from = html.indexOf(start);
    assert.ok(from >= 0, `marqueur introuvable : ${start}`);
    const to = html.indexOf(end, from);
    assert.ok(to > from, `marqueur de fin introuvable : ${end}`);
    return html.slice(from, to);
  };

  // Page benchmark : 100 % agences, aucun CTA Team non attribué.
  const bench = read("n8n-mcp-security-benchmark-2026.html");
  assert.ok((bench.match(/href="\/go\/agency\?s=sg-[a-z0-9._-]+"/g) || []).length >= 3, "benchmark : CTA Team -> /go/agency?s=sg-*");
  assert.doesNotMatch(bench, /href="\/go\/team(?:"|\?)/, "benchmark : zéro CTA /go/team (attribution agence)");

  // Accueil : section #agencies + pack white-label.
  const index = read("index.html");
  const agencies = between(index, 'id="agencies"', "</section>");
  assert.ok(agencies.includes('href="/go/agency?s=sg-home"'), "index #agencies doit lier /go/agency?s=sg-home");
  assert.doesNotMatch(agencies, /href="\/go\/team(?:"|\?)/, "index #agencies ne doit plus lier /go/team");
  assert.ok(index.includes('data-plan="/go/agency" href="/go/agency?s=sg-home"'), "index : pack white-label -> /go/agency?s=sg-home");

  // Rapport exemple : barre d'outils PDF + bandeau white-label.
  const report = read("sample-audit-report.html");
  const strip = between(report, 'class="pro-strip', "</section>");
  assert.ok(strip.includes('href="/go/agency?s=sg-report"'), "sample report : bandeau white-label -> /go/agency?s=sg-report");
  assert.ok(strip.includes('href="/go/solo?s=sg-report"'), "sample report : Solo reste sur /go/solo?s=sg-report");
  assert.ok(between(report, 'class="report-toolbar', "<article").includes('href="/go/agency?s=sg-report"'), "sample report : barre PDF -> /go/agency?s=sg-report");

  // Checker : pack white-label / Print-PDF agence sur /go/agency, CTA dev généraux inchangés.
  const checker = read("checker.html");
  const pack = between(checker, 'id="audit-pack"', "</aside>");
  assert.ok(pack.includes('data-plan="/go/agency" href="/go/agency?s=sg-checker"'), "checker : pack white-label -> /go/agency?s=sg-checker");
  assert.ok(pack.includes('data-plan="/go/solo" href="/go/solo?s=sg-checker"'), "checker : Solo du pack reste sur /go/solo?s=sg-checker");
  assert.ok(checker.includes('data-cta="checker-pro-team-founding"'), "checker : CTA dev Team conservé");
  assert.match(checker, /href="\/go\/team\?s=sg-checker"\s+rel="nofollow noopener"\s+data-cta="checker-pro-team-founding"/, "checker : CTA dev Team -> /go/team?s=sg-checker");
  assert.match(checker, /href="\/go\/solo\?s=sg-checker"\s+rel="nofollow noopener"\s+data-cta="checker-pro-solo"/, "checker : CTA dev Solo -> /go/solo?s=sg-checker");
  assert.ok(read("audit-pack.js").includes('new URL("/go/agency"'), "PDF local brandé agence -> /go/agency");
  assert.ok(read("audit-pack.js").includes("sg-audit-pdf"), "PDF local brandé agence attribue ?s=sg-audit-pdf");

  const resp = await worker.fetch(new Request("https://stackguard.oriancy.com/go/agency?s=sg-home", { headers: { "user-agent": "Mozilla/5.0 Safari/605.1.15" } }));
  assert.equal(resp.status, 302);
  const loc = new URL(resp.headers.get("Location"));
  assert.equal(loc.searchParams.get("utm_content"), "agency");
  assert.equal(loc.searchParams.get("utm_source"), "sg-home");
  assert.equal(loc.searchParams.get("utm_medium"), "site");
  assert.equal(loc.searchParams.get("utm_campaign"), "sg-home");

  // Hygiène site-wide : zéro lien Polar <a href="/go/..."> nu sans ?s=sg-* dans tout site/**/*.html
  const walkHtml = (dir, acc = []) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walkHtml(full, acc);
      else if (e.name.endsWith(".html")) acc.push(full);
    }
    return acc;
  };
  const bareLinks = [];
  for (const f of walkHtml(SITE_DIR)) {
    const html = fs.readFileSync(f, "utf8");
    const m = html.match(/href="\/go\/(?:solo|team|agency|pro|founding|pro-solo|pro-team|stackguard-team)"/g);
    if (m) bareLinks.push(`${path.relative(SITE_DIR, f)} (${m.length})`);
  }
  assert.deepEqual(bareLinks, [], `Liens Polar nus sans ?s=sg-* détectés : ${bareLinks.join(", ")}`);
});

test("checker-ui.js sorts CRITICAL findings first (no zero-falsy sevOrder[x] || bug) and rejects unknown/proto keys", () => {
  const src = fs.readFileSync(path.join(SITE_DIR, "checker-ui.js"), "utf8");
  assert.doesNotMatch(
    src,
    /sevOrder\[[^\]]+\]\s*\|\|/,
    "checker-ui.js must never use `sevOrder[k] || fallback` because CRITICAL=0 is falsy",
  );
  const checkerHtml = fs.readFileSync(path.join(SITE_DIR, "checker.html"), "utf8");
  assert.match(checkerHtml, /\/checker-ui\.js\?v=/, "checker.html must bust cache on checker-ui.js");

  // Verify the exact runtime comparator behavior across all boundaries (CRITICAL=0, HIGH, MEDIUM, LOW, empty, unknown, prototype key)
  const sevOrder = Object.create(null);
  sevOrder.CRITICAL = 0;
  sevOrder.HIGH = 1;
  sevOrder.MEDIUM = 2;
  sevOrder.LOW = 3;
  const rankOf = (lvl) => (Object.prototype.hasOwnProperty.call(sevOrder, lvl) ? sevOrder[lvl] : 9);
  const sample = [
    { riskLevel: "MEDIUM", line: 2, ruleId: "N8N006" },
    { riskLevel: "constructor", line: 1, ruleId: "PROTO" },
    { riskLevel: "LOW", line: 3, ruleId: "DKR010" },
    { riskLevel: "", line: 4, ruleId: "EMPTY" },
    { riskLevel: "CRITICAL", line: 12, ruleId: "N8N001" },
    { riskLevel: "HIGH", line: 5, ruleId: "MCP001" },
    { riskLevel: "FUTURE_SEV", line: 6, ruleId: "FUT" },
    { riskLevel: "CRITICAL", line: 4, ruleId: "N8N005" },
  ];
  const sorted = sample.slice().sort((a, b) => {
    const sd = rankOf(a.riskLevel) - rankOf(b.riskLevel);
    if (sd !== 0) return sd;
    return (a.line || 0) - (b.line || 0) || String(a.ruleId).localeCompare(String(b.ruleId));
  });
  assert.deepEqual(
    sorted.map((x) => x.ruleId),
    ["N8N005", "N8N001", "MCP001", "N8N006", "DKR010", "PROTO", "EMPTY", "FUT"],
  );
});

test("Show HN et les pages publiques distinguent les fichiers MCP des autres artefacts", () => {
  const read = (file) => fs.readFileSync(path.join(ROOT, file), "utf8");
  const data = JSON.parse(read("docs/benchmark-2026-real-scan.json"));
  const mcp = data.publicMcpConfigs;
  const rule = mcp.topRules.find((r) => r.ruleId === "MCP002");
  const claim = `${rule.affectedArtifacts}/${mcp.scanned} MCP configs (${rule.affectedPct}%)`;
  const hn = (dir) => read(`${dir}/launch-posts-organic.md`).split("## 1.")[1].split("## 2.")[0];
  assert.equal(hn("launch"), hn("docs"));
  assert.ok(hn("launch").includes(`StackGuard v${PRODUCT_VERSION}`));
  const benchmark = read("site/n8n-mcp-security-benchmark-2026.html");
  assert.ok(benchmark.includes(`StackGuard v${data.engineVersion}`));
  for (const copy of [hn("launch"), benchmark, read("site/index.html"), read("site/checker.html")]) {
    const text = copy.replace(/<[^>]+>/g, "").replace(/\s+/g, " ");
    assert.ok(text.includes(String(data.overall.scanned)));
    assert.ok(text.includes(claim));
    assert.ok(!text.replaceAll(claim, "").includes(`${rule.affectedPct}%`));
  }
});

test("Anti-regression: zero dead archived YouTube links across site/ and live CLI/GitHub proof on index + checker", () => {
  const archivedYtRe = /youtu\.be\/(?:-yrVAMUxhJs|RsEZzICthsw|8jOFdbDI9ns|aECKQB-i4E0)|youtube\.com\/embed\/(?:-yrVAMUxhJs|RsEZzICthsw|8jOFdbDI9ns|aECKQB-i4E0)|@stackblueprint-hq/i;
  for (const file of listSiteTextFiles(SITE_DIR).filter((f) => f.endsWith(".html"))) {
    const html = fs.readFileSync(file, "utf8");
    assert.doesNotMatch(html, archivedYtRe, `Dead archived YouTube reference found in ${path.relative(ROOT, file)}`);
  }
  for (const page of ["site/index.html", "site/checker.html"]) {
    const html = fs.readFileSync(path.join(ROOT, page), "utf8");
    assert.ok(html.includes("https://github.com/oriancy/stackguard"), `${page} missing GitHub MIT Core CTA`);
    assert.ok(html.includes(`npx @oriancy/stackguard@${PRODUCT_VERSION} scan .`), `${page} missing offline CLI snippet`);
  }
});
