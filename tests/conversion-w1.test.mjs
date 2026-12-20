import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "..");
const SITE_DIR = path.join(ROOT, "site");

test("StackGuard index.html includes 20s ungated demo, Trust Block Option B, and zero inline style= in new sections", () => {
  const html = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");

  const demoMatch = html.match(/<section id="demo"[\s\S]*?<\/section>/);
  assert.ok(demoMatch, "index.html must include #demo interactive walkthrough section");
  const demoHtml = demoMatch[0];
  assert.ok(!demoHtml.includes("style="), "#demo must contain zero inline style= attributes");
  assert.ok(demoHtml.includes("stackguard scan ."), "#demo must show stackguard scan . command");
  assert.ok(demoHtml.includes("MCP001"), "#demo must include real rule MCP001");
  assert.ok(demoHtml.includes("N8N001"), "#demo must include real rule N8N001");
  assert.ok(demoHtml.includes("DKR001"), "#demo must include real rule DKR001");
  assert.ok(demoHtml.includes("0.38s"), "#demo must show 0.38s completion time");
  assert.ok(demoHtml.includes('id="sg-demo-toggle"'), "#demo must include Pause/Play button");
  assert.ok(demoHtml.includes('id="sg-demo-replay"'), "#demo must include Replay button");
  assert.ok(demoHtml.includes('href="#scanner"'), "#demo must link to #scanner");
  assert.ok(
    demoHtml.includes('href="/go/solo?s=sg-home"'),
    "#demo must link to Polar Pro Solo ($29) via /go/solo?s=sg-home",
  );

  const trustMatch = html.match(/<section class="trust-block-b"[\s\S]*?<\/section>/);
  assert.ok(trustMatch, "index.html must include Option B trust block");
  const trustHtml = trustMatch[0];
  assert.ok(!trustHtml.includes("style="), "trust-block-b must contain zero inline style= attributes");
  assert.ok(trustHtml.includes("Maintained by"), "trust block must identify Oriancy maintainer");
  assert.ok(trustHtml.includes("MIT Open-Core"), "trust block must state MIT Open-Core");
  assert.ok(trustHtml.includes("0 Network Calls"), "trust block must state 0 Network Calls");
  assert.ok(trustHtml.includes("Polar.sh Merchant of Record"), "trust block must state Polar.sh MoR");
  assert.ok(trustHtml.includes("14-day refund"), "trust block must state 14-day refund");
  assert.ok(trustHtml.includes("550+"), "trust block must include verified 550+ Open VSX installs (566 on Open VSX API, 2026-12-13)");
  assert.ok(!trustHtml.includes("<img"), "Option B trust block must contain 0 personal photos");

  const sampleMatch = html.match(/<section id="sample-audit"[\s\S]*?<\/section>/);
  assert.ok(sampleMatch, "index.html must include #sample-audit 1-click Sample Audit Output");
  const sampleHtml = sampleMatch[0];
  assert.ok(!sampleHtml.includes("style="), "#sample-audit must contain zero inline style= attributes");
  assert.ok(sampleHtml.includes('id="sa-panel-sarif"'), "#sample-audit must include SARIF 2.1.0 panel");
  assert.ok(sampleHtml.includes('id="sa-panel-plan"'), "#sample-audit must include Executive Fix Plan panel");
  assert.ok(
    html.includes('href="/go/team?s=sg-home"'),
    "Team checkout must route via /go/team?s=sg-home (worker injects ?discount_code=FOUNDING)",
  );
  assert.doesNotMatch(
    html,
    /\/go\/quartet|DevSecOps Quartet|quartet-band/i,
    "index.html must not expose discontinued Quartet CTAs",
  );
});

test("StackGuard scanner-ui.js propagates validated ?discount_code=FOUNDING strictly to /go/* and Polar checkout links", () => {
  const code = fs.readFileSync(path.join(SITE_DIR, "scanner-ui.js"), "utf8");
  const fakeLinks = [
    {
      href: "https://buy.polar.sh/polar_cl_J6TytmtWdq3JO9G8bSFp3F1WDjXFwAsrcxGHB3FglYe",
      getAttribute(k) { return k === "href" ? this.href : null; },
      setAttribute(k, v) { if (k === "href") this.href = v; },
    },
    {
      href: "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF?utm_source=cursor",
      getAttribute(k) { return k === "href" ? this.href : null; },
      setAttribute(k, v) { if (k === "href") this.href = v; },
    },
    {
      href: "https://github.com/oriancy/stackguard",
      getAttribute(k) { return k === "href" ? this.href : null; },
      setAttribute(k, v) { if (k === "href") this.href = v; },
    },
    {
      href: "/go/solo",
      getAttribute(k) { return k === "href" ? this.href : null; },
      setAttribute(k, v) { if (k === "href") this.href = v; },
    },
    {
      href: "/go/team?utm_source=cursor",
      getAttribute(k) { return k === "href" ? this.href : null; },
      setAttribute(k, v) { if (k === "href") this.href = v; },
    },
  ];

  const sandbox = {
    URL,
    URLSearchParams,
    console,
    setTimeout,
    clearTimeout,
    location: { origin: "https://stackguard.oriancy.com", search: "?discount_code=FOUNDING" },
    document: {
      getElementById: () => null,
      querySelectorAll: (sel) =>
        sel === 'a[href^="/go/"], a[href*="polar.sh"]' || sel === 'a[href*="polar.sh"]' ? fakeLinks : [],
    },
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;

  vm.runInNewContext(code, sandbox, { filename: "scanner-ui.js" });

  assert.ok(sandbox.StackGuardConversion, "StackGuardConversion helpers must be exposed");
  assert.equal(sandbox.StackGuardConversion.getActiveDiscountCode("?discount_code=FOUNDING"), "FOUNDING");
  assert.equal(sandbox.StackGuardConversion.getActiveDiscountCode("?discount_code=BAD%20CODE"), "");
  assert.equal(sandbox.StackGuardConversion.getActiveDiscountCode("?discount_code=<script>"), "");

  assert.equal(
    fakeLinks[0].href,
    "https://buy.polar.sh/polar_cl_J6TytmtWdq3JO9G8bSFp3F1WDjXFwAsrcxGHB3FglYe?discount_code=FOUNDING",
  );
  assert.equal(
    fakeLinks[1].href,
    "https://buy.polar.sh/polar_cl_ZWxJuhHR2xyzovQIGU9TqwcuymtwDGlgdkMIv14TOuF?utm_source=cursor&discount_code=FOUNDING",
  );
  assert.equal(
    fakeLinks[2].href,
    "https://github.com/oriancy/stackguard",
    "Non-Polar links must never be rewritten",
  );
  assert.equal(
    fakeLinks[3].href,
    "/go/solo?discount_code=FOUNDING",
    "/go/* links must stay relative while gaining the discount code",
  );
  assert.equal(
    fakeLinks[4].href,
    "/go/team?utm_source=cursor&discount_code=FOUNDING",
    "/go/* links must keep existing params and stay relative",
  );
});

test("StackGuard site-worker /go/* propagates validated customer_email, UTMs, ?s=, and discount_code strictly to Polar", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const env = { ASSETS: { fetch: async () => new Response("ok") } };

  const teamResp = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/team?customer_email=CTO%2BSec%40Acme.IO&utm_source=checker_pdf&utm_campaign=audit&next=https://evil.example"),
    env,
  );
  assert.equal(teamResp.status, 302);
  assert.equal(teamResp.headers.get("Referrer-Policy"), "no-referrer");
  const teamLoc = new URL(teamResp.headers.get("Location"));
  assert.equal(teamLoc.hostname, "buy.polar.sh");
  assert.equal(teamLoc.searchParams.get("discount_code"), "FOUNDING");
  assert.equal(teamLoc.searchParams.get("customer_email"), "cto+sec@acme.io");
  assert.equal(teamLoc.searchParams.get("utm_source"), "checker_pdf");
  assert.equal(teamLoc.searchParams.get("utm_campaign"), "audit");
  assert.equal(teamLoc.searchParams.has("next"), false);

  const soloResp = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/solo?s=yt-sb01&discount_code=founding&customer_email=bad-email"),
    env,
  );
  const soloLoc = new URL(soloResp.headers.get("Location"));
  assert.equal(soloLoc.searchParams.get("utm_source"), "yt-sb01");
  assert.equal(soloLoc.searchParams.get("discount_code"), "FOUNDING");
  assert.equal(soloLoc.searchParams.has("customer_email"), false);

  const ghResp = await worker.fetch(
    new Request("https://stackguard.oriancy.com/go/github?customer_email=cto@acme.io&utm_source=leak"),
    env,
  );
  assert.equal(ghResp.headers.get("Location"), "https://github.com/oriancy/stackguard");

  const htmlEnv = {
    ASSETS: {
      fetch: async () =>
        new Response("<!doctype html><html><body><h1>Hi</h1></body></html>", {
          headers: { "content-type": "text/html; charset=utf-8" },
        }),
    },
  };
  const pageResp = await worker.fetch(new Request("https://stackguard.oriancy.com/"), htmlEnv);
  const pageHtml = await pageResp.text();
  assert.ok(
    pageHtml.includes("https://static.cloudflareinsights.com/beacon.min.js"),
    "HTML response must include explicit Cloudflare Web Analytics beacon for EU/UK parity",
  );
  assert.ok(
    pageHtml.includes("b9c413e460e449f4b9055a131f9f585e"),
    "HTML response must include oriancy.com RUM token",
  );
  assert.ok(
    (pageResp.headers.get("Content-Security-Policy") || "").includes("https://static.cloudflareinsights.com"),
    "CSP script-src must allow Cloudflare beacon",
  );

  const bench301 = await worker.fetch(new Request("https://stackguard.oriancy.com/benchmark.html"), env);
  assert.equal(bench301.status, 301);
  assert.equal(bench301.headers.get("Location"), "https://stackguard.oriancy.com/n8n-mcp-security-benchmark-2026.html");

  const foundingResp = await worker.fetch(new Request("https://stackguard.oriancy.com/go/founding"), env);
  assert.equal(foundingResp.status, 302);
  assert.ok(foundingResp.headers.get("Location").includes("discount_code=FOUNDING"));

  const agencyResp = await worker.fetch(new Request("https://stackguard.oriancy.com/go/agency"), env);
  assert.equal(agencyResp.status, 302);
  assert.ok(agencyResp.headers.get("Location").includes("utm_content=agency"));

  const sbResp = await worker.fetch(new Request("https://stackguard.oriancy.com/go/stackblueprint"), env);
  assert.equal(sbResp.status, 302);
  assert.equal(sbResp.headers.get("Location"), "https://stackblueprint.oriancy.com/#kits");

  const benchHtml = fs.readFileSync(path.join(SITE_DIR, "n8n-mcp-security-benchmark-2026.html"), "utf8");
  assert.ok(benchHtml.includes('"@type": "TechArticle"'), "Benchmark page must expose TechArticle JSON-LD");
});
