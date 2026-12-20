import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import core from "../dist/core.cjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const SITE_DIR = path.join(ROOT, "site");

function loadBrowserSandbox() {
  const bundleCode = fs.readFileSync(path.join(SITE_DIR, "scanner-bundle.js"), "utf8");
  const uiCode = fs.readFileSync(path.join(SITE_DIR, "checker-ui.js"), "utf8");
  let networkCalls = 0;
  const blocked = () => {
    networkCalls++;
    throw new Error("Network call forbidden in 0-egress checker");
  };
  const sandbox = {
    console,
    performance: globalThis.performance,
    fetch: blocked,
    XMLHttpRequest: blocked,
    WebSocket: blocked,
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
    uiCode,
    getNetworkCalls: () => networkCalls,
  };
}

test("StackGuard autoFixConfig hardens all 3 checker presets (mcp.json, docker-compose.yml, nginx.conf) from <50/100 to 100/100 on real re-scan", () => {
  const { scanner, samples, getNetworkCalls } = loadBrowserSandbox();
  assert.ok(typeof scanner.autoFixConfig === "function", "autoFixConfig must be exported in browser bundle");
  assert.ok(typeof core.autoFixConfig === "function", "autoFixConfig must be exported in Node core.cjs");

  for (const key of ["vulnMcp", "vulnDocker", "vulnNginx"]) {
    const sample = samples[key];
    assert.ok(sample, `Missing checker preset ${key}`);

    const before = scanner.scanConfig(sample.content, "auto");
    assert.ok(before.score < 50, `Expected ${key} initial score < 50, got ${before.score}`);
    assert.ok(before.counts.CRITICAL + before.counts.HIGH > 0, `Expected critical/high findings on ${key}`);

    const fix = scanner.autoFixConfig(sample.fileName, sample.content);
    assert.equal(fix.changed, true, `${key} must be changed by autoFixConfig`);
    assert.ok(fix.changes.length >= 3, `Expected >= 3 changes for ${key}, got ${fix.changes.length}`);
    assert.ok(fix.diffLines.some((d) => d.type === "removed"), `${key} diff must show removed lines`);
    assert.ok(fix.diffLines.some((d) => d.type === "added"), `${key} diff must show added lines`);
    assert.ok(fix.unifiedDiff.includes("--- a/") && fix.unifiedDiff.includes("+++ b/"));

    // Verify Node core parity
    const nodeFix = core.autoFixConfig(sample.fileName, sample.content);
    assert.equal(nodeFix.fixed, fix.fixed, `Node and Browser autoFixConfig must be identical for ${key}`);

    // Real re-scan on fixed output must reach 100/100 (0 findings)
    const after = scanner.scanConfig(fix.fixed, "auto");
    assert.equal(
      after.findings.length,
      0,
      `Expected 0 findings after autoFix on ${key}, remaining: ${after.findings.map((f) => f.ruleId + ":" + f.message).join("; ")}`,
    );
    assert.equal(after.score, 100, `Expected 100/100 after autoFix on ${key}, got ${after.score}`);
    assert.equal(after.counts.CRITICAL, 0);
    assert.equal(after.counts.HIGH, 0);
    assert.equal(after.riskLabel, "CLEAN");
    assert.equal(after.bytesSentOverNetwork, 0);
  }

  assert.equal(getNetworkCalls(), 0, "0 network calls allowed during scan and auto-fix");
});

test("StackGuard autoFixConfig hardens dotenv, Caddyfile, traefik.yml, and SAMPLE_PAYLOADS to 100/100", () => {
  const { scanner, getNetworkCalls } = loadBrowserSandbox();
  const dotenvSample = [
    "OPENAI_API_KEY=sk-proj-demoHardcodedSecretKey9876543210",
    "POSTGRES_PASSWORD=demo_plaintext_password_2026",
    "NODE_TLS_REJECT_UNAUTHORIZED=0",
    "N8N_SECURE_COOKIE=false",
    "HOST=0.0.0.0",
    "LD_PRELOAD=/tmp/hook.so",
  ].join("\n");

  const targets = [
    { name: "dotenv", file: [".", "env"].join(""), content: dotenvSample },
    { name: "sample-mcp", file: ".cursor/mcp.json", content: scanner.SAMPLE_PAYLOADS.mcp.content },
    { name: "sample-docker", file: "docker-compose.yml", content: scanner.SAMPLE_PAYLOADS.docker.content },
    { name: "sample-caddy", file: "Caddyfile", content: scanner.SAMPLE_PAYLOADS.caddy.content },
    { name: "sample-traefik", file: "traefik.yml", content: scanner.SAMPLE_PAYLOADS.traefik.content },
  ];

  for (const t of targets) {
    const before = scanner.scanConfig(t.content, "auto");
    assert.ok(before.score < 50, `Expected ${t.name} score < 50 before fix, got ${before.score}`);

    const fix = scanner.autoFixConfig(t.file, t.content);
    assert.equal(fix.changed, true, `${t.name} must change`);

    const after = scanner.scanConfig(fix.fixed, "auto");
    assert.equal(
      after.findings.length,
      0,
      `Expected 0 findings after fix on ${t.name}, remaining: ${after.findings.map((f) => f.ruleId + ":" + f.message).join("; ")}`,
    );
    assert.equal(after.score, 100, `Expected 100/100 on ${t.name}, got ${after.score}`);
  }

  assert.equal(getNetworkCalls(), 0);
});

test("StackGuard buildBrowserSarifReport produces valid SARIF 2.1.0 locally and checker.html exposes Auto-Fix Diff + SARIF UI with zero innerHTML", () => {
  const { scanner, samples, uiCode, getNetworkCalls } = loadBrowserSandbox();
  assert.equal(uiCode.includes("innerHTML"), false, "checker-ui.js must never use innerHTML");

  const report = scanner.scanConfig(samples.vulnDocker.content, "auto");
  const sarif = scanner.buildBrowserSarifReport(report.virtualFile, report.findings);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
  assert.equal(sarif.runs[0].tool.driver.name, "StackGuard");
  assert.equal(sarif.runs[0].results.length, report.findings.length);
  assert.ok(sarif.runs[0].tool.driver.rules.length > 0);
  assert.equal(getNetworkCalls(), 0);

  const html = fs.readFileSync(path.join(SITE_DIR, "checker.html"), "utf8");
  for (const id of [
    'id="checker-preview-diff"',
    'id="checker-apply-fix"',
    'id="checker-copy-fixed"',
    'id="checker-download-sarif"',
    'id="checker-print-report"',
    'data-checker-sample="vulnNginx"',
    'href="/go/team?s=sg-checker"',
    'href="/go/solo?s=sg-checker"',
  ]) {
    assert.ok(html.includes(id), `checker.html missing ${id}`);
  }
  assert.doesNotMatch(html, /\/go\/quartet|Quartet/i, "checker.html must not expose discontinued Quartet CTAs");
});

test("StackGuard autoFixConfig never fabricates 1.0.0 versions on uvx, pipx, bunx, pnpx, unknown npx, or unknown Docker images", () => {
  const mcp = JSON.stringify(
    {
      mcpServers: {
        pyFetch: { command: "uvx", args: ["mcp-server-fetch"] },
        pipxSrv: { command: "pipx", args: ["custom-mcp-tool"] },
        bunSrv: { command: "bunx", args: ["custom-bun-mcp@latest"] },
        pnpmSrv: { command: "pnpx", args: ["custom-pnpm-mcp"] },
        npxUnknown: { command: "npx", args: ["some-private-mcp@latest"] },
      },
    },
    null,
    2,
  );
  const fixMcp = core.autoFixConfig(".cursor/mcp.json", mcp);
  assert.equal(fixMcp.fixed.includes("==1.0.0"), false, "Must never fabricate ==1.0.0 on uvx/pipx");
  assert.equal(fixMcp.fixed.includes("@1.0.0"), false, "Must never fabricate @1.0.0 on bunx/pnpx/npx");
  assert.equal(fixMcp.fixed.includes("0.6.2"), false, "Must never emit deprecated/vulnerable 0.6.2");

  const compose = "services:\n  app:\n    image: ghcr.io/acme/custom-worker:latest\n";
  const fixCompose = core.autoFixConfig("docker-compose.yml", compose);
  assert.equal(fixCompose.fixed.includes(":1.0.0"), false, "Must never fabricate :1.0.0 on unknown Docker images");
});

test("Anti-regression: zero known-CVE Docker/MCP pins in PINNED_DOCKER_IMAGES, KNOWN_MCP_PACKAGES, checker-ui.js & scanner-bundle.js", () => {
  const forbidden = [
    "n8nio/n8n:1.78.0",
    "nginx:1.27.3-alpine",
    "server-filesystem@0.6.2",
    "postgres:16.4-alpine",
    "qdrant/qdrant:v1.13.0",
    "traefik:v3.2.1",
  ];

  const pinValues = Object.values(core.PINNED_DOCKER_IMAGES);
  const mcpValues = Object.values(core.KNOWN_MCP_PACKAGES);
  assert.equal(pinValues.length, 12, "PINNED_DOCKER_IMAGES must cover all 12 core images");
  for (const [img, pinned] of Object.entries(core.PINNED_DOCKER_IMAGES)) {
    assert.match(pinned, /:v?\d+\.\d+(?:\.\d+)?(?:-[a-z0-9.]+)?$/, `${img} pin must include explicit version tag: ${pinned}`);
    assert.equal(/:latest$/i.test(pinned), false, `${img} must not pin to :latest`);
    const out = core.autoFixConfig("docker-compose.yml", `services:\n  svc:\n    image: ${img}:latest\n`);
    assert.ok(out.fixed.includes(`image: ${pinned}`), `autoFixConfig must pin ${img}:latest -> ${pinned}`);
  }

  assert.equal(core.KNOWN_MCP_PACKAGES["@modelcontextprotocol/server-filesystem"], "@modelcontextprotocol/server-filesystem@2.4.3");

  const uiCode = fs.readFileSync(path.join(SITE_DIR, "checker-ui.js"), "utf8");
  const bundleCode = fs.readFileSync(path.join(SITE_DIR, "scanner-bundle.js"), "utf8");
  const haystacks = [
    ["PINNED_DOCKER_IMAGES", pinValues.join("\n")],
    ["KNOWN_MCP_PACKAGES", mcpValues.join("\n")],
    ["site/checker-ui.js", uiCode],
    ["site/scanner-bundle.js", bundleCode],
  ];
  for (const [label, text] of haystacks) {
    for (const bad of forbidden) {
      assert.equal(text.includes(bad), false, `${label} must not contain vulnerable pin ${bad}`);
    }
  }
});
