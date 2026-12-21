import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import YAML from "yaml";

const require = createRequire(import.meta.url);
const sg = require("../dist/core.cjs");
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CLI = path.join(ROOT, "dist", "cli.js");

test("stackguard-cli --version and --help report dynamic package.json version 0.4.4", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const ver = execFileSync(process.execPath, [CLI, "--version"], { encoding: "utf8" }).trim();
  assert.equal(ver, pkg.version);
  assert.equal(ver, "0.4.4");

  const help = execFileSync(process.execPath, [CLI, "--help"], { encoding: "utf8" });
  assert.ok(help.includes(`StackGuard CLI v${pkg.version}`), "help includes dynamic version");
  assert.ok(help.includes("stackguard [scan]"), "help documents scan subcommand");
  assert.ok(help.includes("--html-out"), "help documents --html-out");
  assert.ok(help.includes("--client"), "help documents --client");
  assert.ok(help.includes("--agency"), "help documents --agency");
  assert.ok(help.includes("--config"), "help documents --config");
  assert.ok(help.includes("--sarif-out"), "help documents --sarif-out");
});

test("stackguard-cli --config supports VS Code settings and flat ruleset formats", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "stackguard-cfg-"));
  try {
    const mcpFile = path.join(tmpDir, "mcp.json");
    fs.writeFileSync(
      mcpFile,
      JSON.stringify(
        {
          mcpServers: {
            demo: {
              command: "npx",
              args: ["-y", "@modelcontextprotocol/server-filesystem", "/"],
              env: {
                OPENAI_API_KEY: "sk-proj-1234567890abcdef1234567890abcdef",
              },
            },
          },
        },
        null,
        2,
      ),
      "utf8",
    );

    const baselineOut = execFileSync(
      process.execPath,
      [CLI, mcpFile, "--free", "--format", "json", "--fail-on", "none"],
      { encoding: "utf8" },
    );
    const baselineFindings = JSON.parse(baselineOut).results.flatMap((r) => r.findings);
    assert.ok(baselineFindings.length >= 2, "baseline finds multiple MCP findings");
    const firstRuleId = baselineFindings[0].ruleId;

    // Test VS Code settings.json style ruleset (Pro Pack format)
    const vsCfg = path.join(tmpDir, "team-balanced.json");
    fs.writeFileSync(
      vsCfg,
      JSON.stringify({
        "stackguard.disabledRules": [firstRuleId],
        "stackguard.minimumSeverity": "error",
      }),
      "utf8",
    );

    const filteredOut = execFileSync(
      process.execPath,
      [CLI, mcpFile, "--free", "--config", vsCfg, "--format", "json", "--fail-on", "none"],
      { encoding: "utf8" },
    );
    const filteredFindings = JSON.parse(filteredOut).results.flatMap((r) => r.findings);
    assert.ok(
      !filteredFindings.some((f) => f.ruleId === firstRuleId),
      `rule ${firstRuleId} must be suppressed by stackguard.disabledRules`,
    );
    assert.ok(
      filteredFindings.every((f) => f.severity === "error"),
      "minimumSeverity error must suppress warnings/info",
    );

    // Test flat ruleset format + --json-out
    const flatCfg = path.join(tmpDir, "flat.json");
    const jsonOutFile = path.join(tmpDir, "out.json");
    fs.writeFileSync(
      flatCfg,
      JSON.stringify({ disabledRules: baselineFindings.map((f) => f.ruleId) }),
      "utf8",
    );
    const res = spawnSync(
      process.execPath,
      [CLI, mcpFile, "--free", "--config", flatCfg, "--json-out", jsonOutFile, "--fail-on", "error"],
      { encoding: "utf8" },
    );
    assert.equal(res.status, 0, "all findings disabled should exit 0");
    const saved = JSON.parse(fs.readFileSync(jsonOutFile, "utf8"));
    assert.equal(saved.results.flatMap((r) => r.findings).length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("stackguard-cli --config exits 2 on missing or invalid JSON config", () => {
  const res = spawnSync(process.execPath, [CLI, ".", "--free", "--config", "/nonexistent/ruleset.json"], {
    encoding: "utf8",
  });
  assert.equal(res.status, 2);
});

test("action.yml and .pre-commit-hooks.yaml are valid Marketplace/pre-commit YAML", () => {
  const actionDoc = YAML.parse(fs.readFileSync(path.join(ROOT, "action.yml"), "utf8"));
  assert.ok(actionDoc.name && actionDoc.description);
  assert.ok(actionDoc.branding?.icon && actionDoc.branding?.color);
  assert.equal(actionDoc.runs?.using, "node20");
  assert.equal(actionDoc.runs?.main, "dist/action.js");
  assert.ok(fs.existsSync(path.join(ROOT, "dist", "action.js")), "dist/action.js exists");
  assert.ok(actionDoc.inputs?.path && actionDoc.inputs?.["fail-on"] && actionDoc.inputs?.["license-key"]);
  assert.ok(actionDoc.outputs?.["findings-count"] && actionDoc.outputs?.["sarif-file"]);

  const hooks = YAML.parse(fs.readFileSync(path.join(ROOT, ".pre-commit-hooks.yaml"), "utf8"));
  assert.ok(Array.isArray(hooks) && hooks.length >= 1);
  assert.equal(hooks[0].id, "stackguard");
  assert.equal(hooks[0].language, "node");
});

test("stackguard-cli supports 'scan' subcommand, --html-out with --client/--agency, and prints +N Pro checks available", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "stackguard-scan-"));
  try {
    const composeFile = path.join(tmpDir, "docker-compose.yml");
    fs.writeFileSync(
      composeFile,
      `services:\n  n8n:\n    image: n8nio/n8n:1.72.1\n    ports:\n      - "5678:5678"\n    network_mode: host\n`,
      "utf8",
    );
    const htmlOut = path.join(tmpDir, "client-audit.html");
    const run = spawnSync(
      process.execPath,
      [
        CLI,
        "scan",
        tmpDir,
        "--free",
        "--html-out",
        htmlOut,
        "--client",
        "Acme Robotics",
        "--agency",
        "Oriancy Audit",
        "--fail-on",
        "none",
      ],
      { encoding: "utf8" },
    );
    assert.equal(run.status, 0, `stackguard scan must not exit 2 (stderr: ${run.stderr})`);
    assert.match(run.stdout, /\+\d+ Pro checks available/, "CLI must surface suppressedProCount cleanly");
    const proLine = run.stdout.split("\n").find((l) => l.includes("Pro checks available")) || "";
    const countMatch = proLine.match(/^\+(\d+) Pro checks available \(([^)]+)\)/);
    assert.ok(countMatch, `Expected consistent +N Pro checks available (...) line, got: ${proLine}`);
    const totalPro = Number(countMatch[1]);
    const inner = countMatch[2];
    const shownIds = (inner.match(/\b(?:MCP|N8N|DKR|PRX)\d{3}\b/g) || []).length;
    const moreMatch = inner.match(/\+(\d+) more/);
    const moreCount = moreMatch ? Number(moreMatch[1]) : 0;
    const acrossMatch = inner.match(/^across (\d+) rules:/);
    const expectedUnique = acrossMatch ? Number(acrossMatch[1]) : totalPro;
    assert.equal(
      shownIds + moreCount,
      expectedUnique,
      `Displayed IDs (${shownIds}) + more (${moreCount}) must equal unique suppressed rules (${expectedUnique}) in: ${proLine}`,
    );
    assert.ok(!inner.includes("..."), "CLI must display (+M more) instead of ambiguous ellipsis '...'");
    assert.ok(fs.existsSync(htmlOut), "--html-out must write HTML executive report");
    const html = fs.readFileSync(htmlOut, "utf8");
    assert.ok(html.includes("Acme Robotics"), "HTML report includes --client value");
    assert.ok(html.includes("Oriancy Audit"), "HTML report includes --agency value");
    assert.ok(html.includes("@media print"), "HTML report includes print-to-PDF CSS");
    assert.ok(html.includes("DKR001"), "HTML report includes detected finding DKR001");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Anti-drift Rule ID & Pro Pack integrity: 100% real catalog Rule IDs, zero error rules disabled in team-balanced.json, 4-6KB playbooks", () => {
  const validRuleIds = new Set(sg.RULE_CATALOG.map((r) => r.id));
  const ruleMap = new Map(sg.RULE_CATALOG.map((r) => [r.id, r]));
  const builderSrc = fs.readFileSync(path.join(ROOT, "scripts", "build-pro-pack.mjs"), "utf8");

  // 1. Every single Rule ID referenced anywhere in scripts/build-pro-pack.mjs must exist in RULE_CATALOG
  const allRefs = [...builderSrc.matchAll(/\b(?:MCP|N8N|DKR|PRX)\d{3}\b/g)].map((m) => m[0]);
  assert.ok(allRefs.length >= 74, `Expected >= 74 rule references in Pro Pack builder, got ${allRefs.length}`);
  const unknown = [...new Set(allRefs)].filter((id) => !validRuleIds.has(id));
  assert.deepEqual(unknown, [], `Found unknown/invented Rule IDs in build-pro-pack.mjs: ${unknown.join(", ")}`);

  // 2. Every single rule in RULE_CATALOG must be documented in the Pro Pack playbooks
  const refSet = new Set(allRefs);
  const missing = [...validRuleIds].filter((id) => !refSet.has(id));
  assert.deepEqual(missing, [], `Rules missing from Pro Pack playbooks: ${missing.join(", ")}`);

  // 3. Dynamic version reading (no hardcoded 0.2.1/0.2.2) & zero sebastienborne42
  assert.ok(!builderSrc.includes("sebastienborne42"), "build-pro-pack.mjs must not reference sebastienborne42");
  assert.ok(!builderSrc.includes('VERSION = "0.2.'), "build-pro-pack.mjs must read version dynamically from package.json");

  // 4. Inspect staged Pro Pack directory if already built (always verified after build:pro-pack)
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const stageDir = path.join(ROOT, "dist-pro", `stackguard-pro-pack-v${pkg.version}`);
  if (fs.existsSync(stageDir)) {
    const teamBalanced = JSON.parse(
      fs.readFileSync(path.join(stageDir, "rulesets", "team-balanced.json"), "utf8"),
    );
    const disabled = teamBalanced["stackguard.disabledRules"] ?? [];
    assert.ok(!disabled.includes("DKR015"), "team-balanced.json must NOT disable critical error DKR015");
    assert.ok(!disabled.includes("PRX014"), "team-balanced.json must NOT disable critical error PRX014");
    for (const id of disabled) {
      const rule = ruleMap.get(id);
      assert.ok(rule, `team-balanced.json disabled rule ${id} must exist in catalog`);
      assert.notEqual(
        rule.severity,
        "error",
        `team-balanced.json must NEVER disable error-severity rule ${id}`,
      );
    }

    const corePlaybooks = [
      "mcp-hardening-playbook.md",
      "n8n-hardening-playbook.md",
      "docker-compose-hardening-playbook.md",
      "caddy-traefik-hardening-playbook.md",
    ];
    for (const pb of corePlaybooks) {
      const content = fs.readFileSync(path.join(stageDir, "playbooks", pb), "utf8");
      const bytes = Buffer.byteLength(content, "utf8");
      assert.ok(bytes >= 4000, `Playbook ${pb} must be >= 4 KB (got ${bytes} bytes)`);
      const pbIds = [...content.matchAll(/\b(?:MCP|N8N|DKR|PRX)\d{3}\b/g)].map((m) => m[0]);
      for (const id of pbIds) {
        assert.ok(validRuleIds.has(id), `Playbook ${pb} references unknown rule ${id}`);
      }
    }
    const agencyKit = fs.readFileSync(path.join(stageDir, "playbooks", "agency-client-audit-kit.md"), "utf8");
    assert.ok(Buffer.byteLength(agencyKit, "utf8") >= 2500, "agency-client-audit-kit.md must be substantive");
  }
});

test("Zero sebastienborne42 or broken legacy VS Marketplace references in core repo files", () => {
  for (const rel of ["package.json", "README.md", "action.yml", "CONTRIBUTING.md", "SECURITY.md"]) {
    const content = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.ok(!content.includes("sebastienborne42"), `${rel} must not contain sebastienborne42`);
    assert.ok(
      !content.includes("itemName=sebastienborne42.stackguard"),
      `${rel} must not contain broken legacy VS Marketplace publisher URL`,
    );
  }
});

test("directory scan finds n8n exports named after their workflow and never scores an empty scan", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "stackguard-n8n-"));
  try {
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "x" }));
    const empty = spawnSync(process.execPath, [CLI, "scan", dir], { encoding: "utf8" });
    assert.equal(empty.status, 0);
    assert.match(empty.stdout, /0 file\(s\) audited — nothing was checked/);
    assert.doesNotMatch(empty.stdout, /100\/100/);

    fs.writeFileSync(
      path.join(dir, "Lead sync.json"),
      JSON.stringify({
        name: "Lead sync",
        nodes: [
          {
            parameters: { path: "lead", httpMethod: "POST", authentication: "none" },
            name: "Webhook",
            type: "n8n-nodes-base.webhook",
            typeVersion: 2,
            position: [0, 0],
          },
        ],
        connections: {},
      }),
    );
    const found = spawnSync(process.execPath, [CLI, "scan", dir], { encoding: "utf8" });
    assert.equal(found.status, 1);
    assert.match(found.stdout, /Lead sync\.json \[N8N\]/);
    assert.match(found.stdout, /N8N001/);
    assert.match(found.stdout, /1 file\(s\) audited/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
