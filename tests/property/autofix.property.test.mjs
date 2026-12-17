import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { createRequire } from "node:module";
import * as fc from "fast-check";

const require = createRequire(import.meta.url);
const sg = require(path.resolve(import.meta.dirname, "../../dist/core.cjs"));

const BANNED_PINS = [
  "n8nio/n8n:1.78.0",
  "nginx:1.27.3-alpine",
  "server-filesystem@0.6.2",
  "server-filesystem@0.6.3",
  "@modelcontextprotocol/server-fetch@",
];

const TARGET_FILES = [
  ".cursor/mcp.json",
  "docker-compose.yml",
  "workflow.n8n.json",
  "nginx.conf",
  "Caddyfile",
  "traefik.yml",
  ".env",
];

test("Regression (found by fast-check): malformed YAML in traefik.yml & docker-compose.yml never throws in autoFixConfig", () => {
  for (const [file, badYaml] of [
    ["traefik.yml", "{"],
    ["docker-compose.yml", "services:\n  db: {"],
    ["traefik.yml", "api:\n  insecure: [unclosed"],
  ]) {
    assert.doesNotThrow(() => {
      const fix = sg.autoFixConfig(file, badYaml);
      assert.equal(fix.changed, false);
      assert.equal(fix.fixed, badYaml);
    }, `autoFixConfig crashed on ${file}`);
  }
});

test("Property 1 (Crash-Freedom): auditContent & autoFixConfig NEVER throw on arbitrary fuzzed strings across all 7 target formats", () => {
  fc.assert(
    fc.property(
      fc.constantFrom(...TARGET_FILES),
      fc.string({ minLength: 0, maxLength: 600 }),
      (filename, content) => {
        const res = sg.auditContent(filename, content, { proEnabled: true });
        assert.ok(Number.isFinite(res.score), `non-finite score on ${filename}`);
        assert.ok(res.score >= 0 && res.score <= 100, `score out of bounds: ${res.score}`);
        assert.ok(Array.isArray(res.findings), "findings must be array");

        const fix = sg.autoFixConfig(filename, content);
        assert.equal(typeof fix.fixed, "string");
        assert.equal(typeof fix.changed, "boolean");

        const sarif = sg.buildSarifReport([res]);
        assert.equal(sarif.version, "2.1.0");
        assert.equal(sarif.runs.length, 1);
      }
    ),
    { numRuns: 200 }
  );
});

const vulnerableMcpArb = fc.record({
  serverName: fc.stringMatching(/^[a-z][a-z0-9_-]{1,12}$/),
  pkg: fc.constantFrom(
    "mcp-server-filesystem",
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-memory",
    "custom-unknown-mcp-pkg"
  ),
  hostExposed: fc.boolean(),
  sshPath: fc.boolean(),
  hardcodedSecret: fc.boolean(),
  bypassFlag: fc.boolean(),
});

test("Property 2 (MCP AutoFix Monotonicity + Idempotence + Valid JSON + Zero CVE/Fabricated Pins)", () => {
  fc.assert(
    fc.property(vulnerableMcpArb, (cfg) => {
      const args = ["-y", cfg.pkg];
      if (cfg.hostExposed) args.push("--host", "0.0.0.0");
      if (cfg.sshPath) args.push("~/.ssh");
      if (cfg.bypassFlag) args.push("--yolo");

      const env = cfg.hardcodedSecret
        ? { OPENAI_API_KEY: "demo_hardcoded_openai_key_998877665544332211" }
        : {};

      const raw = JSON.stringify(
        { mcpServers: { [cfg.serverName]: { command: "npx", args, env } } },
        null,
        2
      );

      const before = sg.auditContent(".cursor/mcp.json", raw, { proEnabled: true });
      const pass1 = sg.autoFixConfig(".cursor/mcp.json", raw);
      const after1 = sg.auditContent(".cursor/mcp.json", pass1.fixed, { proEnabled: true });

      // 1. Valid JSON preserved
      assert.doesNotThrow(() => JSON.parse(pass1.fixed), "autoFixConfig broke JSON validity");

      // 2. Monotonicity: fixing NEVER degrades security score
      assert.ok(
        after1.score >= before.score,
        `Score regressed after autoFix: ${before.score} -> ${after1.score}\nRAW:\n${raw}\nFIXED:\n${pass1.fixed}`
      );

      // 3. Idempotence: applying autoFix a second time produces identical output
      const pass2 = sg.autoFixConfig(".cursor/mcp.json", pass1.fixed);
      assert.equal(
        pass2.fixed,
        pass1.fixed,
        `autoFixConfig NOT idempotent on MCP!\nPASS1:\n${pass1.fixed}\nPASS2:\n${pass2.fixed}`
      );

      // 4. Never fabricates @1.0.0 or known-CVE pins
      assert.equal(pass1.fixed.includes("@1.0.0"), false, `Fabricated @1.0.0 in:\n${pass1.fixed}`);
      for (const banned of BANNED_PINS) {
        assert.equal(pass1.fixed.includes(banned), false, `Banned CVE pin ${banned} found`);
      }
    }),
    { numRuns: 150 }
  );
});

const vulnerableDockerArb = fc.record({
  svcName: fc.stringMatching(/^[a-z][a-z0-9_]{1,10}$/),
  image: fc.constantFrom(
    "postgres:latest",
    "redis:latest",
    "n8nio/n8n:latest",
    "nginx:latest",
    "custom/unknown-app:latest"
  ),
  privileged: fc.boolean(),
  exposePort: fc.boolean(),
  dockerSock: fc.boolean(),
  plaintextPass: fc.boolean(),
});

test("Property 3 (Docker Compose AutoFix Monotonicity + Idempotence + Zero CVE Pins)", () => {
  fc.assert(
    fc.property(vulnerableDockerArb, (cfg) => {
      const lines = ["services:", `  ${cfg.svcName}:`, `    image: ${cfg.image}`];
      if (cfg.privileged) lines.push("    privileged: true");
      if (cfg.exposePort) {
        lines.push("    ports:", '      - "0.0.0.0:5432:5432"');
      }
      if (cfg.dockerSock) {
        lines.push("    volumes:", "      - /var/run/docker.sock:/var/run/docker.sock");
      }
      if (cfg.plaintextPass) {
        lines.push("    environment:", "      POSTGRES_PASSWORD: super_secret_plaintext_password_2026");
      }
      const raw = lines.join("\n") + "\n";

      const before = sg.auditContent("docker-compose.yml", raw, { proEnabled: true });
      const pass1 = sg.autoFixConfig("docker-compose.yml", raw);
      const after1 = sg.auditContent("docker-compose.yml", pass1.fixed, { proEnabled: true });

      assert.ok(
        after1.score >= before.score,
        `Docker score regressed: ${before.score} -> ${after1.score}\nRAW:\n${raw}\nFIXED:\n${pass1.fixed}`
      );

      const pass2 = sg.autoFixConfig("docker-compose.yml", pass1.fixed);
      assert.equal(
        pass2.fixed,
        pass1.fixed,
        `autoFixConfig NOT idempotent on Docker!\nPASS1:\n${pass1.fixed}\nPASS2:\n${pass2.fixed}`
      );

      for (const banned of BANNED_PINS) {
        assert.equal(pass1.fixed.includes(banned), false, `Banned CVE pin ${banned} found`);
      }
    }),
    { numRuns: 150 }
  );
});
