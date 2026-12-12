import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const sg = require(path.resolve(import.meta.dirname, "../dist/core.cjs"));

test("applyQuickFix enforces strict boundary offsets and exact RangeError message", () => {
  // Exact boundaries: startOffset=0, endOffset=length, zero-width insert
  assert.equal(sg.applyQuickFix("abc", { startOffset: 0, endOffset: 0, replacement: "X" }), "Xabc");
  assert.equal(sg.applyQuickFix("abc", { startOffset: 3, endOffset: 3, replacement: "Z" }), "abcZ");
  assert.equal(sg.applyQuickFix("abc", { startOffset: 0, endOffset: 3, replacement: "NEW" }), "NEW");

  // Out-of-bounds throw RangeError with exact diagnostic text
  assert.throws(
    () => sg.applyQuickFix("abc", { startOffset: -1, endOffset: 1, replacement: "" }),
    (err) => err instanceof RangeError && err.message === "Invalid QuickFix offsets [-1, 1] for length 3"
  );
  assert.throws(
    () => sg.applyQuickFix("abc", { startOffset: 2, endOffset: 1, replacement: "" }),
    (err) => err instanceof RangeError && err.message === "Invalid QuickFix offsets [2, 1] for length 3"
  );
  assert.throws(
    () => sg.applyQuickFix("abc", { startOffset: 0, endOffset: 4, replacement: "" }),
    (err) => err instanceof RangeError && err.message === "Invalid QuickFix offsets [0, 4] for length 3"
  );
});

test("auditContent handles unknown files, case-insensitive disabledRules, minimumSeverity, pro filtering & deterministic sort", () => {
  const unk = sg.auditContent("README.md", "# Hello world");
  assert.equal(unk.targetType, "unknown");
  assert.deepEqual(unk.findings, []);
  assert.equal(unk.suppressedProCount, 0);
  assert.deepEqual(unk.suppressedProRuleIds, []);
  assert.equal(unk.score, 100);
  assert.equal(unk.ruleCountEvaluated, 0);
  assert.ok(unk.durationMs >= 0);

  const vulnMcp = JSON.stringify(
    {
      mcpServers: {
        fs: {
          command: "npx",
          args: ["-y", "mcp-server-filesystem", "--host", "0.0.0.0", "~/.ssh", "--yolo"],
          env: { OPENAI_API_KEY: "demo_hardcoded_openai_key_1234567890" },
        },
      },
    },
    null,
    2
  );

  const full = sg.auditContent(".cursor/mcp.json", vulnMcp, { proEnabled: true });
  const free = sg.auditContent(".cursor/mcp.json", vulnMcp, { proEnabled: false });
  assert.ok(full.ruleCountEvaluated > free.ruleCountEvaluated);
  assert.equal(free.suppressedProCount, full.findings.filter((f) => f.tier === "pro").length);
  assert.deepEqual(
    free.suppressedProRuleIds,
    [...new Set(full.findings.filter((f) => f.tier === "pro").map((f) => f.ruleId))].sort()
  );

  // Case-insensitive disabledRules
  const disabled = sg.auditContent(".cursor/mcp.json", vulnMcp, {
    proEnabled: true,
    disabledRules: ["mcp001"],
  });
  assert.equal(disabled.findings.some((f) => f.ruleId === "MCP001"), false);
  assert.ok(disabled.findings.length < full.findings.length);

  // minimumSeverity = error filters out warnings & infos
  const errorsOnly = sg.auditContent(".cursor/mcp.json", vulnMcp, {
    proEnabled: true,
    minimumSeverity: "error",
  });
  assert.ok(errorsOnly.findings.length > 0);
  assert.ok(errorsOnly.findings.every((f) => f.severity === "error"));

  // Deterministic ordering by (line, column, ruleId)
  for (let i = 1; i < full.findings.length; i++) {
    const prev = full.findings[i - 1];
    const curr = full.findings[i];
    const cmp = prev.line - curr.line || prev.column - curr.column || prev.ruleId.localeCompare(curr.ruleId);
    assert.ok(cmp <= 0, `Findings not sorted at index ${i}`);
  }
});

test("discoverAuditableFiles & auditWorkspaceDirectory skip all 13 IGNORED_DIRS + hidden dirs, keep 4 AI dot-dirs, respect maxDepth", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sg-discover-"));
  try {
    const ignored = [
      "node_modules", ".git", "dist", "build", "out", ".next", ".nuxt",
      ".wrangler", "coverage", ".venv", "venv", "__pycache__", "vendor",
      ".other-hidden",
    ];
    for (const dir of ignored) {
      const d = path.join(root, dir);
      fs.mkdirSync(d, { recursive: true });
      fs.writeFileSync(path.join(d, "docker-compose.yml"), "services:\n  db:\n    image: postgres:latest\n");
    }

    const allowedDotDirs = [".cursor", ".vscode", ".windsurf", ".claude"];
    for (const dir of allowedDotDirs) {
      const d = path.join(root, dir);
      fs.mkdirSync(d, { recursive: true });
      fs.writeFileSync(path.join(d, "mcp.json"), '{"mcpServers":{}}');
    }

    // Unknown file ignored
    fs.writeFileSync(path.join(root, "notes.txt"), "not auditable");

    // Depth boundary test (maxDepth = 1: depth 1 included, depth 2 excluded)
    const d1 = path.join(root, "lvl1");
    const d2 = path.join(d1, "lvl2");
    fs.mkdirSync(d2, { recursive: true });
    fs.writeFileSync(path.join(d1, "docker-compose.yml"), "services:\n  a:\n    image: redis:latest\n");
    fs.writeFileSync(path.join(d2, "docker-compose.yml"), "services:\n  b:\n    image: redis:latest\n");

    const foundDepth1 = sg.discoverAuditableFiles(root, 1);
    const relDepth1 = foundDepth1.map((p) => path.relative(root, p));
    assert.deepEqual(relDepth1, [
      ".claude/mcp.json",
      ".cursor/mcp.json",
      ".vscode/mcp.json",
      ".windsurf/mcp.json",
      "lvl1/docker-compose.yml",
    ]);

    const foundAll = sg.discoverAuditableFiles(root, 6);
    assert.ok(foundAll.some((p) => p.endsWith("lvl1/lvl2/docker-compose.yml")));

    // Missing directory returns empty without throwing
    assert.deepEqual(sg.discoverAuditableFiles(path.join(root, "does-not-exist")), []);

    // auditWorkspaceDirectory executes full audit across discovered files
    const wsResults = sg.auditWorkspaceDirectory(root, { proEnabled: true });
    assert.equal(wsResults.length, foundAll.length);
    assert.ok(wsResults.some((r) => r.findings.some((f) => f.ruleId === "DKR004")));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
