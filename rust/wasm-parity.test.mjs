#!/usr/bin/env node
/**
 * Verifies StackGuard Rust WASM module (pkg-node) against the 74-rule TypeScript golden matrix
 * and benchmarks warm WASM vs TypeScript execution speed.
 */
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const ROOT = "/Users/hermes/StackGuard";
const wasm = require(path.join(ROOT, "rust/stackguard-wasm/pkg-node/stackguard.js"));
const tsCore = require(path.join(ROOT, "dist/core.cjs"));
const golden = JSON.parse(fs.readFileSync(path.join(ROOT, "rust/rules-matrix-golden.json"), "utf8"));

let pass = 0;
let fail = 0;
for (const c of golden) {
  const actual = JSON.parse(wasm.audit_content_json(c.filePath, c.content, true, undefined));
  delete actual.durationMs;
  if (JSON.stringify(actual) === JSON.stringify(c.expected)) {
    pass++;
  } else {
    fail++;
    console.error("WASM MISMATCH:", c.ruleId);
  }
}

// Warm benchmark: 5 rounds of all 74 rules (370 audits)
const tW0 = performance.now();
for (let r = 0; r < 5; r++) {
  for (const c of golden) wasm.audit_content_json(c.filePath, c.content, true, undefined);
}
const wasmMs = Number((performance.now() - tW0).toFixed(2));

const tT0 = performance.now();
for (let r = 0; r < 5; r++) {
  for (const c of golden) tsCore.auditContent(c.filePath, c.content, { proEnabled: true });
}
const tsMs = Number((performance.now() - tT0).toFixed(2));

const wasmBytes = fs.statSync(path.join(ROOT, "rust/stackguard-wasm/pkg-web/stackguard_bg.wasm")).size;
const summary = {
  parity: `${pass}/${golden.length}`,
  catalogRules: JSON.parse(wasm.rule_catalog_json()).length,
  version: wasm.version(),
  wasmSizeKb: Number((wasmBytes / 1024).toFixed(1)),
  warm370AuditsMs: { ts: tsMs, wasm: wasmMs },
};
console.log(JSON.stringify(summary, null, 2));
if (fail > 0) process.exit(1);
