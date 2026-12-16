import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("glama.json conforms to https://glama.ai/mcp/schemas/server.json", () => {
  const glamaPath = path.join(ROOT, "glama.json");
  assert.ok(fs.existsSync(glamaPath), "glama.json must exist at repository root");

  const doc = JSON.parse(fs.readFileSync(glamaPath, "utf8"));
  assert.equal(typeof doc, "object");
  assert.ok(doc !== null && !Array.isArray(doc), "glama.json must be a JSON object");
  assert.equal(doc.$schema, "https://glama.ai/mcp/schemas/server.json");

  assert.ok(Array.isArray(doc.maintainers), "maintainers must be an array");
  assert.ok(doc.maintainers.length >= 1, "maintainers must not be empty");
  assert.equal(new Set(doc.maintainers).size, doc.maintainers.length, "maintainers must be unique");

  const githubUserRe = /^[a-z\d](?:[a-z\d]|-(?=[a-z\d])){0,38}$/i;
  for (const m of doc.maintainers) {
    assert.equal(typeof m, "string", "each maintainer must be a string");
    assert.match(m, githubUserRe, `invalid GitHub username in maintainers: ${m}`);
  }

  assert.ok(doc.maintainers.includes("oriancy"), "maintainers must include oriancy");
  assert.ok(
    doc.maintainers.includes("sebastienborne42"),
    "maintainers must include sebastienborne42",
  );
});

test("Dockerfile is multi-stage Rust->scratch, non-root, compiles native binary, and sets --mcp ENTRYPOINT", () => {
  const dockerfilePath = path.join(ROOT, "Dockerfile");
  assert.ok(fs.existsSync(dockerfilePath), "Dockerfile must exist at repository root");

  const raw = fs.readFileSync(dockerfilePath, "utf8");
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));

  const fromLines = lines.filter((l) => /^FROM\s+/i.test(l));
  assert.ok(fromLines.length >= 2, "Dockerfile must be multi-stage (>= 2 FROM instructions)");
  assert.match(fromLines[0], /^FROM\s+rust:1-alpine(?:\s+AS\s+\w+)?$/i, `Unexpected builder image: ${fromLines[0]}`);
  assert.match(
    fromLines[fromLines.length - 1],
    /^FROM\s+scratch(?:\s+AS\s+\w+)?$/i,
    `Unexpected runtime image: ${fromLines[fromLines.length - 1]}`,
  );

  assert.ok(
    lines.some((l) => /^RUN\s+cargo\s+build\s+--release\s+--locked$/i.test(l)),
    "Builder stage must compile locked release binary via cargo build --release --locked",
  );

  const lastFromIdx = lines.map((l) => /^FROM\s+/i.test(l)).lastIndexOf(true);
  const runtimeLines = lines.slice(lastFromIdx + 1);

  assert.ok(
    !runtimeLines.some((l) => /node_modules/i.test(l)),
    "Runtime stage must not copy or install node_modules",
  );

  const userIdx = runtimeLines.findIndex((l) => /^USER\s+/i.test(l));
  assert.ok(userIdx !== -1, "Runtime stage must set a non-root USER");
  const userValue = runtimeLines[userIdx].replace(/^USER\s+/i, "").trim();
  assert.notEqual(userValue.toLowerCase(), "root", "Runtime USER must not be root");
  assert.notEqual(userValue, "0", "Runtime USER must not be UID 0");
  assert.ok(!userValue.startsWith("0:"), "Runtime USER must not run as UID 0");

  const entrypointIdx = runtimeLines.findIndex((l) => /^ENTRYPOINT\s+/i.test(l));
  assert.ok(entrypointIdx !== -1, "Runtime stage must declare ENTRYPOINT");
  assert.ok(userIdx < entrypointIdx, "Non-root USER must be declared before ENTRYPOINT");
  assert.equal(
    runtimeLines[entrypointIdx],
    'ENTRYPOINT ["/stackguard", "--mcp"]',
    "ENTRYPOINT must run /stackguard --mcp in exec form",
  );

  assert.ok(raw.includes("DO_NOT_TRACK=1"), "Runtime stage must enforce zero-telemetry DO_NOT_TRACK=1");
});

test(".dockerignore enforces a tight default-deny build context", () => {
  const ignorePath = path.join(ROOT, ".dockerignore");
  assert.ok(fs.existsSync(ignorePath), ".dockerignore must exist at repository root");

  const lines = fs
    .readFileSync(ignorePath, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));

  assert.equal(lines[0], "*", ".dockerignore must start with default-deny '*'");
  for (const required of [
    "!rust/stackguard-rs/Cargo.toml",
    "!rust/stackguard-rs/Cargo.lock",
    "!rust/stackguard-rs/src/",
    "!rust/stackguard-rs/src/**",
  ]) {
    assert.ok(lines.includes(required), `.dockerignore must allowlist ${required}`);
  }
});
