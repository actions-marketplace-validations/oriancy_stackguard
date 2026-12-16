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
    doc.maintainers.includes("sebastienborne42400"),
    "maintainers must include sebastienborne42400",
  );
});

test("Dockerfile is multi-stage node:22-alpine, non-root, builds dist/cli.js, and sets --mcp ENTRYPOINT", () => {
  const dockerfilePath = path.join(ROOT, "Dockerfile");
  assert.ok(fs.existsSync(dockerfilePath), "Dockerfile must exist at repository root");

  const raw = fs.readFileSync(dockerfilePath, "utf8");
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));

  const fromLines = lines.filter((l) => /^FROM\s+/i.test(l));
  assert.ok(fromLines.length >= 2, "Dockerfile must be multi-stage (>= 2 FROM instructions)");
  for (const f of fromLines) {
    assert.match(f, /^FROM\s+node:22-alpine(?:\s+AS\s+\w+)?$/i, `Unexpected base image: ${f}`);
  }

  assert.ok(
    lines.some((l) => /^RUN\s+npm\s+run\s+build:cli$/i.test(l)),
    "Builder stage must build dist/cli.js via npm run build:cli",
  );

  // Inspect only the final runtime stage
  const lastFromIdx = lines.map((l) => /^FROM\s+/i.test(l)).lastIndexOf(true);
  const runtimeLines = lines.slice(lastFromIdx + 1);

  assert.ok(
    !runtimeLines.some((l) => /node_modules/i.test(l)),
    "Runtime stage must not copy or install node_modules (dist/cli.js is self-contained)",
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
    'ENTRYPOINT ["node", "dist/cli.js", "--mcp"]',
    "ENTRYPOINT must run node dist/cli.js --mcp in exec form",
  );

  assert.ok(
    raw.includes("DO_NOT_TRACK=1") && raw.includes("NODE_ENV=production"),
    "Runtime stage should enforce production and zero-telemetry env vars",
  );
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
  for (const required of ["!package.json", "!package-lock.json", "!tsconfig.json", "!src/", "!src/**"]) {
    assert.ok(lines.includes(required), `.dockerignore must allowlist ${required}`);
  }
});
