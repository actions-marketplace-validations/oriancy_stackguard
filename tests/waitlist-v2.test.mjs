import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("waitlist.js v2 unlocks stackguard-mcp-security-checklist-2026.md via Blob & prefills Polar customer_email", async () => {
  const code = fs.readFileSync(path.join(ROOT, "site", "waitlist.js"), "utf8");
  assert.ok(!code.includes("innerHTML"), "waitlist.js must not use innerHTML");
  assert.ok(code.includes("customer_email") && code.includes("new Blob("));

  const sandbox = {
    window: { location: { origin: "https://stackguard.oriancy.com" } },
    URL,
    Blob,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const api = sandbox.OriancyWaitlist;
  assert.equal(api.VERSION, "2.0.0");
  const pack = api.resolvePack({ dataset: { product: "stackguard", source: "stackguard-home" } });
  assert.equal(pack.filename, "stackguard-mcp-security-checklist-2026.md");

  const polarUrl = api.buildPolarPrefillUrl(pack.polarUrl, "dev@acme.io", "stackguard", "stackguard-home");
  assert.ok(
    polarUrl.startsWith("/go/solo?"),
    "Polar prefill must route via the relative /go/solo checkout redirect",
  );
  assert.ok(polarUrl.includes("customer_email=dev%40acme.io"));

  const payload = api.buildChecklistPayload(pack, "dev@acme.io");
  assert.equal(payload.filename, "stackguard-mcp-security-checklist-2026.md");
  assert.ok(payload.content.includes("mcp.json") && payload.content.includes("docker-compose.yml"));

  const checkerPack = api.resolvePack({
    dataset: {
      product: "stackguard",
      source: "stackguard-checker",
      polarUrl: "/go/team",
      polarSecondaryUrl: "/go/solo",
      polarSecondaryLabel: "StackGuard Pro Solo — $29 One-Time (3 seats)",
    },
  });
  assert.equal(checkerPack.polarUrl, "/go/team");
  assert.equal(checkerPack.secondaryUrl, "/go/solo");
  assert.equal(pack.secondaryUrl, "/go/team");

  const checkerHtml = fs.readFileSync(path.join(ROOT, "site", "checker.html"), "utf8");
  assert.doesNotMatch(checkerHtml, /href="https:\/\/buy\.polar\.sh/i, "checker.html visible CTAs must route through /go/*");
  assert.ok(checkerHtml.includes('data-polar-secondary-url="/go/solo"'));
  assert.doesNotMatch(checkerHtml, /\/go\/quartet|Quartet/i, "checker.html must not expose discontinued Quartet CTAs");
});
