import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const SITE_DIR = path.join(ROOT, "site");
const WORKER_PATH = path.join(ROOT, "deploy", "site-worker", "index.mjs");

// Canonical Cloudflare Web Analytics manual-setup snippet (T-09a).
// Cloudflare rejects manual-snippet RUM POSTs while the site stays in automatic setup
// (POST https://cloudflareinsights.com/cdn-cgi/rum -> 404 without CORS headers), and the
// dashboard manual snippet is now type="module" (per Cloudflare Web Analytics FAQ).
const BEACON_SRC = "https://static.cloudflareinsights.com/beacon.min.js";
const RUM_TOKEN = "b9c413e460e449f4b9055a131f9f585e";
const CANONICAL_SNIPPET_RE = new RegExp(
  `<script type="module" src="${BEACON_SRC.replace(/[/.]/g, "\\$&")}" data-cf-beacon='\\{"token": ?"${RUM_TOKEN}"\\}'></script>`,
);
const LEGACY_SNIPPET_RE = /<script defer src="https:\/\/static\.cloudflareinsights\.com\/beacon\.min\.js"/;
// Inside index.mjs the snippet lives in a JS string literal: quotes are escaped as \'
const CANONICAL_SOURCE_LITERAL = `<script type="module" src="${BEACON_SRC}" data-cf-beacon=\\'{"token":"${RUM_TOKEN}"}\\'></script>`;

function listSiteHtmlFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      listSiteHtmlFiles(full, acc);
    } else if (entry.name.endsWith(".html")) {
      acc.push(full);
    }
  }
  return acc;
}

test("worker injects the canonical type=module Cloudflare beacon (no legacy defer format)", async () => {
  const { default: worker } = await import("../deploy/site-worker/index.mjs");
  const CANONICAL_SOURCE = `<script type="module" src="${BEACON_SRC}" data-cf-beacon='{"token":"${RUM_TOKEN}"}'></script>`;
  const makeEnv = (includesBeacon = false) => ({
    ASSETS: {
      fetch: async () => {
        const html = includesBeacon
          ? `<body>${CANONICAL_SOURCE}<p>x</p></body>`
          : "<!doctype html><html><body><h1>Hi</h1></body></html>";
        return new Response(html, { headers: { "content-type": "text/html; charset=utf-8" } });
      },
    },
  });

  const env = makeEnv();
  const resp = await worker.fetch(new Request("https://stackguard.oriancy.com/"), env);
  const html = await resp.text();
  const matches = html.match(CANONICAL_SNIPPET_RE) ?? [];
  assert.equal(matches.length, 1, "worker must inject exactly one canonical type=module beacon");
  assert.ok(!LEGACY_SNIPPET_RE.test(html), "worker must not inject the legacy defer beacon format");

  assert.ok(
    (resp.headers.get("Content-Security-Policy") || "").includes("https://static.cloudflareinsights.com"),
    "CSP script-src must allow the Cloudflare beacon script host",
  );
  assert.ok(
    (resp.headers.get("Content-Security-Policy") || "").includes("https://cloudflareinsights.com"),
    "CSP connect-src must allow the Cloudflare RUM endpoint",
  );

  // Pages that already embed the canonical snippet must not receive a second one (no double-tracking).
  const env2 = makeEnv(true);
  const resp2 = await worker.fetch(new Request("https://stackguard.oriancy.com/stackguard-vs-trivy-hadolint.html"), env2);
  const html2 = await resp2.text();
  assert.equal((html2.match(CANONICAL_SNIPPET_RE) ?? []).length, 1, "existing canonical beacon must not be duplicated");

  // checker.html stays strictly 0-egress: never served with a beacon.
  const env3 = makeEnv();
  const resp3 = await worker.fetch(new Request("https://stackguard.oriancy.com/checker.html"), env3);
  const html3 = await resp3.text();
  assert.ok(!html3.includes("cloudflareinsights"), "checker.html must never include any Cloudflare beacon (0-egress)");
});

test("worker source pins the canonical beacon constant and never the legacy defer format", () => {
  const src = fs.readFileSync(WORKER_PATH, "utf8");
  assert.ok(src.includes(CANONICAL_SOURCE_LITERAL), "index.mjs CF_BEACON must match the canonical type=module snippet");
  assert.ok(!LEGACY_SNIPPET_RE.test(src), "index.mjs must not contain the legacy defer beacon snippet");
});

test("site HTML pages embed the canonical beacon at most once and never the legacy format", () => {
  const files = listSiteHtmlFiles(SITE_DIR);
  assert.ok(files.length > 10, "expected the full site/ HTML corpus");
  for (const file of files) {
    const html = fs.readFileSync(file, "utf8");
    const canonicalCount = (html.match(CANONICAL_SNIPPET_RE) ?? []).length;
    assert.ok(
      canonicalCount <= 1,
      `${path.relative(ROOT, file)}: canonical beacon must appear at most once (found ${canonicalCount})`,
    );
    assert.ok(
      !LEGACY_SNIPPET_RE.test(html),
      `${path.relative(ROOT, file)}: legacy defer beacon format must not be served (T-09a class defect)`,
    );
    if (path.basename(file) === "checker.html") {
      assert.ok(
        !html.includes("cloudflareinsights") && !html.includes("cdn-cgi/rum"),
        "checker.html must stay 0-egress: no Cloudflare beacon reference at all",
      );
    }
  }
});

test("site/_headers CSP keeps the Cloudflare beacon script and RUM connect hosts", () => {
  const headers = fs.readFileSync(path.join(SITE_DIR, "_headers"), "utf8");
  assert.ok(headers.includes("https://static.cloudflareinsights.com"), "script-src must allow the beacon script");
  assert.ok(headers.includes("https://cloudflareinsights.com"), "connect-src must allow the RUM endpoint");
});
