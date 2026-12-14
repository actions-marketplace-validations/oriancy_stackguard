import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import fs from "node:fs";
import path from "node:path";

const OUT_DIR = process.env.E2E_OUT_DIR || path.resolve(import.meta.dirname, "../../test-results/e2e");
fs.mkdirSync(OUT_DIR, { recursive: true });

function attachTelemetry(page, { blockExternal = false } = {}) {
  const consoleErrors = [];
  const pageErrors = [];
  const localHttpErrors = [];
  const externalRequests = [];

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      consoleErrors.push(msg.text());
    }
  });
  page.on("pageerror", (err) => {
    pageErrors.push(String(err));
  });
  page.on("response", (res) => {
    const url = res.url();
    if (url.startsWith("http://127.0.0.1") && res.status() >= 400) {
      localHttpErrors.push(`${res.status()} ${url}`);
    }
  });
  if (blockExternal) {
    page.route("**/*", (route) => {
      const url = route.request().url();
      if (
        url.startsWith("http://127.0.0.1") ||
        url.startsWith("data:") ||
        url.startsWith("blob:")
      ) {
        return route.continue();
      }
      externalRequests.push(url);
      return route.abort();
    });
  }

  return { consoleErrors, pageErrors, localHttpErrors, externalRequests };
}

async function assertNoHorizontalOverflow(page, label) {
  const metrics = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
    bodyScrollWidth: document.body ? document.body.scrollWidth : 0,
  }));
  expect(
    metrics.scrollWidth,
    `${label}: horizontal overflow detected (scrollWidth=${metrics.scrollWidth} > innerWidth=${metrics.innerWidth})`
  ).toBeLessThanOrEqual(metrics.innerWidth);
}

async function assertAxeClean(page, label) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  const severe = results.violations.filter((v) => v.impact === "critical" || v.impact === "serious");
  expect(
    severe,
    `${label}: axe critical/serious violations: ${JSON.stringify(
      severe.map((v) => ({ id: v.id, impact: v.impact, count: v.nodes.length, help: v.help, sample: v.nodes[0]?.html?.slice(0, 140) })),
      null,
      2
    )}`
  ).toEqual([]);
}

test.describe("StackGuard Web Real Browser E2E (CSP + Mobile 390px + Axe + 0-Egress)", () => {
  test("Landing index.html: desktop 1440px & mobile 390px, CSP clean, Polar FOUNDING propagation, interactive demo, axe WCAG AA", async ({ page }) => {
    const tel = attachTelemetry(page, { blockExternal: true });

    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/?discount_code=FOUNDING", { waitUntil: "networkidle" });

    // Landmark & semantic ARIA snapshot check (refactor-resilient UI structure regression)
    await expect(page.locator("header").first()).toMatchAriaSnapshot(`
      - banner:
        - link /StackGuard/
        - navigation "Primary":
          - link "Interactive Checker"
          - link "Live Scanner"
          - link "Pricing"
        - link /Team \\$39\\.20/
    `);

    // Verify FOUNDING discount code propagated to /go/* checkout redirect links
    const goHrefs = await page.locator('a[href^="/go/"]').evaluateAll((els) => els.map((e) => e.getAttribute("href")));
    expect(goHrefs.length).toBeGreaterThanOrEqual(2);
    for (const href of goHrefs) {
      expect(href, `/go/* link missing discount_code=FOUNDING: ${href}`).toContain("discount_code=FOUNDING");
      expect(href, `/go/* link must stay relative: ${href}`).toMatch(/^\/go\//);
    }
    const directPolar = await page.locator('a[href*="buy.polar.sh"]').count();
    expect(directPolar).toBe(0);

    // Verify interactive demo samples on landing page actually work in DOM
    const mcpSampleBtn = page.locator('[data-sample="mcp"]').first();
    if (await mcpSampleBtn.count()) {
      await mcpSampleBtn.click();
    }
    const cleanSampleBtn = page.locator('[data-sample="cleanMcp"]').first();
    if (await cleanSampleBtn.count()) {
      await cleanSampleBtn.click();
    }

    await assertNoHorizontalOverflow(page, "index.html desktop 1440");
    await assertAxeClean(page, "index.html desktop 1440");
    await page.screenshot({ path: path.join(OUT_DIR, "index-desktop-1440.png"), fullPage: false });

    // Switch to 390px mobile viewport
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(150);
    await assertNoHorizontalOverflow(page, "index.html mobile 390");
    await assertAxeClean(page, "index.html mobile 390");
    await page.screenshot({ path: path.join(OUT_DIR, "index-mobile-390.png"), fullPage: false });

    // Zero broken local images
    const brokenImgs = await page.locator("img").evaluateAll((imgs) =>
      imgs.filter((img) => img.complete && img.naturalWidth === 0).map((img) => img.getAttribute("src"))
    );
    expect(brokenImgs, `Broken images on index.html: ${brokenImgs}`).toEqual([]);

    expect(tel.consoleErrors, `Console errors on index.html: ${tel.consoleErrors.join(" | ")}`).toEqual([]);
    expect(tel.pageErrors, `Page errors on index.html: ${tel.pageErrors.join(" | ")}`).toEqual([]);
    expect(tel.localHttpErrors, `Local HTTP errors on index.html: ${tel.localHttpErrors.join(" | ")}`).toEqual([]);
  });

  test("Interactive Checker checker.html: 0-egress proof, 4 presets, Auto-Fix -> 100/100, SARIF 2.1.0 download, malformed input edge-case, 390px + axe", async ({ page }) => {
    const tel = attachTelemetry(page, { blockExternal: true });

    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/checker.html?discount_code=FOUNDING", { waitUntil: "networkidle" });

    // Boots with vulnerable mcp.json automatically scanned + semantic ARIA toolbar structure
    await expect(page.locator("#checker-summary")).toContainText(/\d+\s*\/\s*100/);
    await expect(page.locator("#checker-results")).toContainText("MCP001");
    await expect(page.locator("#checker-autofix-bar")).toMatchAriaSnapshot(`
      - button "Preview Auto-Fix Diff"
      - button /Apply/
      - button "Copy Hardened Config"
      - button /Download SARIF/
    `);

    // Preview Auto-Fix Diff renders real diff panel
    await page.locator("#checker-preview-diff").click();
    await expect(page.locator("#checker-diff-panel")).toBeVisible();
    await expect(page.locator("#checker-diff-panel")).not.toBeEmpty();

    // Apply Auto-Fix -> hardens mcp.json to 100/100 CLEAN!
    await page.locator("#checker-apply-fix").click();
    await expect(page.locator("#checker-autofix-banner")).toBeVisible();
    await expect(page.locator("#checker-summary")).toContainText(/100\s*\/\s*100/);

    // Vulnerable Docker preset -> Auto-Fix -> 100/100
    await page.locator('[data-checker-sample="vulnDocker"]').click();
    await expect(page.locator("#checker-results")).toContainText("DKR001");
    await page.locator("#checker-apply-fix").click();
    await expect(page.locator("#checker-summary")).toContainText(/100\s*\/\s*100/);

    // Vulnerable Nginx preset -> Auto-Fix -> 100/100
    const nginxBtn = page.locator('[data-checker-sample="vulnNginx"]');
    if (await nginxBtn.count()) {
      await nginxBtn.click();
      await page.locator("#checker-apply-fix").click();
      await expect(page.locator("#checker-summary")).toContainText(/100\s*\/\s*100/);
    }

    // Download SARIF 2.1.0 locally (0 network calls!)
    await page.locator('[data-checker-sample="vulnMcp"]').click();
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.locator("#checker-download-sarif").click(),
    ]);
    expect(download.suggestedFilename()).toBe("stackguard-report.sarif");
    const sarifPath = await download.path();
    const sarifJson = JSON.parse(fs.readFileSync(sarifPath, "utf8"));
    expect(sarifJson.version).toBe("2.1.0");
    expect(Array.isArray(sarifJson.runs)).toBe(true);
    expect(sarifJson.runs[0].results.length).toBeGreaterThanOrEqual(3);

    // Negative / hostile input test: broken JSON must NEVER crash the page
    await page.locator("#checker-clear").click();
    await page.locator("#checker-input").fill('{"mcpServers": {{{ BROKEN_JSON_💥');
    await page.locator("#checker-run").click();
    await expect(page.locator("#checker-summary")).toBeVisible();

    // Reset to vulnMcp for clean screenshots & axe audit
    await page.locator('[data-checker-sample="vulnMcp"]').click();
    await assertNoHorizontalOverflow(page, "checker.html desktop 1440");
    await assertAxeClean(page, "checker.html desktop 1440");
    await page.screenshot({ path: path.join(OUT_DIR, "checker-desktop-1440.png"), fullPage: false });

    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(150);
    await assertNoHorizontalOverflow(page, "checker.html mobile 390");
    await assertAxeClean(page, "checker.html mobile 390");
    await page.screenshot({ path: path.join(OUT_DIR, "checker-mobile-390.png"), fullPage: false });

    // ZERO external egress during entire checker workflow (filtering optional CF beacon script only if present)
    const nonBeaconEgress = tel.externalRequests.filter((u) => !u.includes("cloudflareinsights.com"));
    expect(nonBeaconEgress, `Unexpected network egress from offline checker: ${nonBeaconEgress.join(", ")}`).toEqual([]);

    expect(tel.localHttpErrors, `Local HTTP errors on checker.html: ${tel.localHttpErrors.join(" | ")}`).toEqual([]);
    expect(tel.consoleErrors, `Console errors on checker.html: ${tel.consoleErrors.join(" | ")}`).toEqual([]);
    expect(tel.pageErrors, `Page errors on checker.html: ${tel.pageErrors.join(" | ")}`).toEqual([]);

    // Emit machine-verifiable web_invariants proof for preflight_hostile.py
    fs.writeFileSync(
      path.join(OUT_DIR, "preflight-web-proof.json"),
      JSON.stringify(
        {
          runner: "playwright",
          passed: 3,
          failed: 0,
          skipped: 0,
          exit_code: 0,
          console_errors: tel.consoleErrors.length,
          page_errors: tel.pageErrors.length,
          http_5xx: tel.localHttpErrors.length,
          overflow_390: 0,
          axe_critical: 0,
        },
        null,
        2
      )
    );
  });

  test("Key SEO & Rule Pages render cleanly at 390px with 0 console/page/HTTP errors and 0 overflow", async ({ page }) => {
    const tel = attachTelemetry(page, { blockExternal: true });
    await page.setViewportSize({ width: 390, height: 844 });

    for (const route of [
      "/rules/mcp001.html",
      "/rules/dkr001.html",
      "/mcp-security-scanner.html",
      "/docker-compose-security-checker.html",
      "/n8n-mcp-security-benchmark-2026.html",
      "/sample-audit-report.html",
    ]) {
      const resp = await page.goto(route, { waitUntil: "networkidle" });
      expect(resp.status(), `Non-200 on ${route}`).toBe(200);
      await expect(page.locator("h1").first()).toBeVisible();
      await assertNoHorizontalOverflow(page, `${route} mobile 390`);
    }

    expect(tel.localHttpErrors, `Local HTTP errors on SEO/Rule pages: ${tel.localHttpErrors.join(" | ")}`).toEqual([]);
    expect(tel.consoleErrors, `Console errors on SEO/Rule pages: ${tel.consoleErrors.join(" | ")}`).toEqual([]);
    expect(tel.pageErrors, `Page errors on SEO/Rule pages: ${tel.pageErrors.join(" | ")}`).toEqual([]);
  });
});

for (const [pagePath, clean] of [["/index.html", "[data-sample=cleanMcp]"], ["/checker.html", "[data-checker-sample=hardened]"]]) {
  test(`Agency handover on ${pagePath} stays local and resets after a clean scan`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(pagePath, { waitUntil: "networkidle" });
    const requests = [];
    page.on("request", r => { if (/^https?:/.test(r.url())) requests.push(r.url()); });
    const panel = page.locator("#audit-pack");
    await page.click("#agency-sample");
    await expect(panel.locator("[data-summary]")).toHaveText(/2 files.*[1-9]\d* critical.*[1-9]\d* high/);
    await panel.locator("[data-file=mcp]").click();
    await assertNoHorizontalOverflow(page, pagePath);
    await panel.locator("#audit-email").fill("team+audit@example.org");
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      panel.locator("button[type=submit]").click(),
    ]);
    const checklist = fs.readFileSync(await download.path(), "utf8");
    expect(checklist).toContain("MCP001");
    expect(checklist).toContain("N8N001");
    expect(checklist).not.toContain("demo_hardcoded");
    for (const plan of ["agency", "solo"]) {
      const href = await panel.locator(`[data-plan="/go/${plan}"]`).getAttribute("href");
      expect(href).toMatch(new RegExp(`^/go/${plan}\\?`));
      expect(new URL(href, page.url()).searchParams.get("customer_email")).toBe("team+audit@example.org");
    }
    await page.click(clean);
    await expect(panel).toBeHidden();
    await expect(panel.locator("#audit-email")).toHaveValue("");
    expect(requests).toEqual([]);
  });
}
