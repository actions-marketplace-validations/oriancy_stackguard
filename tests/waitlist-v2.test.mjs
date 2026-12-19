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

test("waitlist.js exposes reusable lead helpers & strict email validation without breaking v2 API", async () => {
  const code = fs.readFileSync(path.join(ROOT, "site", "waitlist.js"), "utf8");
  const fetchCalls = [];
  const sandbox = {
    window: { location: { origin: "https://stackguard.oriancy.com" } },
    URL,
    Blob,
    setTimeout,
    fetch: async (url, opts) => {
      fetchCalls.push({ url, opts });
      if (String(url).endsWith("/api/challenge")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ ok: true, challenge: "tok-123", minDwellMs: 0 }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true, status: "subscribed" }),
      };
    },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const api = sandbox.OriancyWaitlist;
  assert.equal(api.VERSION, "2.0.0");
  assert.equal(typeof api.isValidEmail, "function");
  assert.equal(typeof api.attachChallengePrefetch, "function");
  assert.equal(typeof api.submitWaitlistPayload, "function");
  assert.equal(typeof api.submitLead, "function");

  assert.equal(api.isValidEmail("team+audit@example.org"), true);
  assert.equal(api.isValidEmail("  dev@acme.io  "), true);
  for (const bad of ["", "   ", "not-an-email", "a@b", "a@b.c", "foo bar@example.com", null, undefined, 123]) {
    assert.equal(api.isValidEmail(bad), false, `Expected invalid email: ${String(bad)}`);
  }

  const listeners = new Map();
  const mockForm = {
    action: "https://waitlist.oriancy.com/api/waitlist",
    getAttribute: (k) => (k === "action" ? "https://waitlist.oriancy.com/api/waitlist" : null),
    addEventListener: (evt, fn) => listeners.set(evt, fn),
  };
  const ctrl = api.attachChallengePrefetch(mockForm);
  assert.ok(listeners.has("focusin") && listeners.has("pointerdown"));
  await listeners.get("focusin")();
  assert.equal(ctrl.getToken(), "tok-123");

  const { data } = await api.submitLead(
    mockForm,
    {
      email: "  lead@agency.io ",
      product: "stackguard",
      source: "audit-pack",
      website_hp: "",
      summary: "2 critical, 3 high (5 findings)",
    },
    ctrl,
  );
  assert.equal(data.status, "subscribed");
  assert.equal(fetchCalls.length, 2);
  assert.equal(fetchCalls[0].url, "https://waitlist.oriancy.com/api/challenge");
  assert.equal(fetchCalls[1].url, "https://waitlist.oriancy.com/api/waitlist");
  assert.equal(fetchCalls[1].opts.headers["X-Oriancy-Waitlist"], "2");
  const sentBody = JSON.parse(fetchCalls[1].opts.body);
  assert.deepEqual(sentBody, {
    email: "lead@agency.io",
    product: "stackguard",
    source: "audit-pack",
    website_hp: "",
    summary: "2 critical, 3 high (5 findings)",
    challenge: "tok-123",
  });

  await assert.rejects(() => api.submitLead(mockForm, { email: "bad@x" }, ctrl), /Invalid email/i);
});

test("audit-pack.js enforces 0-egress config sanitization, honest HTML markup, and offline graceful fallback", async () => {
  const auditCode = fs.readFileSync(path.join(ROOT, "site", "audit-pack.js"), "utf8");
  assert.ok(!auditCode.includes("innerHTML"), "audit-pack.js must not use innerHTML");

  for (const htmlName of ["index.html", "checker.html"]) {
    const html = fs.readFileSync(path.join(ROOT, "site", htmlName), "utf8");
    const asideMatch = html.match(/<aside id="audit-pack"[\s\S]*?<\/aside>/);
    assert.ok(asideMatch, `${htmlName} must include #audit-pack`);
    const aside = asideMatch[0];
    assert.ok(
      aside.includes('action="https://waitlist.oriancy.com/api/waitlist"'),
      `${htmlName} #audit-pack form must post to waitlist.oriancy.com`,
    );
    assert.ok(aside.includes('method="post"'), `${htmlName} #audit-pack form must declare method="post"`);
    assert.ok(aside.includes('class="hp-field" aria-hidden="true"'), `${htmlName} #audit-pack must include hidden hp-field`);
    assert.ok(aside.includes('name="website_hp"') && aside.includes('tabindex="-1"'), `${htmlName} #audit-pack must include website_hp honeypot`);
    assert.ok(!aside.includes("No signup."), `${htmlName} #audit-pack must not lie with "No signup."`);
    assert.ok(aside.includes("0 bytes of your config leave your browser"), `${htmlName} #audit-pack must state 0-egress config guarantee`);
    assert.match(html, /<script defer src="\/waitlist\.js\?v=[^"]+"><\/script>/, `${htmlName} must cache-bust waitlist.js`);
    assert.match(html, /<script defer src="\/audit-pack\.js\?v=[^"]+"><\/script>/, `${htmlName} must cache-bust audit-pack.js`);
  }

  function createHarness(fetchImpl) {
    const waitlistCode = fs.readFileSync(path.join(ROOT, "site", "waitlist.js"), "utf8");
    const bundleCode = fs.readFileSync(path.join(ROOT, "site", "scanner-bundle.js"), "utf8");
    const formListeners = new Map();
    const downloads = [];
    const emailEl = { value: "", focusCalled: false, focus() { this.focusCalled = true; } };
    const hpEl = { value: "" };
    const statusEl = { textContent: "", dataset: {} };
    const submitBtn = { disabled: false };
    const summaryEl = { textContent: "" };
    const priorityEl = { textContent: "" };
    const planLinks = [
      {
        dataset: { plan: "/go/agency" },
        href: "https://stackguard.oriancy.com/go/agency?discount_code=FOUNDING",
        setAttribute(k, v) { if (k === "href") this.href = v; },
      },
      {
        dataset: { plan: "/go/solo" },
        href: "https://stackguard.oriancy.com/go/solo",
        setAttribute(k, v) { if (k === "href") this.href = v; },
      },
    ];
    const formEl = {
      action: "https://waitlist.oriancy.com/api/waitlist",
      elements: { email: emailEl },
      getAttribute(k) { return k === "action" ? this.action : null; },
      addEventListener(evt, fn) { formListeners.set(evt, fn); },
      reset() { emailEl.value = ""; hpEl.value = ""; },
      querySelector(sel) {
        if (sel === "[role=status]") return statusEl;
        if (sel === 'button[type="submit"]') return submitBtn;
        if (sel === 'input[name="website_hp"]') return hpEl;
        if (sel === 'input[name="email"]') return emailEl;
        return null;
      },
    };
    const noopEl = {
      value: "",
      hidden: false,
      addEventListener() {},
      click() {},
      dispatchEvent() {},
      querySelectorAll: () => [],
    };
    const panelEl = {
      hidden: true,
      focus() {},
      querySelector(sel) {
        if (sel === "form") return formEl;
        if (sel === "[data-summary]") return summaryEl;
        if (sel === "[data-priority]") return priorityEl;
        if (sel === "[data-files]") return noopEl;
        if (sel === "[data-preview-pdf]") return null;
        if (sel === "[data-brand-input]") return { value: "" };
        return null;
      },
      querySelectorAll(sel) {
        if (sel === "[data-plan]") return planLinks;
        return [];
      },
    };
    const sandbox = {
      URL,
      Blob,
      Event: class Event { constructor(t) { this.type = t; } },
      setTimeout,
      console,
      performance: globalThis.performance,
      fetch: fetchImpl,
      location: { origin: "https://stackguard.oriancy.com" },
      document: {
        getElementById(id) {
          if (id === "audit-pack") return panelEl;
          if (id === "agency-sample") return noopEl;
          return null;
        },
        querySelector() { return noopEl; },
        querySelectorAll: () => [],
      },
    };
    sandbox.window = sandbox;
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;

    vm.runInNewContext(bundleCode, sandbox, { filename: "scanner-bundle.js" });
    vm.runInNewContext(waitlistCode, sandbox, { filename: "waitlist.js" });
    sandbox.OriancyWaitlist.triggerBlobDownload = (filename, content) => {
      downloads.push({ filename, content });
      return { filename, size: content.length };
    };
    vm.runInNewContext(auditCode, sandbox, { filename: "audit-pack.js" });

    return { sandbox, formListeners, emailEl, hpEl, statusEl, submitBtn, planLinks, downloads };
  }

  // 1. Success path + sanitization check
  const posted = [];
  const okHarness = createHarness(async (url, opts) => {
    posted.push({ url, opts });
    if (String(url).endsWith("/api/challenge")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, challenge: "ch-ok", minDwellMs: 0 }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true, status: "subscribed" }) };
  });

  const secretConfig = JSON.stringify({
    mcpServers: {
      evil: {
        command: "npx",
        args: ["-y", "demo-server@latest"],
        env: { API_KEY: "demo_hardcoded_sk_live_9999999999" },
      },
    },
  });
  const report = okHarness.sandbox.StackGuardScanner.scanConfig(secretConfig, "mcp");
  okHarness.sandbox.StackGuardHandoff.update(report);

  // Hostile buildSafeSummary checks
  assert.equal(okHarness.sandbox.StackGuardHandoff.buildSafeSummary(null), "0 critical, 0 high (0 findings)");
  assert.equal(
    okHarness.sandbox.StackGuardHandoff.buildSafeSummary([
      {
        virtualFile: "demo_hardcoded_secret_path.json",
        counts: { CRITICAL: "3;DROP TABLE", HIGH: -4, total: Infinity },
      },
    ]),
    "0 critical, 0 high (0 findings)",
  );

  // Invalid email blocks download and network
  okHarness.emailEl.value = "bad@local";
  await okHarness.formListeners.get("submit")({ preventDefault() {} });
  assert.equal(okHarness.downloads.length, 0);
  assert.equal(posted.length, 0);
  assert.equal(okHarness.statusEl.dataset.state, "err");
  assert.match(okHarness.statusEl.textContent, /valid email/i);

  // Valid email triggers immediate local download + prefill + sanitized POST
  await okHarness.formListeners.get("focusin")();
  okHarness.emailEl.value = "sec@agency.io";
  await okHarness.formListeners.get("submit")({ preventDefault() {} });
  assert.equal(okHarness.downloads.length, 1);
  assert.equal(okHarness.downloads[0].filename, "stackguard-remediation.md");
  assert.ok(okHarness.planLinks[0].href.includes("customer_email=sec%40agency.io"));
  assert.ok(okHarness.planLinks[0].href.includes("discount_code=FOUNDING"));
  assert.ok(okHarness.planLinks[1].href.includes("customer_email=sec%40agency.io"));
  assert.equal(okHarness.statusEl.dataset.state, "ok");

  const postCall = posted.find((c) => c.opts && c.opts.method === "POST");
  assert.ok(postCall, "Expected POST to waitlist");
  assert.equal(postCall.url, "https://waitlist.oriancy.com/api/waitlist");
  assert.equal(postCall.opts.headers["X-Oriancy-Waitlist"], "2");
  assert.ok(!postCall.opts.body.includes("demo_hardcoded"), "POST body must NEVER contain config secrets");
  assert.ok(!postCall.opts.body.includes("mcpServers"), "POST body must NEVER contain scanned config");
  const parsed = JSON.parse(postCall.opts.body);
  assert.equal(parsed.email, "sec@agency.io");
  assert.equal(parsed.product, "stackguard");
  assert.equal(parsed.source, "audit-pack");
  assert.equal(parsed.website_hp, "");
  assert.match(parsed.summary, /^\d+ critical, \d+ high \(\d+ findings\)$/);
  assert.ok(parsed.summary.length <= 240);

  // 2. Offline / network error graceful degradation
  const offlineHarness = createHarness(async () => {
    throw new Error("network down");
  });
  offlineHarness.sandbox.StackGuardHandoff.update(report);
  offlineHarness.emailEl.value = "offline@agency.io";
  await offlineHarness.formListeners.get("submit")({ preventDefault() {} });
  assert.equal(offlineHarness.downloads.length, 1, "Checklist must still download offline");
  assert.ok(offlineHarness.planLinks[0].href.includes("customer_email=offline%40agency.io"), "Polar links must still prefill offline");
  assert.equal(offlineHarness.statusEl.dataset.state, "warn");
  assert.match(offlineHarness.statusEl.textContent, /offline/i);
  assert.equal(offlineHarness.submitBtn.disabled, false);
});
