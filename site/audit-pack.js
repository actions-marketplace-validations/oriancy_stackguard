/* Shared by the homepage scanner and the standalone checker. 0-egress config: only email + aggregate counts are submitted on explicit form submit. */
(() => {
  "use strict";
  const scanner = window.StackGuardScanner;
  const waitlist = window.OriancyWaitlist;
  const panel = document.getElementById("audit-pack");
  if (!scanner || !waitlist || !panel) return;

  const input = document.querySelector(".scanner-textarea");
  const mode = document.querySelector(".scanner-select");
  const run = document.querySelector("#scanner-run, #checker-run");
  const demo = document.getElementById("agency-sample");
  const files = panel.querySelector("[data-files]");
  const form = panel.querySelector("form");
  const status = form.querySelector("[role=status]");
  const submitBtn = form.querySelector('button[type="submit"]');
  const hpInput = form.querySelector('input[name="website_hp"]');
  const summary = panel.querySelector("[data-summary]");
  const actions = panel.querySelectorAll("[data-plan]");
  const pdfBtn = panel.querySelector("[data-preview-pdf]");
  const brandInput = panel.querySelector("[data-brand-input]");
  const samples = scanner.SAMPLE_PAYLOADS;
  const challengeCtrl =
    typeof waitlist.attachChallengePrefetch === "function" ? waitlist.attachChallengePrefetch(form) : null;
  let activeFile = null;
  let reports = [];
  let submitSeq = 0;

  function buildSafeSummary(list) {
    const safeCount = (key) =>
      Array.isArray(list)
        ? list.reduce((acc, item) => {
            const raw = item && item.counts ? Number(item.counts[key]) : 0;
            return acc + (Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 0);
          }, 0)
        : 0;
    const crit = safeCount("CRITICAL");
    const high = safeCount("HIGH");
    const total = safeCount("total");
    return `${crit} critical, ${high} high (${total} findings)`.slice(0, 240);
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function buildLocalBrandedPreviewHtml(brandName) {
    const label = (brandName || "Your Agency — Client Pre-Launch Audit").trim().slice(0, 80);
    const crit = reports.reduce((s, r) => s + r.counts.CRITICAL, 0);
    const high = reports.reduce((s, r) => s + r.counts.HIGH, 0);
    const med = reports.reduce((s, r) => s + r.counts.MEDIUM, 0);
    const low = reports.reduce((s, r) => s + r.counts.LOW, 0);
    const rows = reports.flatMap(r =>
      ["CRITICAL", "HIGH", "MEDIUM", "LOW"].flatMap(level =>
        r.grouped[level].map(f =>
          `<tr><td><strong>${escapeHtml(level)}</strong></td><td><code>${escapeHtml(f.ruleId)}</code></td><td>${escapeHtml(r.virtualFile)}:${f.line}</td><td>${escapeHtml(f.ruleTitle)}</td><td>${escapeHtml(f.remediation || "")}</td></tr>`
        )
      )
    ).join("");
    const upgradeUrlObj = new URL("/go/agency", window.location.origin);
    upgradeUrlObj.searchParams.set("s", "sg-audit-pdf");
    const upgradeUrl = upgradeUrlObj.href;
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(label)} — StackGuard Audit Preview</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;color:#111827;background:#fff;margin:32px auto;max-width:900px;padding:0 20px;line-height:1.45}
.bar{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #111827;padding-bottom:12px;margin-bottom:20px;flex-wrap:wrap;gap:12px}
.tag{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:#991b1b;background:#fef2f2;border:1px solid #fecaca;padding:4px 8px;border-radius:4px}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:18px 0}.kpi{border:1px solid #d1d5db;border-radius:6px;padding:12px}.kpi b{font-size:22px;display:block}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:14px}th,td{border:1px solid #d1d5db;padding:8px;text-align:left;vertical-align:top}th{background:#f3f4f6}
.cta{margin-top:24px;padding:14px 16px;border:1px solid #111827;border-radius:6px;background:#f9fafb;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
.btn{display:inline-block;padding:8px 14px;background:#111827;color:#fff;text-decoration:none;border-radius:4px;font-weight:600;font-size:13px;border:0;cursor:pointer}
body{overflow-wrap:anywhere}.cta>div{flex-wrap:wrap}
@media screen and (max-width:620px){
  .kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
  table,tbody,tr,td{display:block}thead{display:none}tr{margin-bottom:14px}td{border-bottom:0}td:last-child{border-bottom:1px solid #d1d5db}
}
@media print{.no-print{display:none}tr{break-inside:avoid}}</style></head><body>
<div class="bar"><div><div style="font-size:12px;color:#4b5563">CLIENT SECURITY AUDIT DOSSIER · 0 BYTES UPLOADED</div><h1 style="margin:4px 0 0;font-size:22px">${escapeHtml(label)}</h1></div>
<div><span class="tag">LOCAL PREVIEW · STACKGUARD AST</span></div></div>
<p style="font-size:13px;color:#374151">${escapeHtml(summary.textContent)} · Generated locally on ${new Date().toISOString().slice(0, 10)} (zero server upload).</p>
<div class="kpis"><div class="kpi"><span>Critical</span><b style="color:#991b1b">${crit}</b></div><div class="kpi"><span>High</span><b style="color:#b45309">${high}</b></div><div class="kpi"><span>Medium</span><b>${med}</b></div><div class="kpi"><span>Low</span><b>${low}</b></div></div>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Issue</th><th>Remediation</th></tr></thead><tbody>${rows}</tbody></table>
<div class="cta no-print"><div><strong>Need workspace reports and SARIF in CI/CD?</strong><div style="font-size:12px;color:#4b5563">StackGuard Pro Team ($39.20 Founding · 10 seats · one-time, 14-day refund)</div></div>
<div style="display:flex;gap:8px"><button class="btn" id="print-preview">Print / Save PDF</button><a class="btn" href="${escapeHtml(upgradeUrl)}">Unlock Pro Team →</a></div></div>
<p style="margin-top:16px;font-size:11px;color:#6b7280;border-top:1px solid #e5e7eb;padding-top:8px">LOCAL FREE PREVIEW — Generated in browser by StackGuard AST (stackguard.oriancy.com · 0 bytes uploaded). Unlock full-workspace CI/CD SARIF &amp; unbranded client dossiers with StackGuard Pro.</p>
</body></html>`;
  }

  if (pdfBtn) {
    pdfBtn.addEventListener("click", () => {
      if (!reports.length) return;
      // A local window inherits the site CSP. Bind print without inline scripts,
      // and never put the contact email in a document intended for a client.
      const preview = window.open("about:blank", "_blank");
      if (!preview) {
        status.textContent = "Allow pop-ups to open the local print preview.";
        return;
      }
      preview.opener = null;
      const doc = preview.document;
      doc.open();
      doc.write(buildLocalBrandedPreviewHtml(brandInput.value));
      doc.close();
      doc.getElementById("print-preview").addEventListener("click", () => preview.print());
      status.textContent = "Branded Print-PDF preview generated locally (0 bytes uploaded).";
    });
  }

  // Use two valid input documents. The normal editor, fixes and exports stay file-specific.
  function openSample(key) {
    input.value = samples[key].content;
    mode.value = "auto";
    input.dispatchEvent(new Event("input"));
    activeFile = key;
    run.click();
    if (typeof panel.scrollIntoView === "function") panel.scrollIntoView({ block: "start" });
    panel.focus({ preventScroll: true });
  }

  demo.addEventListener("click", () => openSample("n8n"));
  files.querySelectorAll("button").forEach(button => {
    button.addEventListener("click", () => openSample(button.dataset.file));
  });
  input.addEventListener("input", () => { activeFile = null; });
  mode.addEventListener("change", () => { activeFile = null; });
  document.querySelectorAll("[data-sample], [data-checker-sample]").forEach(button => {
    button.addEventListener("click", () => { activeFile = null; });
  });

  function prefill(email) {
    for (const link of actions) {
      // Keep any validated campaign code already applied by the scanner UI.
      const base = new URL(link.dataset.plan, window.location.origin);
      const discount = new URL(link.href).searchParams.get("discount_code");
      if (discount) base.searchParams.set("discount_code", discount);
      link.setAttribute("href", waitlist.buildPolarPrefillUrl(base.href, email, "stackguard", "audit-pack"));
    }
  }

  form.addEventListener("input", () => {
    submitSeq += 1;
    status.textContent = "";
    if (status.dataset) delete status.dataset.state;
    prefill("");
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const emailInput = (form.elements && form.elements.email) || form.querySelector('input[name="email"]');
    const email = emailInput ? emailInput.value.trim() : "";
    const validEmail =
      typeof waitlist.isValidEmail === "function"
        ? waitlist.isValidEmail(email)
        : /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);

    if (!validEmail) {
      if (status.dataset) status.dataset.state = "err";
      status.textContent = "Enter a valid email address.";
      if (emailInput && typeof emailInput.focus === "function") emailInput.focus();
      return;
    }

    const lines = ["# Pre-launch review", summary.textContent];
    for (const report of reports) {
      lines.push("", "## " + report.virtualFile);
      for (const level of ["CRITICAL", "HIGH", "MEDIUM", "LOW"]) {
        for (const finding of report.grouped[level]) {
          lines.push("- [ ] " + level + " · " + finding.ruleId + " · line " + finding.line +
            " — " + (finding.remediation || finding.ruleTitle));
        }
      }
    }
    lines.push("", waitlist.PACKS.stackguard.buildMarkdown());
    waitlist.triggerBlobDownload("stackguard-remediation.md", lines.join("\n"));
    prefill(email);

    const seq = ++submitSeq;
    if (status.dataset) status.dataset.state = "pending";
    status.textContent = "Checklist downloaded locally. Both checkout links use your email — saving follow-up…";
    if (submitBtn) submitBtn.disabled = true;

    try {
      if (typeof waitlist.submitLead !== "function") {
        throw new Error("waitlist_unavailable");
      }
      const { data } = await waitlist.submitLead(
        form,
        {
          email,
          product: "stackguard",
          source: "audit-pack",
          website_hp: hpInput ? hpInput.value : "",
          summary: buildSafeSummary(reports),
        },
        challengeCtrl,
      );
      if (seq === submitSeq) {
        if (status.dataset) status.dataset.state = "ok";
        status.textContent =
          data && data.status === "already_subscribed"
            ? "Checklist downloaded locally & email already saved. Both checkout links now use your email."
            : "Checklist downloaded locally & email saved for follow-up. Both checkout links now use your email.";
      }
    } catch {
      if (seq === submitSeq) {
        if (status.dataset) status.dataset.state = "warn";
        status.textContent =
          "Checklist downloaded locally & checkout links prefilled (offline mode — email follow-up could not be saved right now).";
      }
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  window.StackGuardHandoff = {
    buildSafeSummary,
    update(report) {
      if (activeFile && input.value !== samples[activeFile].content) activeFile = null;
      reports = [report];
      if (activeFile) {
        const other = samples[activeFile === "n8n" ? "mcp" : "n8n"];
        reports.push(scanner.scanConfig(other.content, other.mode));
      }
      const count = key => reports.reduce((sum, item) => sum + item.counts[key], 0);
      panel.hidden = count("CRITICAL") + count("HIGH") === 0;
      if (panel.hidden) {
        submitSeq += 1;
        form.reset();
        if (brandInput) brandInput.value = "";
        status.textContent = "";
        if (status.dataset) delete status.dataset.state;
        prefill("");
        return;
      }
      files.hidden = !activeFile;
      for (const button of files.querySelectorAll("button")) {
        button.setAttribute("aria-pressed", String(button.dataset.file === activeFile));
      }
      const scope = activeFile ? "Agency demo · 2 files" :
        (Object.values(samples).some(sample => sample.content === input.value) ||
         Object.values(window.StackGuardCheckerSamples || {}).some(sample => sample.content === input.value)
          ? "Sample" : "Local scan") + " · " + report.virtualFile;
      summary.textContent = scope + " · " + count("CRITICAL") + " critical · " +
        count("HIGH") + " high · " + count("total") + " findings in total";
      const first = reports.find(item => item.counts.CRITICAL)?.grouped.CRITICAL[0]
        || reports.find(item => item.counts.HIGH).grouped.HIGH[0];
      panel.querySelector("[data-priority]").textContent =
        "Review before release — " + first.ruleId + " · " + first.ruleTitle + ". " + (first.remediation || "");
    }
  };
})();
