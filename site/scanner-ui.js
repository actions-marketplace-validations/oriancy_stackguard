/* StackGuard client-side scanner UI — 0 network requests, strict DOM textContent rendering */
(function () {
  "use strict";

  var DISCOUNT_CODE_RE = /^[A-Za-z0-9_-]{2,64}$/;

  function getActiveDiscountCode(search) {
    try {
      var rawSearch = typeof search === "string" ? search : (window.location && window.location.search) || "";
      var params = new URLSearchParams(rawSearch);
      var raw = (params.get("discount_code") || "").trim();
      return DISCOUNT_CODE_RE.test(raw) ? raw : "";
    } catch (_) {
      return "";
    }
  }

  function appendDiscountCode(href, code) {
    if (!code || !href || !DISCOUNT_CODE_RE.test(code)) return href;
    try {
      var base = (window.location && window.location.origin) || "https://stackguard.oriancy.com";
      var parsed = new URL(href, base);
      var isGoCheckout = parsed.pathname.indexOf("/go/") === 0;
      var isPolar = parsed.hostname === "buy.polar.sh" || parsed.hostname === "polar.sh";
      if (!isGoCheckout && !isPolar) {
        return href;
      }
      if (!parsed.searchParams.has("discount_code")) {
        parsed.searchParams.set("discount_code", code);
      }
      if (isPolar) {
        return parsed.toString();
      }
      return parsed.pathname + parsed.search + parsed.hash;
    } catch (_) {
      return href;
    }
  }

  function propagateDiscountCodeToPolarLinks(code) {
    if (!code || typeof document === "undefined") return 0;
    var updatedCount = 0;
    var links = document.querySelectorAll('a[href^="/go/"], a[href*="polar.sh"]');
    for (var i = 0; i < links.length; i++) {
      var current = links[i].getAttribute("href");
      var next = appendDiscountCode(current, code);
      if (next && next !== current) {
        links[i].setAttribute("href", next);
        updatedCount++;
      }
    }
    return updatedCount;
  }

  function initStackGuardDemo() {
    if (typeof document === "undefined") return;
    var shell = document.getElementById("demo");
    if (!shell || shell.getAttribute("data-demo") !== "stackguard") return;

    var toggleBtn = document.getElementById("sg-demo-toggle");
    var replayBtn = document.getElementById("sg-demo-replay");
    var clockEl = document.getElementById("sg-demo-clock");
    var schedule = [
      { step: 1, ms: 0, label: "0:00 / 0:20" },
      { step: 2, ms: 2500, label: "0:03 / 0:20" },
      { step: 3, ms: 5500, label: "0:06 / 0:20" },
      { step: 4, ms: 8500, label: "0:09 / 0:20" },
      { step: 5, ms: 11500, label: "0:12 / 0:20" },
      { step: 6, ms: 15000, label: "0:15 / 0:20" },
      { step: 7, ms: 17500, label: "0:18 / 0:20" }
    ];
    var totalMs = 20000;
    var reducedMotion =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    var currentIndex = schedule.length - 1;
    var isPaused = reducedMotion;
    var timerId = null;

    function clearTimer() {
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
    }

    function applyStep(idx) {
      currentIndex = idx;
      var item = schedule[idx];
      shell.setAttribute("data-step", String(item.step));
      if (clockEl) {
        clockEl.textContent = idx === schedule.length - 1 && isPaused ? "0:20 / 0:20" : item.label;
      }
    }

    function syncToggleUi() {
      if (!toggleBtn) return;
      toggleBtn.textContent = isPaused ? "Play" : "Pause";
      toggleBtn.setAttribute("aria-pressed", isPaused ? "true" : "false");
    }

    function queueNext() {
      clearTimer();
      if (isPaused) return;
      var nextIdx = (currentIndex + 1) % schedule.length;
      var delay =
        nextIdx === 0
          ? totalMs - schedule[currentIndex].ms
          : schedule[nextIdx].ms - schedule[currentIndex].ms;
      timerId = window.setTimeout(function () {
        applyStep(nextIdx);
        queueNext();
      }, Math.max(400, delay));
    }

    shell.classList.add("is-animated");
    if (reducedMotion) {
      applyStep(schedule.length - 1);
      syncToggleUi();
    } else {
      applyStep(0);
      syncToggleUi();
      queueNext();
    }

    if (toggleBtn) {
      toggleBtn.addEventListener("click", function () {
        isPaused = !isPaused;
        syncToggleUi();
        if (isPaused) {
          clearTimer();
        } else {
          if (currentIndex === schedule.length - 1) {
            applyStep(0);
          }
          queueNext();
        }
      });
    }

    if (replayBtn) {
      replayBtn.addEventListener("click", function () {
        isPaused = false;
        syncToggleUi();
        applyStep(0);
        queueNext();
      });
    }
  }

  function initSampleAuditTabs() {
    if (typeof document === "undefined" || typeof document.querySelectorAll !== "function") return;
    var tabs = document.querySelectorAll("[data-sa-tab]");
    if (!tabs || tabs.length === 0) return;
    function activate(targetKey) {
      for (var i = 0; i < tabs.length; i++) {
        var btn = tabs[i];
        var active = btn.getAttribute("data-sa-tab") === targetKey;
        btn.setAttribute("aria-selected", active ? "true" : "false");
        btn.tabIndex = active ? 0 : -1;
        var panelId = btn.getAttribute("aria-controls");
        var panel = panelId ? document.getElementById(panelId) : null;
        if (panel) panel.hidden = !active;
      }
    }
    for (var j = 0; j < tabs.length; j++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          activate(btn.getAttribute("data-sa-tab"));
        });
      })(tabs[j]);
    }
  }

  var activeDiscountCode = getActiveDiscountCode();
  window.StackGuardConversion = {
    getActiveDiscountCode: getActiveDiscountCode,
    appendDiscountCode: appendDiscountCode,
    propagateDiscountCodeToPolarLinks: propagateDiscountCodeToPolarLinks
  };
  propagateDiscountCodeToPolarLinks(activeDiscountCode);
  initStackGuardDemo();
  initSampleAuditTabs();

  var api = window.StackGuardScanner;
  if (!api || typeof api.scanConfig !== "function") {
    return;
  }

  var inputEl = document.getElementById("scanner-input");
  var modeEl = document.getElementById("scanner-mode");
  var runBtn = document.getElementById("scanner-run");
  var clearBtn = document.getElementById("scanner-clear");
  var summaryEl = document.getElementById("scanner-summary");
  var resultsEl = document.getElementById("scanner-results");
  var proPreviewEl = document.getElementById("scanner-pro-preview");
  var sampleButtons = document.querySelectorAll("[data-sample]");

  if (!inputEl || !modeEl || !summaryEl || !resultsEl) {
    return;
  }

  var activePreviewTab = "sarif";
  var lastReport = null;

  var scannerSection = document.getElementById("scanner");
  var defaultSample =
    (scannerSection && scannerSection.getAttribute("data-default-sample")) || "mcp";
  var defaultMode =
    (scannerSection && scannerSection.getAttribute("data-default-mode")) || "auto";

  var SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

  function buildSarifPreview(report) {
    var findings = (report.findings || []).slice(0, 6);
    var results = [];
    for (var i = 0; i < findings.length; i++) {
      var f = findings[i];
      var lvl = f.severity === "error" ? "error" : f.severity === "warning" ? "warning" : "note";
      var tags = ["security", f.category || report.targetType];
      if (f.compliance && f.compliance.cwe) tags.push(f.compliance.cwe);
      if (f.compliance && f.compliance.soc2 && f.compliance.soc2[0]) tags.push("SOC2:" + f.compliance.soc2[0]);
      if (f.compliance && f.compliance.dora && f.compliance.dora[0]) tags.push("DORA:" + f.compliance.dora[0]);
      results.push({
        ruleId: f.ruleId,
        level: lvl,
        message: { text: f.message },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: report.virtualFile },
              region: {
                startLine: Math.max(1, f.line || 1),
                startColumn: Math.max(1, f.column || 1)
              }
            }
          }
        ],
        properties: {
          tags: tags,
          remediation: f.remediation
        }
      });
    }
    var sarifObj = {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "StackGuard",
              version: "0.4.4",
              informationUri: "https://stackguard.oriancy.com/"
            }
          },
          results: results
        }
      ]
    };
    var out = JSON.stringify(sarifObj, null, 2);
    if ((report.findings || []).length > 6) {
      out += "\n// ... +" + (report.findings.length - 6) + " additional finding(s) exported by stackguard-cli --format sarif";
    }
    return out;
  }

  var PREVIEW_LINE_LIMIT = 3;
  var POLAR_SOLO_URL = "/go/solo?s=sg-scanner";
  var POLAR_TEAM_URL = "/go/team?s=sg-scanner";

  function slicePreviewLines(fullText, maxLines) {
    var allLines = String(fullText || "").split("\n");
    var visible = allLines.slice(0, maxLines);
    var hiddenCount = Math.max(0, allLines.length - visible.length);
    return {
      previewText: visible.join("\n"),
      totalLines: allLines.length,
      hiddenLines: hiddenCount
    };
  }

  function buildCompliancePreview(report) {
    var findings = report.findings || [];
    var errors = 0;
    var warnings = 0;
    var soc2Set = {};
    var isoSet = {};
    var doraSet = {};
    for (var i = 0; i < findings.length; i++) {
      var f = findings[i];
      if (f.severity === "error") errors++;
      else if (f.severity === "warning") warnings++;
      if (f.compliance) {
        var j;
        if (f.compliance.soc2) for (j = 0; j < f.compliance.soc2.length; j++) soc2Set[f.compliance.soc2[j]] = true;
        if (f.compliance.iso27001) for (j = 0; j < f.compliance.iso27001.length; j++) isoSet[f.compliance.iso27001[j]] = true;
        if (f.compliance.dora) for (j = 0; j < f.compliance.dora.length; j++) doraSet[f.compliance.dora[j]] = true;
      }
    }
    var lines = [
      "# StackGuard Compliance & Security Audit Report — " + report.virtualFile + " (" + String(report.targetType).toUpperCase() + ")",
      "- Health Score: " + report.score + " / 100 | Blocking Errors: " + errors + " | Warnings: " + warnings + " | Engine: StackGuard Pro v0.4.4 (0 bytes egress)",
      "- Controls Mapped: SOC 2 (" + (Object.keys(soc2Set).sort().join(", ") || "PASS") + ") · ISO 27001 (" + (Object.keys(isoSet).sort().join(", ") || "PASS") + ") · DORA (" + (Object.keys(doraSet).sort().join(", ") || "PASS") + ")",
      "",
      "## Findings & Remediation",
      "| Rule | Severity | Line | Remediation |",
      "|---|---|---:|---|"
    ];
    var cap = Math.min(findings.length, 5);
    for (var k = 0; k < cap; k++) {
      var item = findings[k];
      lines.push(
        "| `" + item.ruleId + "` | " + String(item.severity).toUpperCase() + " | " + item.line + " | " + item.remediation + " |"
      );
    }
    if (findings.length === 0) {
      lines.push("| PASS | INFO | - | 0 security violations detected across " + report.ruleCountEvaluated + " rules. |");
    } else if (findings.length > cap) {
      lines.push("| ... | ... | - | +" + (findings.length - cap) + " additional rows in full CLI Markdown + HTML report |");
    }
    lines.push("");
    lines.push("---");
    lines.push("Tamper-Evident Seal: SHA-256 computed locally by `stackguard-cli --format markdown` & `generate-audit-report.mjs`.");
    return lines.join("\n");
  }

  function buildCiGatePreview() {
    return [
      "# Included in StackGuard Pro Pack v0.4.4: ci/github-actions-stackguard-sarif.yml",
      "# 100% SHA-pinned · StackGuard 100/100 (0 findings) · 1 single Polar validation per run",
      "name: StackGuard Security Gate (SARIF 2.1.0)",
      "on:",
      "  push: { branches: [main] }",
      "  workflow_dispatch:",
      "concurrency:",
      "  group: stackguard-${{ github.workflow }}-${{ github.ref }}",
      "  cancel-in-progress: true",
      "permissions:",
      "  contents: read",
      "jobs:",
      "  stackguard:",
      "    runs-on: ubuntu-latest",
      "    timeout-minutes: 10",
      "    permissions:",
      "      contents: read",
      "      security-events: write",
      "    steps:",
      "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2",
      "        with: { persist-credentials: false }",
      "      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d3fdee5af # v4.1.0",
      "        with: { node-version: '20' }",
      "      - name: Single-Pass Audit (SARIF + SOC 2/DORA Dossier + PR Gate)",
      "        env:",
      "          STACKGUARD_LICENSE_KEY: ${{ secrets.STACKGUARD_LICENSE_KEY }}",
      "        run: |",
      "          node ./tools/stackguard-cli.js . \\",
      "            --sarif-out stackguard.sarif \\",
      "            --markdown-out stackguard-compliance.md \\",
      "            --fail-on error",
      "      - if: always()",
      "        uses: github/codeql-action/upload-sarif@48ab28a6f5dbc2a99bf1e0131198dd8f1df78169 # v3.28.0",
      "        with: { sarif_file: stackguard.sarif }"
    ].join("\n");
  }

  function renderProPreview(report) {
    if (!proPreviewEl) return;
    clearChildren(proPreviewEl);
    if (!report || report.targetType === "unknown") {
      proPreviewEl.hidden = true;
      return;
    }
    proPreviewEl.hidden = false;
    lastReport = report;

    var head = el("div", "pro-preview-head");
    var titleWrap = el("div");
    titleWrap.appendChild(el("h3", "", "Pro Export Preview (First 3 Lines) — SARIF 2.1.0 & Compliance Pack"));
    titleWrap.appendChild(
      el(
        "p",
        "pro-preview-sub",
        "Browser diagnostics below stay 100% free and instant. Full SARIF 2.1.0 exports, SHA-256 SOC 2 / ISO 27001 / DORA Markdown dossiers, and SHA-pinned GitHub Actions PR gates are unlocked with StackGuard Pro."
      )
    );
    head.appendChild(titleWrap);
    proPreviewEl.appendChild(head);

    var tabs = el("div", "pro-preview-tabs");
    tabs.setAttribute("role", "tablist");
    var tabDefs = [
      { id: "sarif", label: "SARIF 2.1.0 Export" },
      { id: "compliance", label: "SOC 2 / ISO 27001 / DORA Markdown" },
      { id: "ci", label: "GitHub Actions PR Gate (.yml)" }
    ];

    var fullCodeText =
      activePreviewTab === "sarif"
        ? buildSarifPreview(report)
        : activePreviewTab === "compliance"
          ? buildCompliancePreview(report)
          : buildCiGatePreview();
    var sliced = slicePreviewLines(fullCodeText, PREVIEW_LINE_LIMIT);

    for (var t = 0; t < tabDefs.length; t++) {
      (function (def) {
        var btn = el("button", "pro-tab-btn" + (activePreviewTab === def.id ? " is-active" : ""), def.label);
        btn.type = "button";
        btn.setAttribute("role", "tab");
        btn.setAttribute("aria-selected", activePreviewTab === def.id ? "true" : "false");
        btn.setAttribute("data-pro-tab", def.id);
        btn.addEventListener("click", function () {
          activePreviewTab = def.id;
          renderProPreview(lastReport);
        });
        tabs.appendChild(btn);
      })(tabDefs[t]);
    }
    proPreviewEl.appendChild(tabs);

    var pre = el("pre", "pro-preview-code", sliced.previewText);
    pre.tabIndex = 0;
    pre.setAttribute("data-testid", "pro-preview-code");
    proPreviewEl.appendChild(pre);

    var gateBox = el("div", "pro-gate-box");
    gateBox.setAttribute("data-testid", "pro-export-gate");

    var findingCount = (report.findings || []).length;
    var gateMeta = el("div", "pro-gate-meta");
    var gateSummary = el("span");
    gateSummary.appendChild(el("span", "pro-gate-badge", "Pro Export"));
    var summaryCopy =
      activePreviewTab === "sarif"
        ? "Showing first " + PREVIEW_LINE_LIMIT + " of " + sliced.totalLines + " SARIF 2.1.0 lines (" + findingCount + " findings for " + report.virtualFile + "). +" + sliced.hiddenLines + " lines locked in browser preview."
        : activePreviewTab === "compliance"
          ? "Showing first " + PREVIEW_LINE_LIMIT + " of " + sliced.totalLines + " Compliance Markdown lines (" + findingCount + " mapped findings + SHA-256 seal). +" + sliced.hiddenLines + " lines locked in browser preview."
          : "Showing first " + PREVIEW_LINE_LIMIT + " of " + sliced.totalLines + " GitHub Actions PR Gate lines (SHA-pinned SARIF upload). +" + sliced.hiddenLines + " lines locked in browser preview.";
    gateSummary.appendChild(document.createTextNode(summaryCopy));
    gateMeta.appendChild(gateSummary);
    gateBox.appendChild(gateMeta);

    var actions = el("div", "pro-gate-actions");
    var teamLink = el("a", "btn btn-primary btn-sm", "Pro Team (10 seats) — $39.20 Founding (-20% · reg. $49)");
    teamLink.href = appendDiscountCode(POLAR_TEAM_URL, activeDiscountCode || "FOUNDING");
    teamLink.rel = "noopener";
    teamLink.setAttribute("data-cta", "scanner-unlock-pro-team-founding");
    actions.appendChild(teamLink);

    var soloLink = el("a", "btn btn-secondary btn-sm", "Unlock Full SARIF & Compliance Pack — $29");
    soloLink.href = appendDiscountCode(POLAR_SOLO_URL, activeDiscountCode);
    soloLink.rel = "noopener";
    soloLink.setAttribute("data-cta", "scanner-unlock-pro-29");
    actions.appendChild(soloLink);

    var sampleReportLink = el("a", "btn btn-secondary btn-sm", "Inspect Sample HTML/PDF Audit Report");
    sampleReportLink.href = "/sample-audit-report.html";
    sampleReportLink.setAttribute("data-cta", "scanner-sample-report");
    actions.appendChild(sampleReportLink);
    gateBox.appendChild(actions);

    gateBox.appendChild(
      el(
        "p",
        "pro-gate-guarantee",
        "One-time payment via Polar.sh (no subscription) · Instant MoR VAT invoice · 14-day money-back guarantee · Includes offline CLI, IDE extension & CI workflows."
      )
    );
    proPreviewEl.appendChild(gateBox);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === "string") node.textContent = text;
    return node;
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function setActiveSampleButton(sampleKey) {
    for (var i = 0; i < sampleButtons.length; i++) {
      var btn = sampleButtons[i];
      var isMatch = btn.getAttribute("data-sample") === sampleKey;
      btn.setAttribute("aria-pressed", isMatch ? "true" : "false");
      if (isMatch) {
        btn.classList.add("is-active");
      } else {
        btn.classList.remove("is-active");
      }
    }
  }

  function renderReport(report, rawInput) {
    clearChildren(summaryEl);
    clearChildren(resultsEl);

    if (!rawInput.trim()) {
      renderProPreview(null);
      var emptyMsg = el(
        "div",
        "scanner-empty",
        "Paste an mcp.json, n8n workflow JSON, docker-compose.yml, Caddyfile, or traefik.yml above—or click a sample button—to audit it locally in your browser."
      );
      resultsEl.appendChild(emptyMsg);
      return;
    }

    if (report.targetType === "unknown") {
      renderProPreview(null);
      var unknownBox = el(
        "div",
        "scanner-empty",
        "Could not auto-detect file format. Select MCP, n8n, Docker Compose, or Reverse Proxy (Caddyfile / Traefik) from the format selector, or paste a valid config."
      );
      resultsEl.appendChild(unknownBox);
      return;
    }

    renderProPreview(report);

    // Summary metrics bar
    var riskClass = "risk-" + report.riskLabel.toLowerCase();

    var scoreCell = el("div", "summary-metric");
    var scoreVal = el("div", "metric-val " + riskClass, String(report.riskScore) + "/100");
    scoreVal.setAttribute("data-testid", "scanner-risk-score");
    scoreCell.appendChild(scoreVal);
    scoreCell.appendChild(el("div", "metric-lbl", "Risk score (" + report.riskLabel + ")"));
    summaryEl.appendChild(scoreCell);

    var countCell = el("div", "summary-metric");
    var countVal = el("div", "metric-val", String(report.counts.total));
    countVal.setAttribute("data-testid", "scanner-finding-count");
    countCell.appendChild(countVal);
    countCell.appendChild(
      el(
        "div",
        "metric-lbl",
        report.targetType.toUpperCase() + " findings (" + report.ruleCountEvaluated + " rules)"
      )
    );
    summaryEl.appendChild(countCell);

    var speedCell = el("div", "summary-metric");
    speedCell.appendChild(el("div", "metric-val", report.durationMs.toFixed(2) + " ms"));
    speedCell.appendChild(el("div", "metric-lbl", "Local AST scan time"));
    summaryEl.appendChild(speedCell);

    var egressCell = el("div", "summary-metric");
    egressCell.appendChild(el("div", "metric-val risk-clean", "0 bytes"));
    egressCell.appendChild(el("div", "metric-lbl", "Sent to server"));
    summaryEl.appendChild(egressCell);

    // Severity breakdown pills
    var pillBar = el("div", "severity-pills");
    for (var p = 0; p < SEVERITY_ORDER.length; p++) {
      var lvl = SEVERITY_ORDER[p];
      var cnt = report.counts[lvl];
      var pill = el(
        "span",
        "sev-pill sev-" + lvl.toLowerCase() + (cnt === 0 ? " is-zero" : ""),
        lvl + ": " + cnt
      );
      pill.setAttribute("data-testid", "count-" + lvl.toLowerCase());
      pillBar.appendChild(pill);
    }
    resultsEl.appendChild(pillBar);

    // 1-click Copy README Badge & PR Security Summary (PLG viral loop, 0 egress)
    var shareBar = el("div", "plg-share-bar");
    shareBar.setAttribute("style", "display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:12px 0 16px;");
    var copyBadgePrBtn = el("button", "btn btn-secondary btn-sm", "Copy README Badge & PR Security Summary");
    copyBadgePrBtn.type = "button";
    copyBadgePrBtn.id = "sg-copy-pr-badge";
    var copyBadgeStatus = el("span", "status-msg", "");
    copyBadgeStatus.setAttribute("aria-live", "polite");
    copyBadgeStatus.setAttribute("style", "font-size:0.84rem;color:var(--ink-muted,#4b5563);");
    copyBadgePrBtn.addEventListener("click", function () {
      var badgeColor = report.counts.CRITICAL === 0 && report.counts.HIGH === 0 ? "16a34a" : "d97706";
      var badgeMsg = report.counts.CRITICAL === 0 ? "0%20critical" : report.counts.CRITICAL + "%20critical";
      var topFinding = report.findings && report.findings[0]
        ? report.findings[0].ruleId + " — " + report.findings[0].title
        : "0 issues detected across " + report.ruleCountEvaluated + " rules";
      var md = [
        "[![StackGuard Audited](https://img.shields.io/badge/StackGuard-" + badgeMsg + "-" + badgeColor + ")](https://stackguard.oriancy.com?utm_source=github&utm_medium=readme_badge)",
        "",
        "### StackGuard Local Security Summary (" + report.targetType.toUpperCase() + ") — Risk Score " + report.riskScore + "/100 (" + report.riskLabel + ")",
        "| Severity | Count | Key Finding |",
        "| --- | ---: | --- |",
        "| Critical | " + report.counts.CRITICAL + " | " + (report.counts.CRITICAL > 0 ? topFinding : "None") + " |",
        "| High | " + report.counts.HIGH + " | " + (report.counts.HIGH > 0 && report.counts.CRITICAL === 0 ? topFinding : "—") + " |",
        "| Medium / Low | " + (report.counts.MEDIUM + report.counts.LOW) + " | " + report.ruleCountEvaluated + " static rules evaluated locally |",
        "",
        "*Audited 100% locally (0 bytes uploaded) with [StackGuard](https://stackguard.oriancy.com?utm_source=pr_comment) · [Full 74-Rule Catalog](https://stackguard.oriancy.com/rules.html)*"
      ].join("\n");
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(md).then(function () {
          copyBadgeStatus.textContent = "Copied README badge & PR Security Summary Markdown to clipboard.";
        }, function () {
          copyBadgeStatus.textContent = "Clipboard unavailable — copy from console or allow clipboard permission.";
        });
      }
    });
    shareBar.appendChild(copyBadgePrBtn);
    shareBar.appendChild(copyBadgeStatus);
    resultsEl.appendChild(shareBar);

    if (report.counts.total === 0) {
      var cleanCard = el("div", "scanner-clean");
      cleanCard.appendChild(
        el("strong", "", "0 issues detected across " + report.ruleCountEvaluated + " " + report.targetType.toUpperCase() + " rules.")
      );
      cleanCard.appendChild(
        el(
          "p",
          "",
          "Health score: 100/100. No hardcoded secrets, insecure exposure, or missing hardening controls matched in this config."
        )
      );
      resultsEl.appendChild(cleanCard);
      return;
    }

    // Grouped findings by CRITICAL -> HIGH -> MEDIUM -> LOW
    for (var s = 0; s < SEVERITY_ORDER.length; s++) {
      var level = SEVERITY_ORDER[s];
      var items = report.grouped[level];
      if (!items || items.length === 0) continue;

      var group = el("section", "finding-group");
      group.setAttribute("data-severity", level);

      var groupHeading = el("h3", "group-heading");
      groupHeading.appendChild(el("span", "sev-badge sev-" + level.toLowerCase(), level));
      groupHeading.appendChild(
        el("span", "group-count", items.length + (items.length === 1 ? " finding" : " findings"))
      );
      group.appendChild(groupHeading);

      var list = el("div", "finding-list");
      for (var j = 0; j < items.length; j++) {
        var f = items[j];
        var card = el("article", "finding-card");

        var head = el("div", "finding-head");
        var leftMeta = el("div", "finding-meta");
        leftMeta.appendChild(el("code", "rule-id", f.ruleId));
        leftMeta.appendChild(el("span", "line-loc", report.virtualFile + ":" + f.line + ":" + f.column));
        leftMeta.appendChild(
          el("span", "tier-tag tier-" + f.tier, f.tier === "free" ? "Free rule" : "Pro rule")
        );
        head.appendChild(leftMeta);

        if (f.compliance) {
          var compWrap = el("div", "compliance-tags");
          if (f.compliance.cwe) compWrap.appendChild(el("span", "comp-tag", f.compliance.cwe));
          if (f.compliance.soc2 && f.compliance.soc2.length) {
            compWrap.appendChild(el("span", "comp-tag", "SOC 2 " + f.compliance.soc2[0]));
          }
          if (f.compliance.iso27001 && f.compliance.iso27001.length) {
            compWrap.appendChild(el("span", "comp-tag", "ISO " + f.compliance.iso27001[0]));
          }
          if (f.compliance.dora && f.compliance.dora.length) {
            compWrap.appendChild(el("span", "comp-tag", "DORA " + f.compliance.dora[0]));
          }
          head.appendChild(compWrap);
        }

        card.appendChild(head);
        card.appendChild(el("div", "finding-msg", f.message));

        if (f.snippet) {
          var snip = el("pre", "finding-snippet");
          snip.tabIndex = 0;
          snip.textContent = "Line " + f.line + " | " + f.snippet;
          card.appendChild(snip);
        }

        var rem = el("div", "finding-fix");
        rem.appendChild(el("strong", "", "Recommended fix: "));
        rem.appendChild(document.createTextNode(f.remediation));
        card.appendChild(rem);

        if (f.quickFix && f.quickFix.title) {
          var qf = el("div", "finding-qf");
          qf.appendChild(el("span", "qf-label", "IDE 1-Click Quick Fix"));
          qf.appendChild(document.createTextNode(" " + f.quickFix.title));
          card.appendChild(qf);
        }

        list.appendChild(card);
      }

      group.appendChild(list);
      resultsEl.appendChild(group);
    }
  }

  function runScan() {
    var text = inputEl.value || "";
    var mode = modeEl.value || "auto";
    var report = api.scanConfig(text, mode);
    window.StackGuardHandoff?.update(report);
    renderReport(report, text);
  }

  function loadSample(sampleKey) {
    var payload = api.SAMPLE_PAYLOADS[sampleKey];
    if (!payload) return;
    inputEl.value = payload.content;
    modeEl.value = defaultMode !== "auto" && payload.mode === defaultMode ? defaultMode : "auto";
    setActiveSampleButton(sampleKey);
    runScan();
  }

  for (var i = 0; i < sampleButtons.length; i++) {
    (function (btn) {
      btn.addEventListener("click", function () {
        loadSample(btn.getAttribute("data-sample"));
      });
    })(sampleButtons[i]);
  }

  var debounceTimer = null;
  inputEl.addEventListener("input", function () {
    setActiveSampleButton("");
    if (debounceTimer) window.clearTimeout(debounceTimer);
    debounceTimer = window.setTimeout(runScan, 80);
  });

  modeEl.addEventListener("change", runScan);

  if (runBtn) {
    runBtn.addEventListener("click", runScan);
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", function () {
      inputEl.value = "";
      modeEl.value = defaultMode;
      setActiveSampleButton("");
      runScan();
      inputEl.focus();
    });
  }

  // Dynamic local checklist enrichment for waitlist.js v2 (0 bytes uploaded)
  window.OriancyUnlockProviders = window.OriancyUnlockProviders || {};
  window.OriancyUnlockProviders.stackguard = function (ctx) {
    var base = ctx.defaultPack.buildMarkdown();
    if (!lastReport) {
      return base + "\n\n---\nPrepared locally for: " + ctx.email + "\n";
    }
    var seen = {};
    var rules = [];
    var findings = lastReport.findings || [];
    for (var idx = 0; idx < findings.length && rules.length < 10; idx++) {
      var rid = findings[idx].ruleId;
      if (!seen[rid]) {
        seen[rid] = true;
        rules.push(rid);
      }
    }
    var summaryBlock = [
      "## Your Local Browser Scan Snapshot (0 Bytes Uploaded)",
      "- **Target**: " + lastReport.virtualFile + " (" + String(lastReport.targetType).toUpperCase() + ")",
      "- **Risk Score**: " + lastReport.riskScore + "/100 (" + lastReport.riskLabel + ") · " + lastReport.counts.total + " finding(s)",
      "- **Triggered Rules**: " + (rules.length > 0 ? rules.join(", ") : "None (PASS)"),
      "",
    ].join("\n");
    return summaryBlock + base + "\n\n---\nPrepared locally for: " + ctx.email + "\n";
  };

  // Load realistic vulnerable sample on initial render so visitors see real output immediately
  loadSample(defaultSample);
})();
