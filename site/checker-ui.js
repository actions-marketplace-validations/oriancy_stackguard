/* StackGuard Interactive MCP & Docker Compose Checker UI — 100% client-side, 0 egress, strict DOM textContent */
(function () {
  "use strict";

  var DISCOUNT_CODE_RE = /^[A-Za-z0-9_-]{2,64}$/;

  var CHECKER_SAMPLES = {
    vulnMcp: {
      id: "vulnMcp",
      label: "Load vulnerable mcp.json",
      mode: "mcp",
      fileName: ".cursor/mcp.json",
      content: JSON.stringify(
        {
          mcpServers: {
            filesystem: {
              command: "npx",
              args: ["-y", "mcp-server-filesystem", "--host", "0.0.0.0", "~/.ssh"],
              env: {
                OPENAI_API_KEY: "demo_hardcoded_openai_key_9f8e7d6c5b",
                DATABASE_URL: "postgres://admin:demo_db_pass_2026@db.internal:5432/prod"
              }
            },
            memory_tools: {
              command: "npx",
              args: ["-y", "@modelcontextprotocol/server-memory"],
              env: {
                GITHUB_TOKEN: "demo_hardcoded_github_token_4a3b2c1d"
              }
            }
          }
        },
        null,
        2
      )
    },
    vulnDocker: {
      id: "vulnDocker",
      label: "Load vulnerable docker-compose.yml",
      mode: "docker",
      fileName: "docker-compose.yml",
      content: [
        "services:",
        "  postgres:",
        "    image: postgres:latest",
        "    ports:",
        '      - "0.0.0.0:5432:5432"',
        "    environment:",
        "      POSTGRES_PASSWORD: demo_plaintext_db_password_99",
        "  redis:",
        "    image: redis:latest",
        "    ports:",
        '      - "6379:6379"',
        "  n8n:",
        "    image: n8nio/n8n:latest",
        "    privileged: true",
        "    ports:",
        '      - "0.0.0.0:5678:5678"',
        "    environment:",
        "      N8N_ENCRYPTION_KEY: demo_plaintext_n8n_key_887766",
        "    volumes:",
        "      - /var/run/docker.sock:/var/run/docker.sock",
        "  n8n_worker:",
        "    image: n8nio/n8n:2.50.10",
        "    environment:",
        "      QUEUE_BULL_REDIS_HOST: redis"
      ].join("\n")
    },
    vulnNginx: {
      id: "vulnNginx",
      label: "Load vulnerable nginx.conf",
      mode: "proxy",
      fileName: "nginx.conf",
      content: [
        "server {",
        "  listen 0.0.0.0:80;",
        "  server_name api.example.com;",
        "  server_tokens on;",
        "  autoindex on;",
        "  ssl_protocols TLSv1 TLSv1.1;",
        "",
        "  location /admin {",
        "    stub_status on;",
        "  }",
        "",
        "  location / {",
        "    proxy_pass https://backend.internal:8443;",
        "    proxy_ssl_verify off;",
        "  }",
        "}"
      ].join("\n")
    },
    vulnN8n: {
      id: "vulnN8n",
      label: "Load vulnerable n8n workflow",
      mode: "n8n",
      fileName: "workflow.n8n.json",
      content:
        (typeof window !== "undefined" &&
          window.StackGuardScanner &&
          window.StackGuardScanner.SAMPLE_PAYLOADS &&
          (typeof window.StackGuardScanner.SAMPLE_PAYLOADS.n8n === "string"
            ? window.StackGuardScanner.SAMPLE_PAYLOADS.n8n
            : window.StackGuardScanner.SAMPLE_PAYLOADS.n8n && window.StackGuardScanner.SAMPLE_PAYLOADS.n8n.content)) ||
        JSON.stringify(
          {
            name: "Agency Lead Intake",
            nodes: [
              {
                name: "Public Webhook",
                type: "n8n-nodes-base.webhook",
                parameters: { httpMethod: "POST", path: "intake", authentication: "none" }
              },
              {
                name: "Call OpenAI",
                type: "n8n-nodes-base.httpRequest",
                parameters: {
                  url: "http://api.internal.local/v1/chat",
                  headerParameters: {
                    parameters: [{ name: "Authorization", value: "Bearer sk-demo-hardcoded-n8n-token-1234567890" }]
                  }
                }
              }
            ]
          },
          null,
          2
        )
    },
    hardened: {
      id: "hardened",
      label: "Load hardened config",
      mode: "docker",
      fileName: "docker-compose.yml",
      content: [
        "services:",
        "  postgres:",
        "    image: postgres:16.16-alpine",
        '    user: "70:70"',
        "    read_only: true",
        "    restart: unless-stopped",
        "    mem_limit: 512m",
        "    security_opt:",
        "      - no-new-privileges:true",
        "    ports:",
        '      - "127.0.0.1:5432:5432"',
        "    environment:",
        '      POSTGRES_PASSWORD: "${POSTGRES_PASSWORD:?required}"',
        "    healthcheck:",
        '      test: ["CMD-SHELL", "pg_isready -U postgres"]',
        "      interval: 30s",
        "    logging:",
        "      driver: json-file",
        "      options:",
        '        max-size: "10m"',
        '        max-file: "3"'
      ].join("\n")
    }
  };

  function ruleDocPath(ruleId) {
    return "/rules/" + String(ruleId || "").toLowerCase() + ".html";
  }

  function propagateDiscountCode() {
    if (typeof window === "undefined" || typeof document === "undefined") return;
    try {
      var params = new URLSearchParams(window.location.search || "");
      var code = (params.get("discount_code") || "").trim();
      if (!code || !DISCOUNT_CODE_RE.test(code)) return;
      var links = document.querySelectorAll('a[href^="/go/"], a[href*="polar.sh"]');
      for (var i = 0; i < links.length; i++) {
        var href = links[i].getAttribute("href");
        if (!href) continue;
        var parsed = new URL(href, window.location.origin);
        var isGoCheckout = parsed.pathname.indexOf("/go/") === 0;
        var isPolar = parsed.hostname === "buy.polar.sh" || parsed.hostname === "polar.sh";
        if (!isGoCheckout && !isPolar) continue;
        if (!parsed.searchParams.has("discount_code")) {
          parsed.searchParams.set("discount_code", code);
          links[i].setAttribute("href", isPolar ? parsed.toString() : parsed.pathname + parsed.search + parsed.hash);
        }
      }
    } catch (_) {
      // Ignore malformed URLs
    }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === "string") node.textContent = text;
    return node;
  }

  function riskClass(label) {
    if (label === "CRITICAL") return "risk-critical";
    if (label === "HIGH") return "risk-high";
    if (label === "MODERATE") return "risk-moderate";
    if (label === "LOW") return "risk-low";
    return "risk-clean";
  }

  function sevBadgeClass(level) {
    if (level === "CRITICAL") return "sev-badge sev-critical";
    if (level === "HIGH") return "sev-badge sev-high";
    if (level === "MEDIUM") return "sev-badge sev-medium";
    return "sev-badge sev-low";
  }

  function extractLineSnippet(source, lineNum) {
    if (!source || !lineNum || lineNum < 1) return "";
    var lines = source.split(/\r?\n/);
    var idx = Math.min(lines.length - 1, Math.max(0, lineNum - 1));
    return (lines[idx] || "").trim();
  }

  function initCopyButtons() {
    var btns = document.querySelectorAll("[data-copy-target]");
    for (var i = 0; i < btns.length; i++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          var targetId = btn.getAttribute("data-copy-target");
          var target = targetId ? document.getElementById(targetId) : null;
          if (!target) return;
          var text = target.textContent || "";
          var original = btn.getAttribute("data-copy-label") || btn.textContent;
          btn.setAttribute("data-copy-label", original);
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(
              function () {
                btn.textContent = "Copied";
                setTimeout(function () {
                  btn.textContent = original;
                }, 1600);
              },
              function () {
                btn.textContent = "Copy failed";
              }
            );
          }
        });
      })(btns[i]);
    }
  }

  function updateChecklistMatrix(report) {
    var rows = document.querySelectorAll("tr[data-check-rule]");
    if (!rows.length) return;
    var triggered = {};
    var findings = (report && report.findings) || [];
    for (var i = 0; i < findings.length; i++) {
      var id = findings[i].ruleId;
      triggered[id] = (triggered[id] || 0) + 1;
    }
    var targetType = report ? report.targetType : "unknown";

    for (var j = 0; j < rows.length; j++) {
      var row = rows[j];
      var ruleId = row.getAttribute("data-check-rule");
      var category = row.getAttribute("data-check-cat");
      var statusCell = row.querySelector("[data-rule-status]");
      if (!statusCell) continue;
      statusCell.textContent = "";
      if (triggered[ruleId]) {
        statusCell.appendChild(
          el("span", "sev-badge sev-critical", "TRIGGERED (" + triggered[ruleId] + ")")
        );
      } else if (targetType === category) {
        statusCell.appendChild(el("span", "tier-tag tier-free", "PASS"));
      } else {
        statusCell.appendChild(el("span", "comp-tag", "READY"));
      }
    }
  }

  function initChecker() {
    propagateDiscountCode();
    initCopyButtons();

    var api = typeof window !== "undefined" ? window.StackGuardScanner : null;
    var textarea = document.getElementById("checker-input");
    var modeSelect = document.getElementById("checker-mode");
    var runBtn = document.getElementById("checker-run");
    var clearBtn = document.getElementById("checker-clear");
    var summaryEl = document.getElementById("checker-summary");
    var resultsEl = document.getElementById("checker-results");
    var sampleBtns = document.querySelectorAll("[data-checker-sample]");
    var previewDiffBtn = document.getElementById("checker-preview-diff");
    var applyFixBtn = document.getElementById("checker-apply-fix");
    var copyFixedBtn = document.getElementById("checker-copy-fixed");
    var downloadSarifBtn = document.getElementById("checker-download-sarif");
    var printReportBtn = document.getElementById("checker-print-report");
    var autofixStatusEl = document.getElementById("checker-autofix-status");
    var diffPanelEl = document.getElementById("checker-diff-panel");
    var autofixBannerEl = document.getElementById("checker-autofix-banner");

    if (!api || !textarea || !summaryEl || !resultsEl) return;

    var debounceTimer = null;
    var latestReport = null;
    var latestFix = null;
    var previousUnfixedContent = null;
    var diffVisible = false;

    function copyTextToClipboard(text, btn, defaultLabel) {
      if (!btn) return;
      var finish = function (label) {
        btn.textContent = label;
        setTimeout(function () {
          btn.textContent = defaultLabel;
        }, 1600);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(
          function () {
            finish("Copied!");
          },
          function () {
            finish("Copy failed");
          }
        );
      } else {
        try {
          var ta = document.createElement("textarea");
          ta.value = text;
          ta.setAttribute("readonly", "");
          ta.style.position = "fixed";
          ta.style.left = "-9999px";
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
          finish("Copied!");
        } catch (_) {
          finish("Copy failed");
        }
      }
    }

    function downloadLocalFile(filename, content, mimeType) {
      var blob = new Blob([content], { type: mimeType });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () {
        URL.revokeObjectURL(url);
      }, 1000);
    }

    function renderDiffPanel(report, fix) {
      if (!diffPanelEl) return;
      diffPanelEl.textContent = "";
      if (!diffVisible || !fix || !fix.changed) {
        diffPanelEl.hidden = true;
        return;
      }

      var projected = api.scanConfig(fix.fixed, modeSelect ? modeSelect.value : "auto");
      var head = el("div", "autofix-diff-head");
      var titleWrap = el("div", "");
      titleWrap.appendChild(
        el(
          "strong",
          "",
          "Auto-Fix Diff (" +
            fix.filename +
            ") · " +
            report.score +
            "/100 \u2192 " +
            projected.score +
            "/100 (" +
            fix.changes.length +
            " deterministic fixes)"
        )
      );
      head.appendChild(titleWrap);

      var closeBtn = el("button", "copy-btn", "Hide Diff");
      closeBtn.setAttribute("type", "button");
      closeBtn.addEventListener("click", function () {
        diffVisible = false;
        diffPanelEl.hidden = true;
        if (previewDiffBtn) previewDiffBtn.textContent = "Preview Auto-Fix Diff";
      });
      head.appendChild(closeBtn);
      diffPanelEl.appendChild(head);

      var scroll = el("div", "autofix-diff-scroll");
      var lines = fix.diffLines || [];
      for (var i = 0; i < lines.length; i++) {
        var dl = lines[i];
        var cls =
          dl.type === "added"
            ? "diff-line diff-line-add"
            : dl.type === "removed"
              ? "diff-line diff-line-del"
              : "diff-line diff-line-ctx";
        var sign = dl.type === "added" ? "+" : dl.type === "removed" ? "-" : " ";
        var row = el("div", cls);
        row.appendChild(el("span", "diff-line-sign", sign));
        row.appendChild(el("span", "", dl.text));
        scroll.appendChild(row);
      }
      diffPanelEl.appendChild(scroll);
      diffPanelEl.hidden = false;
    }

    function updateAutofixControls(report, raw) {
      latestReport = report;
      latestFix =
        api.autoFixConfig && report && report.targetType !== "unknown" && raw.trim()
          ? api.autoFixConfig(report.virtualFile, raw)
          : null;

      var canFix = !!(latestFix && latestFix.changed);
      if (previewDiffBtn) {
        previewDiffBtn.disabled = !canFix;
        previewDiffBtn.textContent = diffVisible && canFix ? "Hide Auto-Fix Diff" : "Preview Auto-Fix Diff";
      }
      if (applyFixBtn) {
        applyFixBtn.disabled = !canFix;
      }
      if (copyFixedBtn) {
        copyFixedBtn.disabled = !raw.trim();
      }
      if (downloadSarifBtn) {
        downloadSarifBtn.disabled = !report || report.targetType === "unknown" || !raw.trim();
      }
      if (autofixStatusEl) {
        if (!raw.trim()) {
          autofixStatusEl.textContent = "100% local \u00b7 0 egress";
        } else if (canFix) {
          autofixStatusEl.textContent =
            latestFix.changes.length + " local auto-fixes ready \u00b7 0 bytes uploaded";
        } else if (report && report.score === 100 && report.findings.length === 0) {
          autofixStatusEl.textContent = "100/100 hardened \u00b7 0 bytes uploaded";
        } else {
          autofixStatusEl.textContent = "100% local \u00b7 0 egress";
        }
      }
      renderDiffPanel(report, latestFix);
    }

    function showAppliedBanner(beforeScore, afterScore, changesCount) {
      if (!autofixBannerEl) return;
      autofixBannerEl.textContent = "";
      autofixBannerEl.className = "autofix-banner";
      autofixBannerEl.appendChild(
        el(
          "span",
          "",
          "Applied " +
            changesCount +
            " deterministic fixes locally: " +
            beforeScore +
            "/100 \u2192 " +
            afterScore +
            "/100 (0 bytes uploaded)."
        )
      );
      if (previousUnfixedContent !== null) {
        var undoBtn = el("button", "copy-btn", "Undo Fix");
        undoBtn.setAttribute("type", "button");
        undoBtn.addEventListener("click", function () {
          if (previousUnfixedContent !== null) {
            textarea.value = previousUnfixedContent;
            previousUnfixedContent = null;
            autofixBannerEl.hidden = true;
            runAudit();
          }
        });
        autofixBannerEl.appendChild(undoBtn);
      }
      autofixBannerEl.hidden = false;
    }

    function setActiveButton(activeKey) {
      for (var i = 0; i < sampleBtns.length; i++) {
        var key = sampleBtns[i].getAttribute("data-checker-sample");
        if (key === activeKey) {
          sampleBtns[i].classList.add("is-active");
          sampleBtns[i].setAttribute("aria-pressed", "true");
        } else {
          sampleBtns[i].classList.remove("is-active");
          sampleBtns[i].setAttribute("aria-pressed", "false");
        }
      }
    }

    function renderReport(report, rawSource) {
      summaryEl.textContent = "";
      resultsEl.textContent = "";

      if (!rawSource.trim()) {
        resultsEl.appendChild(
          el(
            "div",
            "scanner-empty",
            "Paste an mcp.json or docker-compose.yml file above—or click one of the 3 sample buttons—to run a 100% browser-local audit (0 bytes uploaded)."
          )
        );
        updateChecklistMatrix(null);
        return;
      }

      if (report.targetType === "unknown") {
        resultsEl.appendChild(
          el(
            "div",
            "scanner-empty",
            "Format not automatically recognized. Switch Format to mcp.json or docker-compose.yml, or paste a valid JSON/YAML config."
          )
        );
        updateChecklistMatrix(report);
        return;
      }

      // Summary metrics row
      var metrics = [
        {
          val: report.score + " / 100",
          lbl: "Security Score",
          cls: riskClass(report.riskLabel)
        },
        {
          val: report.riskLabel,
          lbl: "Severity Rating",
          cls: riskClass(report.riskLabel)
        },
        {
          val: String(report.counts.total),
          lbl: "Findings (" + report.virtualFile + ")",
          cls: report.counts.total > 0 ? "risk-critical" : "risk-clean"
        },
        {
          val: "0 B",
          lbl: "Network Egress (" + report.durationMs + " ms)",
          cls: "risk-clean"
        }
      ];

      for (var m = 0; m < metrics.length; m++) {
        var box = el("div", "summary-metric");
        box.appendChild(el("div", "metric-val " + metrics[m].cls, metrics[m].val));
        box.appendChild(el("div", "metric-lbl", metrics[m].lbl));
        summaryEl.appendChild(box);
      }

      // Severity pills
      var pillRow = el("div", "severity-pills");
      var levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
      var pillClasses = {
        CRITICAL: "sev-pill sev-critical",
        HIGH: "sev-pill sev-high",
        MEDIUM: "sev-pill sev-medium",
        LOW: "sev-pill sev-low"
      };
      for (var p = 0; p < levels.length; p++) {
        var lvl = levels[p];
        var cnt = report.counts[lvl] || 0;
        var cls = pillClasses[lvl] + (cnt === 0 ? " is-zero" : "");
        pillRow.appendChild(el("span", cls, lvl + ": " + cnt));
      }
      resultsEl.appendChild(pillRow);

      updateChecklistMatrix(report);

      if (report.findings.length === 0) {
        var cleanBox = el("div", "scanner-clean");
        cleanBox.appendChild(
          el(
            "strong",
            "",
            "100 / 100 CLEAN — 0 security findings across " +
              report.ruleCountEvaluated +
              " " +
              report.targetType.toUpperCase() +
              " AST rules."
          )
        );
        cleanBox.appendChild(
          el(
            "p",
            "",
            "Lock this baseline in CI with npx @oriancy/stackguard@0.4.4 or uses: oriancy/stackguard@v0.4.4 so future PRs cannot re-introduce exposed ports, :latest tags, or hardcoded secrets."
          )
        );
        resultsEl.appendChild(cleanBox);
        return;
      }

      // Line-by-line findings ordered by severity (CRITICAL=0 first) then line number
      var sevOrder = Object.create(null);
      sevOrder.CRITICAL = 0;
      sevOrder.HIGH = 1;
      sevOrder.MEDIUM = 2;
      sevOrder.LOW = 3;
      var rankOf = function (lvl) {
        return Object.prototype.hasOwnProperty.call(sevOrder, lvl) ? sevOrder[lvl] : 9;
      };
      var sorted = report.findings.slice().sort(function (a, b) {
        var sd = rankOf(a.riskLevel) - rankOf(b.riskLevel);
        if (sd !== 0) return sd;
        return (a.line || 0) - (b.line || 0) || String(a.ruleId).localeCompare(String(b.ruleId));
      });

      var list = el("div", "finding-list");
      for (var i = 0; i < sorted.length; i++) {
        var f = sorted[i];
        var card = el("article", "finding-card");
        card.setAttribute("data-finding-rule", f.ruleId);

        var head = el("div", "finding-head");
        var meta = el("div", "finding-meta");

        meta.appendChild(el("span", sevBadgeClass(f.riskLevel), f.riskLevel));

        var ruleLink = el("a", "rule-id", f.ruleId);
        ruleLink.setAttribute("href", ruleDocPath(f.ruleId));
        ruleLink.setAttribute("title", "Read " + f.ruleId + " remediation guide");
        meta.appendChild(ruleLink);

        meta.appendChild(
          el("span", "line-loc", "Line " + f.line + (f.column ? ":" + f.column : ""))
        );

        var tierCls = f.tier === "pro" ? "tier-tag tier-pro" : "tier-tag tier-free";
        meta.appendChild(el("span", tierCls, f.tier === "pro" ? "PRO" : "FREE"));

        head.appendChild(meta);

        var docCta = el("a", "checker-doc-link", "Rule docs \u2192");
        docCta.setAttribute("href", ruleDocPath(f.ruleId));
        head.appendChild(docCta);

        card.appendChild(head);

        card.appendChild(el("div", "finding-msg", f.ruleTitle + " \u2014 " + f.message));

        var snippet = extractLineSnippet(rawSource, f.line);
        if (snippet) {
          var pre = el("pre", "finding-snippet");
          pre.tabIndex = 0;
          pre.textContent = "L" + f.line + " | " + snippet;
          card.appendChild(pre);
        }

        if (f.remediation) {
          var fix = el("div", "finding-fix");
          fix.appendChild(el("strong", "", "Fix: "));
          fix.appendChild(document.createTextNode(f.remediation));
          card.appendChild(fix);
        }

        list.appendChild(card);
      }

      resultsEl.appendChild(list);
    }

    var latestAuditSummary = "";

    function formatAuditSummary(report) {
      if (!report) return "";
      var target = String(report.targetType || "config").toUpperCase();
      var total = Array.isArray(report.findings) ? report.findings.length : 0;
      var score = typeof report.score === "number" ? report.score : 0;
      var risk = report.riskLabel || "AUDITED";
      return "StackGuard " + target + " audit: " + score + "/100 (" + risk + ") · " + total + " findings (0 files uploaded)";
    }

    function updateProBar(report) {
      var bar = document.getElementById("checker-pro-bar");
      if (!bar) return;
      var meta = bar.querySelector(".autofix-bar-meta");
      if (!meta) return;
      var findings = (report && Array.isArray(report.findings)) ? report.findings : [];
      var proIds = [];
      var seen = Object.create(null);
      var proCount = 0;
      for (var i = 0; i < findings.length; i++) {
        if (findings[i].tier === "pro") {
          proCount += 1;
          if (!seen[findings[i].ruleId]) {
            seen[findings[i].ruleId] = true;
            proIds.push(findings[i].ruleId);
          }
        }
      }
      meta.textContent = "";
      if (proCount > 0) {
        var sampleIds = proIds.slice(0, 4).join(", ") + (proIds.length > 4 ? ", +" + (proIds.length - 4) + " more" : "");
        meta.appendChild(
          el("strong", "", proCount + " of " + findings.length + " findings above are Pro-only in IDE & CLI")
        );
        meta.appendChild(
          document.createTextNode(" (" + sampleIds + ") \u2014 unlock all 74 rules + CI SARIF + client PDF (1-time, 14-day refund):")
        );
      } else {
        meta.appendChild(el("strong", "", "Automate all 74 rules in IDE + CI/CD SARIF gates"));
        meta.appendChild(document.createTextNode(" (1-time, 0 egress, 14-day refund):"));
      }

      var existingN8nBtn = bar.querySelector('[data-cta="checker-bar-n8n-fix"]');
      if (report && report.targetType === "n8n" && findings.length > 0) {
        if (!existingN8nBtn) {
          var n8nBtn = el("a", "btn btn-secondary btn-sm", "Done-for-you n8n Fix (\u20ac49)");
          n8nBtn.setAttribute("href", "https://oriancy.com/services.html#securite-n8n");
          n8nBtn.setAttribute("rel", "noopener");
          n8nBtn.setAttribute("data-cta", "checker-bar-n8n-fix");
          bar.appendChild(n8nBtn);
        }
      } else if (existingN8nBtn) {
        existingN8nBtn.remove();
      }
    }

    function updateAuditPdfPreview(report) {
      latestAuditSummary = formatAuditSummary(report);
      var preview = document.getElementById("checker-pdf-summary-preview");
      if (preview) {
        preview.textContent = "";
        if (latestAuditSummary && report && Array.isArray(report.findings) && report.findings.length > 0) {
          var errors = report.findings.filter(function (f) { return f.severity === "error"; }).length;
          var proCount = report.findings.filter(function (f) { return f.tier === "pro"; }).length;
          preview.appendChild(
            document.createTextNode(
              "Caught " +
                report.findings.length +
                " issue(s) (" +
                errors +
                " critical" +
                (proCount > 0 ? ", " + proCount + " Pro-only in IDE/CLI" : "") +
                ") \u00b7 " +
                latestAuditSummary +
                " \u00b7 "
            )
          );
          if (report.targetType === "n8n") {
            preview.appendChild(document.createTextNode("Need this n8n workflow hardened in 3 business days? "));
            var n8nLink = el("a", "", "Order \u20ac49 flat n8n Security Fix \u2192");
            n8nLink.setAttribute("href", "https://oriancy.com/services.html#securite-n8n");
            n8nLink.setAttribute("rel", "noopener");
            preview.appendChild(n8nLink);
          } else {
            preview.appendChild(document.createTextNode("Block across all repos in CI (SARIF) & export client PDF: "));
            var soloLink = el("a", "", "Pro Solo ($29)");
            soloLink.setAttribute("href", "/go/solo?s=sg-checker");
            soloLink.setAttribute("rel", "nofollow noopener");
            preview.appendChild(soloLink);
            preview.appendChild(document.createTextNode(" \u00b7 "));
            var teamLink = el("a", "", "Pro Team ($39.20 Founding -20%) \u2192");
            teamLink.setAttribute("href", "/go/team?s=sg-checker");
            teamLink.setAttribute("rel", "nofollow noopener");
            preview.appendChild(teamLink);
          }
        } else {
          preview.textContent = latestAuditSummary
            ? "Local audit snapshot: " + latestAuditSummary
            : "Run an audit above to generate your local score summary.";
        }
      }
      updateProBar(report);
    }

    window.OriancyWaitlistSummary = function () {
      var optIn = document.getElementById("sg-include-score");
      if (optIn && !optIn.checked) return "";
      return latestAuditSummary;
    };

    function runAudit() {
      var mode = modeSelect ? modeSelect.value : "auto";
      var raw = textarea.value || "";
      var report = api.scanConfig(raw, mode);
      window.StackGuardHandoff?.update(report);
      renderReport(report, raw);
      updateAuditPdfPreview(report);
      updateAutofixControls(report, raw);
    }

    if (previewDiffBtn) {
      previewDiffBtn.addEventListener("click", function () {
        if (!latestFix || !latestFix.changed) return;
        diffVisible = !diffVisible;
        previewDiffBtn.textContent = diffVisible ? "Hide Auto-Fix Diff" : "Preview Auto-Fix Diff";
        renderDiffPanel(latestReport, latestFix);
      });
    }

    if (applyFixBtn) {
      applyFixBtn.addEventListener("click", function () {
        if (!latestFix || !latestFix.changed || !latestReport) return;
        var beforeScore = latestReport.score;
        var changesCount = latestFix.changes.length;
        previousUnfixedContent = textarea.value;
        textarea.value = latestFix.fixed;
        diffVisible = false;
        setActiveButton("");
        runAudit();
        var afterScore = latestReport ? latestReport.score : 100;
        showAppliedBanner(beforeScore, afterScore, changesCount);
      });
    }

    if (copyFixedBtn) {
      copyFixedBtn.addEventListener("click", function () {
        var textToCopy = latestFix && latestFix.changed ? latestFix.fixed : textarea.value || "";
        if (!textToCopy.trim()) return;
        copyTextToClipboard(textToCopy, copyFixedBtn, "Copy Hardened Config");
      });
    }

    if (downloadSarifBtn) {
      downloadSarifBtn.addEventListener("click", function () {
        if (!latestReport || !api.buildBrowserSarifReport) return;
        var sarif = api.buildBrowserSarifReport(latestReport.virtualFile, latestReport.findings || []);
        downloadLocalFile(
          "stackguard-report.sarif",
          JSON.stringify(sarif, null, 2),
          "application/sarif+json;charset=utf-8"
        );
        if (autofixStatusEl) {
          autofixStatusEl.textContent = "Downloaded stackguard-report.sarif locally (0 network calls)";
        }
      });
    }

    if (printReportBtn) {
      printReportBtn.addEventListener("click", function () {
        if (typeof window !== "undefined" && typeof window.print === "function") {
          window.print();
        }
      });
    }

    for (var s = 0; s < sampleBtns.length; s++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          var key = btn.getAttribute("data-checker-sample");
          var sample = CHECKER_SAMPLES[key];
          if (!sample) return;
          previousUnfixedContent = null;
          diffVisible = false;
          if (autofixBannerEl) autofixBannerEl.hidden = true;
          textarea.value = sample.content;
          if (modeSelect) modeSelect.value = "auto";
          setActiveButton(key);
          runAudit();
        });
      })(sampleBtns[s]);
    }

    textarea.addEventListener("input", function () {
      setActiveButton("");
      if (autofixBannerEl) autofixBannerEl.hidden = true;
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(runAudit, 140);
    });

    if (modeSelect) {
      modeSelect.addEventListener("change", runAudit);
    }

    if (runBtn) {
      runBtn.addEventListener("click", runAudit);
    }

    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        textarea.value = "";
        previousUnfixedContent = null;
        diffVisible = false;
        if (autofixBannerEl) autofixBannerEl.hidden = true;
        setActiveButton("");
        runAudit();
        textarea.focus();
      });
    }

    // Boot immediately with vulnerable mcp.json so first-time visitors see instant AST findings
    textarea.value = CHECKER_SAMPLES.vulnMcp.content;
    setActiveButton("vulnMcp");
    runAudit();
  }

  if (typeof window !== "undefined") {
    window.StackGuardCheckerSamples = CHECKER_SAMPLES;
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initChecker);
    } else {
      initChecker();
    }
  }
})();
