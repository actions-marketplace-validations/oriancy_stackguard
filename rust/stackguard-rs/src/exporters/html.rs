use crate::exporters::compliance::{build_compliance_report_full, ComplianceOptions};
use crate::exporters::sarif::path_relative_posix;
use crate::rules::catalog::rule_catalog;
use crate::types::{AuditResult, RuleCategory, Severity, TargetType};
use chrono::{SecondsFormat, Utc};
use std::collections::{BTreeMap, BTreeSet};

pub struct HtmlReportOptions<'a> {
    pub workspace_name: &'a str,
    pub client: Option<&'a str>,
    pub agency: Option<&'a str>,
    pub base_dir: &'a str,
    pub tool_version: &'a str,
    pub pro_enabled: bool,
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

const LAYER_META: &[(RuleCategory, TargetType, &str, &str)] = &[
    (
        RuleCategory::Mcp,
        TargetType::Mcp,
        "MCP Configs",
        "mcp.json · Cursor · Claude Desktop",
    ),
    (
        RuleCategory::N8n,
        TargetType::N8n,
        "n8n Workflows",
        "*.n8n.json · Webhooks · HTTP · Code",
    ),
    (
        RuleCategory::Docker,
        TargetType::Docker,
        "Docker Compose",
        "docker-compose*.yml · UFW · Privileges",
    ),
    (
        RuleCategory::Proxy,
        TargetType::Proxy,
        "Caddy & Traefik",
        "Caddyfile · traefik.yml/toml · TLS",
    ),
];

pub fn build_html_audit_report(results: &[AuditResult], opts: &HtmlReportOptions<'_>) -> String {
    let generated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let workspace_name = if opts.workspace_name.is_empty() {
        "Workspace"
    } else {
        opts.workspace_name
    };
    let client_name = opts
        .client
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(workspace_name);
    let agency_name = opts
        .agency
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Oriancy StackGuard");

    let md_report = build_compliance_report_full(
        results,
        &ComplianceOptions {
            workspace_name: client_name,
            base_dir: opts.base_dir,
            tool_version: opts.tool_version,
        },
        Some(&generated_at),
    );

    let findings: Vec<_> = results.iter().flat_map(|r| r.findings.iter()).collect();
    let suppressed_pro_count: usize = results.iter().map(|r| r.suppressed_pro_count).sum();
    let suppressed_pro_rule_ids: Vec<String> = results
        .iter()
        .filter_map(|r| r.suppressed_pro_rule_ids.as_ref())
        .flat_map(|v| v.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut soc2: BTreeMap<String, usize> = BTreeMap::new();
    let mut iso: BTreeMap<String, usize> = BTreeMap::new();
    let mut dora: BTreeMap<String, usize> = BTreeMap::new();
    for f in &findings {
        if let Some(ref list) = f.compliance.soc2 {
            for c in list {
                *soc2.entry(c.clone()).or_insert(0) += 1;
            }
        }
        if let Some(ref list) = f.compliance.iso27001 {
            for c in list {
                *iso.entry(c.clone()).or_insert(0) += 1;
            }
        }
        if let Some(ref list) = f.compliance.dora {
            for c in list {
                *dora.entry(c.clone()).or_insert(0) += 1;
            }
        }
    }

    let verdict_label = if md_report.error_count == 0 {
        if md_report.warning_count == 0 {
            "PASS — Production Ready".to_string()
        } else {
            "PASS WITH WARNINGS — Hardening Recommended".to_string()
        }
    } else {
        format!(
            "ACTION REQUIRED — {} Blocking Error{}",
            md_report.error_count,
            if md_report.error_count == 1 { "" } else { "s" }
        )
    };

    let verdict_class = if md_report.error_count == 0 {
        if md_report.warning_count == 0 {
            "badge-pass"
        } else {
            "badge-warn"
        }
    } else {
        "badge-fail"
    };

    let layer_rows_html: String = LAYER_META
        .iter()
        .map(|(_, tt, label, scope)| {
            let layer_results: Vec<_> = results.iter().filter(|r| r.target_type == *tt).collect();
            let layer_findings: Vec<_> = layer_results
                .iter()
                .flat_map(|r| r.findings.iter())
                .collect();
            let errs = layer_findings
                .iter()
                .filter(|f| f.severity == Severity::Error)
                .count();
            let warns = layer_findings
                .iter()
                .filter(|f| f.severity == Severity::Warning)
                .count();
            let avg_str = if layer_results.is_empty() {
                "—".to_string()
            } else {
                let sum: u64 = layer_results.iter().map(|r| u64::from(r.score)).sum();
                let avg = ((sum as f64) / (layer_results.len() as f64)).round() as u32;
                format!("{avg}/100")
            };
            let status_html = if layer_results.is_empty() {
                "<span class=\"pill pill-muted\">Not Present</span>".to_string()
            } else if errs > 0 {
                format!("<span class=\"pill pill-error\">FAIL ({errs}E)</span>")
            } else if warns > 0 {
                format!("<span class=\"pill pill-warning\">REVIEW ({warns}W)</span>")
            } else {
                "<span class=\"pill pill-pass\">PASS</span>".to_string()
            };
            format!(
                "<tr>\n      <td><strong>{}</strong><div class=\"sub\">{}</div></td>\n      <td class=\"num\">{}</td>\n      <td class=\"num\">{}</td>\n      <td class=\"num\">{}</td>\n      <td class=\"num\">{}</td>\n      <td>{}</td>\n    </tr>",
                escape_html(label),
                escape_html(scope),
                layer_results.len(),
                avg_str,
                errs,
                warns,
                status_html
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let framework_row = |name: &str, scope: &str, entries: &BTreeMap<String, usize>| -> String {
        let total: usize = entries.values().sum();
        let controls_html = if entries.is_empty() {
            "<span class=\"muted\">No control violations detected</span>".to_string()
        } else {
            entries
                .iter()
                .map(|(k, v)| format!("<code>{}</code> <span class=\"muted\">({v})</span>", escape_html(k)))
                .collect::<Vec<_>>()
                .join(" · ")
        };
        let status = if total == 0 {
            "<span class=\"pill pill-pass\">PASS</span>".to_string()
        } else {
            format!(
                "<span class=\"pill pill-error\">{} Finding{}</span>",
                total,
                if total == 1 { "" } else { "s" }
            )
        };
        format!(
            "<tr>\n      <td><strong>{}</strong><div class=\"sub\">{}</div></td>\n      <td>{}</td>\n      <td>{}</td>\n    </tr>",
            escape_html(name),
            escape_html(scope),
            controls_html,
            status
        )
    };

    let finding_rows_html = if findings.is_empty() {
        "<tr><td colspan=\"5\" class=\"empty\">Zero security findings detected across audited artifacts.</td></tr>".to_string()
    } else {
        findings
            .iter()
            .map(|f| {
                let rel = path_relative_posix(opts.base_dir, &f.file_path);
                let mut controls: Vec<String> = Vec::new();
                if let Some(ref cwe) = f.compliance.cwe
                    && !cwe.is_empty() {
                        controls.push(cwe.clone());
                    }
                if let Some(ref list) = f.compliance.soc2 {
                    for c in list {
                        controls.push(format!("SOC2:{c}"));
                    }
                }
                if let Some(ref list) = f.compliance.iso27001 {
                    for c in list {
                        controls.push(format!("ISO:{c}"));
                    }
                }
                if let Some(ref list) = f.compliance.dora {
                    for c in list {
                        controls.push(format!("DORA:{c}"));
                    }
                }
                let snippet_html = if f.snippet.is_empty() {
                    String::new()
                } else {
                    format!("<pre class=\"snippet\">{}</pre>", escape_html(&f.snippet))
                };
                format!(
                    "<tr>\n      <td><code>{}</code></td>\n      <td><span class=\"pill pill-{}\">{}</span></td>\n      <td><code>{}:{}</code></td>\n      <td>\n        <div class=\"finding-msg\">{}</div>\n        {}\n        <div class=\"remediation\"><strong>Remediation:</strong> {}</div>\n      </td>\n      <td><span class=\"controls\">{}</span></td>\n    </tr>",
                    escape_html(&f.rule_id),
                    escape_html(f.severity.as_str()),
                    escape_html(&f.severity.as_str().to_uppercase()),
                    escape_html(&rel),
                    f.line,
                    escape_html(&f.message),
                    snippet_html,
                    escape_html(&f.remediation),
                    escape_html(&controls.join(", "))
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let pro_notice_html = if !opts.pro_enabled && suppressed_pro_count > 0 {
        let sample = suppressed_pro_rule_ids
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let ellipsis = if suppressed_pro_rule_ids.len() > 6 {
            ", ..."
        } else {
            ""
        };
        format!(
            "<div class=\"notice-bar\">\n    <strong>Additional Pro Coverage Available:</strong> +{} Pro check{} triggered on this workspace ({}{}). Run with <code>--license</code> to include all {} AST rules in client deliverables.\n  </div>",
            suppressed_pro_count,
            if suppressed_pro_count == 1 { "" } else { "s" },
            escape_html(&sample),
            ellipsis,
            rule_catalog().len()
        )
    } else {
        String::new()
    };

    let score_sub = if md_report.overall_score >= 85 {
        "Hardened baseline"
    } else if md_report.overall_score >= 60 {
        "Remediation advised"
    } else {
        "High exposure"
    };
    let rules_sub = if opts.pro_enabled {
        format!("{} Pro rules active", rule_catalog().len())
    } else {
        "25 Free critical rules".to_string()
    };

    let client_esc = escape_html(client_name);
    let agency_esc = escape_html(agency_name);
    let ver_esc = escape_html(opts.tool_version);
    let gen_esc = escape_html(&generated_at);
    let verdict_esc = escape_html(&verdict_label);
    let soc2_row = framework_row(
        "SOC 2 Type II",
        "Trust Services Criteria (CC6 / CC7 / CC8 / A1)",
        &soc2,
    );
    let iso_row = framework_row(
        "ISO/IEC 27001:2022",
        "Annex A Technical & Organizational Controls",
        &iso,
    );
    let dora_row = framework_row(
        "EU DORA",
        "Regulation (EU) 2022/2554 ICT Risk & Resilience",
        &dora,
    );

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Audit Report — {client_esc} | {agency_esc}</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; }}
  :root {{
    --bg: #ffffff;
    --surface: #f8fafc;
    --border: #e2e8f0;
    --border-strong: #cbd5e1;
    --ink: #0f172a;
    --muted: #475569;
    --subtle: #64748b;
    --red-bg: #fef2f2;
    --red-ink: #991b1b;
    --red-border: #fecaca;
    --amber-bg: #fffbeb;
    --amber-ink: #92400e;
    --amber-border: #fde68a;
    --blue-bg: #f0f9ff;
    --blue-ink: #075985;
    --blue-border: #bae6fd;
    --green-bg: #f0fdf4;
    --green-ink: #166534;
    --green-border: #bbf7d0;
  }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
    color: var(--ink);
    background: var(--bg);
    margin: 0;
    padding: 32px 24px 48px;
    line-height: 1.5;
    font-size: 14px;
    -webkit-font-smoothing: antialiased;
  }}
  .page {{ max-width: 1040px; margin: 0 auto; }}
  .header {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 24px;
    padding-bottom: 20px;
    border-bottom: 2px solid var(--ink);
    margin-bottom: 24px;
  }}
  .eyebrow {{
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--subtle);
    margin-bottom: 6px;
  }}
  h1 {{ font-size: 24px; line-height: 1.2; margin: 0 0 8px; color: var(--ink); letter-spacing: -0.02em; }}
  h2 {{ font-size: 16px; line-height: 1.3; margin: 28px 0 12px; color: var(--ink); padding-bottom: 6px; border-bottom: 1px solid var(--border); }}
  .meta-line {{ font-size: 13px; color: var(--muted); margin: 0; }}
  .header-right {{ text-align: right; flex-shrink: 0; }}
  .agency-name {{ font-size: 15px; font-weight: 700; color: var(--ink); }}
  .print-hint {{ font-size: 11px; color: var(--subtle); margin-top: 6px; }}
  .verdict {{
    display: inline-block;
    padding: 6px 12px;
    border-radius: 6px;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.02em;
    margin-bottom: 8px;
    border: 1px solid transparent;
  }}
  .badge-pass {{ background: var(--green-bg); color: var(--green-ink); border-color: var(--green-border); }}
  .badge-warn {{ background: var(--amber-bg); color: var(--amber-ink); border-color: var(--amber-border); }}
  .badge-fail {{ background: var(--red-bg); color: var(--red-ink); border-color: var(--red-border); }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
    margin: 20px 0 24px;
  }}
  .kpi {{
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
    background: var(--surface);
  }}
  .kpi-label {{ font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--subtle); }}
  .kpi-value {{ font-size: 26px; font-weight: 800; margin-top: 4px; color: var(--ink); letter-spacing: -0.02em; }}
  .kpi-sub {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .notice-bar {{
    border: 1px solid var(--amber-border);
    background: var(--amber-bg);
    color: var(--amber-ink);
    border-radius: 8px;
    padding: 12px 14px;
    font-size: 13px;
    margin: 0 0 20px;
  }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 13px; }}
  th, td {{ border: 1px solid var(--border); padding: 10px 12px; text-align: left; vertical-align: top; }}
  th {{ background: var(--surface); font-weight: 700; font-size: 12px; color: var(--ink); }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .sub {{ font-size: 11px; color: var(--subtle); margin-top: 2px; }}
  .muted {{ color: var(--subtle); }}
  .empty {{ text-align: center; color: var(--green-ink); background: var(--green-bg); font-weight: 600; padding: 18px; }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 12px;
    background: #f1f5f9;
    padding: 1px 5px;
    border-radius: 4px;
    color: var(--ink);
  }}
  .pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    font-weight: 700;
    font-size: 11px;
    white-space: nowrap;
    border: 1px solid transparent;
  }}
  .pill-error {{ background: var(--red-bg); color: var(--red-ink); border-color: var(--red-border); }}
  .pill-warning {{ background: var(--amber-bg); color: var(--amber-ink); border-color: var(--amber-border); }}
  .pill-info {{ background: var(--blue-bg); color: var(--blue-ink); border-color: var(--blue-border); }}
  .pill-pass {{ background: var(--green-bg); color: var(--green-ink); border-color: var(--green-border); }}
  .pill-muted {{ background: var(--surface); color: var(--subtle); border-color: var(--border); }}
  .finding-msg {{ font-weight: 600; color: var(--ink); margin-bottom: 4px; }}
  .snippet {{
    margin: 6px 0;
    padding: 6px 8px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11px;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
    color: var(--ink);
  }}
  .remediation {{ font-size: 12px; color: var(--muted); }}
  .controls {{ font-size: 11px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .seal {{
    border: 1px solid var(--border-strong);
    background: var(--surface);
    border-radius: 8px;
    padding: 14px 16px;
    margin-top: 24px;
    font-size: 12px;
    color: var(--muted);
  }}
  .seal code {{ display: inline-block; margin-top: 4px; word-break: break-all; }}
  .footer {{
    margin-top: 28px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    font-size: 11px;
    color: var(--subtle);
  }}
  @media (max-width: 720px) {{
    .header {{ flex-direction: column; }}
    .header-right {{ text-align: left; }}
    .kpi-grid {{ grid-template-columns: repeat(2, 1fr); }}
  }}
  @media print {{
    @page {{ margin: 14mm; size: A4; }}
    body {{ padding: 0; font-size: 11.5px; }}
    .no-print {{ display: none !important; }}
    .kpi, .seal, tr, .notice-bar {{ break-inside: avoid; }}
    thead {{ display: table-header-group; }}
    h2 {{ break-after: avoid; }}
  }}
</style>
</head>
<body>
<div class="page">
  <header class="header">
    <div>
      <div class="eyebrow">Executive Security &amp; Compliance Audit Deliverable</div>
      <h1>AI Stack Security Audit — {client_esc}</h1>
      <p class="meta-line">
        Prepared by <strong>{agency_esc}</strong> · Generated UTC: <code>{gen_esc}</code> · Engine: StackGuard v{ver_esc} (100% Local AST · 0 Bytes Uploaded)
      </p>
    </div>
    <div class="header-right">
      <div class="verdict {verdict_class}">{verdict_esc}</div>
      <div class="agency-name">{agency_esc}</div>
      <div class="print-hint no-print">Print to PDF: Cmd/Ctrl + P → Save as PDF</div>
    </div>
  </header>

  <section class="kpi-grid" aria-label="Audit Key Metrics">
    <div class="kpi">
      <div class="kpi-label">Security Score</div>
      <div class="kpi-value">{overall_score}/100</div>
      <div class="kpi-sub">{score_sub}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Blocking Errors</div>
      <div class="kpi-value">{error_count}</div>
      <div class="kpi-sub">P0 / P1 critical risks</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Warnings &amp; Info</div>
      <div class="kpi-value">{warn_info}</div>
      <div class="kpi-sub">{warning_count} warning · {info_count} info</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Files Audited</div>
      <div class="kpi-value">{files_len}</div>
      <div class="kpi-sub">{rules_sub}</div>
    </div>
  </section>

  {pro_notice_html}

  <h2>1. Stack Layer Assessment</h2>
  <table>
    <thead>
      <tr>
        <th>Stack Layer</th>
        <th class="num">Files</th>
        <th class="num">Avg Score</th>
        <th class="num">Errors</th>
        <th class="num">Warnings</th>
        <th>Status</th>
      </tr>
    </thead>
    <tbody>
      {layer_rows_html}
    </tbody>
  </table>

  <h2>2. Control Framework Matrix (SOC 2 · ISO 27001 · EU DORA)</h2>
  <table>
    <thead>
      <tr>
        <th>Framework</th>
        <th>Triggered Controls</th>
        <th>Status</th>
      </tr>
    </thead>
    <tbody>
      {soc2_row}
      {iso_row}
      {dora_row}
    </tbody>
  </table>

  <h2>3. Prioritized Findings &amp; Remediation Plan</h2>
  <table>
    <thead>
      <tr>
        <th>Rule</th>
        <th>Severity</th>
        <th>Location</th>
        <th>Finding, Evidence &amp; Remediation</th>
        <th>Controls</th>
      </tr>
    </thead>
    <tbody>
      {finding_rows_html}
    </tbody>
  </table>

  <section class="seal">
    <strong>Tamper-Evident SHA-256 Integrity Seal (Canonical Audit Evidence):</strong><br>
    <code>{sha256}</code>
  </section>

  <footer class="footer">
    <span>Client: {client_esc} · Auditor: {agency_esc}</span>
    <span>StackGuard v{ver_esc} · Zero-Upload Local Static AST · https://stackguard.oriancy.com</span>
  </footer>
</div>
</body>
</html>
"#,
        overall_score = md_report.overall_score,
        error_count = md_report.error_count,
        warn_info = md_report.warning_count + md_report.info_count,
        warning_count = md_report.warning_count,
        info_count = md_report.info_count,
        files_len = results.len(),
        sha256 = md_report.sha256,
    )
}
