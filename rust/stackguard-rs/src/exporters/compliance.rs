use crate::exporters::sarif::{path_relative_posix, sha256_hex};
use crate::types::{AuditResult, Severity};
use chrono::{SecondsFormat, Utc};
use std::collections::BTreeMap;

pub struct ComplianceOptions<'a> {
    pub workspace_name: &'a str,
    pub base_dir: &'a str,
    pub tool_version: &'a str,
}

pub struct ComplianceReportOutput {
    pub markdown: String,
    pub sha256: String,
    pub total_findings: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub overall_score: u32,
}

pub fn build_compliance_report_full(
    results: &[AuditResult],
    opts: &ComplianceOptions<'_>,
    generated_at_opt: Option<&str>,
) -> ComplianceReportOutput {
    let generated_at = generated_at_opt
        .map(ToString::to_string)
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true));
    let workspace_name = if opts.workspace_name.is_empty() {
        "Workspace"
    } else {
        opts.workspace_name
    };

    let findings: Vec<_> = results.iter().flat_map(|r| r.findings.iter()).collect();
    let error_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .count();

    let overall_score = if results.is_empty() {
        100
    } else {
        let sum: u64 = results.iter().map(|r| u64::from(r.score)).sum();
        ((sum as f64) / (results.len() as f64)).round() as u32
    };

    let mut soc2_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut iso_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut dora_map: BTreeMap<String, usize> = BTreeMap::new();

    for f in &findings {
        if let Some(ref list) = f.compliance.soc2 {
            for c in list {
                *soc2_map.entry(c.clone()).or_insert(0) += 1;
            }
        }
        if let Some(ref list) = f.compliance.iso27001 {
            for c in list {
                *iso_map.entry(c.clone()).or_insert(0) += 1;
            }
        }
        if let Some(ref list) = f.compliance.dora {
            for c in list {
                *dora_map.entry(c.clone()).or_insert(0) += 1;
            }
        }
    }

    let mut lines: Vec<String> = Vec::new();
    lines.push("# StackGuard Compliance & Security Audit Report".to_string());
    lines.push(String::new());
    lines.push(format!("- **Target Workspace:** {workspace_name}"));
    lines.push(format!("- **Generated At (UTC):** {generated_at}"));
    lines.push(format!(
        "- **Auditor Engine:** StackGuard v{} (100% local, zero telemetry, zero code egress)",
        opts.tool_version
    ));
    lines.push(
        "- **Frameworks Mapped:** SOC 2 Type II · ISO/IEC 27001:2022 · EU DORA (Regulation 2022/2554)"
            .to_string(),
    );
    lines.push(format!("- **Files Audited:** {}", results.len()));
    lines.push(format!("- **Overall Health Score:** {overall_score} / 100"));
    lines.push(String::new());
    lines.push("## 1. Executive Summary".to_string());
    lines.push(String::new());
    lines.push("| Severity | Count | Status |".to_string());
    lines.push("|---|---:|---|".to_string());
    lines.push(format!(
        "| Critical / Error | {} | {} |",
        error_count,
        if error_count == 0 {
            "PASS"
        } else {
            "ACTION REQUIRED"
        }
    ));
    lines.push(format!(
        "| Warning | {} | {} |",
        warning_count,
        if warning_count == 0 { "PASS" } else { "REVIEW" }
    ));
    lines.push(format!(
        "| Info / Hardening | {} | {} |",
        info_count,
        if info_count == 0 { "PASS" } else { "ADVISORY" }
    ));
    lines.push(format!(
        "| **Total Findings** | **{}** | **{}** |",
        findings.len(),
        if error_count == 0 {
            "COMPLIANT"
        } else {
            "NON-COMPLIANT"
        }
    ));
    lines.push(String::new());

    lines.push("## 2. Control Framework Coverage (SOC 2 · ISO 27001 · DORA)".to_string());
    lines.push(String::new());
    if findings.is_empty() {
        lines.push(
            "No control violations were detected across audited MCP, n8n, Docker Compose, and Caddy/Traefik artifacts."
                .to_string(),
        );
    } else {
        lines.push("| Framework | Triggered Controls | Findings |".to_string());
        lines.push("|---|---|---:|".to_string());
        let fmt_map = |m: &BTreeMap<String, usize>| -> String {
            if m.is_empty() {
                "None".to_string()
            } else {
                m.iter()
                    .map(|(k, v)| format!("`{k}` ({v})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        let sum_map = |m: &BTreeMap<String, usize>| -> usize { m.values().sum() };
        lines.push(format!(
            "| **SOC 2 Type II** | {} | {} |",
            fmt_map(&soc2_map),
            sum_map(&soc2_map)
        ));
        lines.push(format!(
            "| **ISO/IEC 27001:2022** | {} | {} |",
            fmt_map(&iso_map),
            sum_map(&iso_map)
        ));
        lines.push(format!(
            "| **EU DORA** | {} | {} |",
            fmt_map(&dora_map),
            sum_map(&dora_map)
        ));
    }
    lines.push(String::new());

    lines.push("## 3. Audited Files".to_string());
    lines.push(String::new());
    lines.push("| File | Type | Score | Findings |".to_string());
    lines.push("|---|---|---:|---:|".to_string());
    for r in results {
        let rel = path_relative_posix(opts.base_dir, &r.file_path);
        lines.push(format!(
            "| `{}` | {} | {}/100 | {} |",
            rel,
            r.target_type.as_str(),
            r.score,
            r.findings.len()
        ));
    }
    lines.push(String::new());

    lines.push("## 4. Detailed Findings & Remediation".to_string());
    lines.push(String::new());
    if findings.is_empty() {
        lines.push("_All audited artifacts passed StackGuard static checks._".to_string());
    } else {
        lines.push(
            "| Rule | Severity | Location | CWE / Controls | Finding & Remediation |".to_string(),
        );
        lines.push("|---|---|---|---|---|".to_string());
        for f in &findings {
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
            let safe_msg = f.message.replace('|', "\\|").replace('\n', " ");
            let safe_rem = f.remediation.replace('|', "\\|").replace('\n', " ");
            lines.push(format!(
                "| `{}` | {} | `{}:{}:{}` | {} | {} **Fix:** {} |",
                f.rule_id,
                f.severity.as_str().to_uppercase(),
                rel,
                f.line,
                f.column,
                controls.join(", "),
                safe_msg,
                safe_rem
            ));
        }
    }
    lines.push(String::new());

    let body_without_hash = lines.join("\n");
    let sha256 = sha256_hex(&body_without_hash);

    let markdown = format!(
        "{body_without_hash}---\n\n\
## 5. Evidence Integrity Seal\n\n\
- **Report Content SHA-256:** `{sha256}`\n\
- **Verification:** Compute SHA-256 over all lines above the `---` separator to verify report tamper-evidence.\n"
    );

    ComplianceReportOutput {
        markdown,
        sha256,
        total_findings: findings.len(),
        error_count,
        warning_count,
        info_count,
        overall_score,
    }
}

pub fn build_compliance_markdown_report(
    results: &[AuditResult],
    opts: &ComplianceOptions<'_>,
) -> String {
    build_compliance_report_full(results, opts, None).markdown
}
