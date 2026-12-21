use stackguard::engine::auditor::{audit_content, audit_workspace_directory};
use stackguard::exporters::compliance::{build_compliance_markdown_report, ComplianceOptions};
use stackguard::exporters::html::{build_html_audit_report, HtmlReportOptions};
use stackguard::exporters::sarif::{build_sarif_report, SarifOptions};
use stackguard::licensing::polar::validate_polar_license;
use stackguard::mcp::server::{run_mcp_stdio_server, McpServerOptions};
use stackguard::rules::catalog::rule_catalog;
use stackguard::types::{AuditOptions, AuditResult, Severity, TargetType, STACKGUARD_VERSION};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
    Markdown,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailOn {
    None,
    Warning,
    Error,
}

struct CliArgs {
    targets: Vec<String>,
    format: OutputFormat,
    out_file: Option<String>,
    sarif_out: Option<String>,
    markdown_out: Option<String>,
    html_out: Option<String>,
    json_out: Option<String>,
    client_name: Option<String>,
    agency_name: Option<String>,
    config_path: Option<String>,
    fail_on: FailOn,
    license_key: Option<String>,
    offline_free: bool,
    mcp_mode: bool,
    list_rules: bool,
    version: bool,
    help: bool,
}

#[derive(Default)]
struct RulesetConfig {
    disabled_rules: Vec<String>,
    minimum_severity: Option<Severity>,
}

fn resolve_abs(p: &str) -> PathBuf {
    let pb = PathBuf::from(p);
    let joined = if pb.is_absolute() {
        pb
    } else {
        env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(pb)
    };
    normalize_path(&joined)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn relative_path(base: &Path, target: &Path) -> String {
    let base_comps: Vec<_> = base.components().collect();
    let target_comps: Vec<_> = target.components().collect();
    let mut common = 0usize;
    while common < base_comps.len()
        && common < target_comps.len()
        && base_comps[common] == target_comps[common]
    {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..base_comps.len() {
        rel.push("..");
    }
    for c in &target_comps[common..] {
        rel.push(c.as_os_str());
    }
    let s = rel.to_string_lossy().to_string();
    if s.is_empty() {
        target.to_string_lossy().to_string()
    } else {
        s
    }
}

fn parse_args(argv: &[String]) -> CliArgs {
    let mut args = CliArgs {
        targets: Vec::new(),
        format: OutputFormat::Text,
        out_file: None,
        sarif_out: None,
        markdown_out: None,
        html_out: None,
        json_out: None,
        client_name: None,
        agency_name: None,
        config_path: env::var("STACKGUARD_LICENSE_KEY").ok(),
        fail_on: FailOn::Error,
        license_key: env::var("STACKGUARD_LICENSE_KEY").ok(),
        offline_free: false,
        mcp_mode: false,
        list_rules: false,
        version: false,
        help: false,
    };
    args.config_path = None;

    let takes_val_flags = [
        "--format",
        "--out",
        "--sarif-out",
        "--markdown-out",
        "--html-out",
        "--client",
        "--agency",
        "--json-out",
        "--config",
        "-c",
        "--fail-on",
        "--license",
        "--license-key",
    ];

    let mut consumed_subcommand = false;
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "-h" || a == "--help" {
            args.help = true;
        } else if a == "-v" || a == "--version" {
            args.version = true;
        } else if a == "--list-rules" {
            args.list_rules = true;
        } else if a == "--free" {
            args.offline_free = true;
        } else if a == "--mcp" || (i == 0 && a == "mcp") {
            args.mcp_mode = true;
        } else if a == "--format" && i + 1 < argv.len() {
            i += 1;
            match argv[i].as_str() {
                "text" => args.format = OutputFormat::Text,
                "json" => args.format = OutputFormat::Json,
                "sarif" => args.format = OutputFormat::Sarif,
                "markdown" => args.format = OutputFormat::Markdown,
                "html" => args.format = OutputFormat::Html,
                _ => {}
            }
        } else if a == "--out" && i + 1 < argv.len() {
            i += 1;
            args.out_file = Some(argv[i].clone());
        } else if a == "--sarif-out" && i + 1 < argv.len() {
            i += 1;
            args.sarif_out = Some(argv[i].clone());
        } else if a == "--markdown-out" && i + 1 < argv.len() {
            i += 1;
            args.markdown_out = Some(argv[i].clone());
        } else if a == "--html-out" && i + 1 < argv.len() {
            i += 1;
            args.html_out = Some(argv[i].clone());
        } else if a == "--client" && i + 1 < argv.len() {
            i += 1;
            args.client_name = Some(argv[i].clone());
        } else if a == "--agency" && i + 1 < argv.len() {
            i += 1;
            args.agency_name = Some(argv[i].clone());
        } else if a == "--json-out" && i + 1 < argv.len() {
            i += 1;
            args.json_out = Some(argv[i].clone());
        } else if (a == "--config" || a == "-c") && i + 1 < argv.len() {
            i += 1;
            args.config_path = Some(argv[i].clone());
        } else if a == "--fail-on" && i + 1 < argv.len() {
            i += 1;
            match argv[i].as_str() {
                "none" => args.fail_on = FailOn::None,
                "warning" => args.fail_on = FailOn::Warning,
                "error" => args.fail_on = FailOn::Error,
                _ => {}
            }
        } else if (a == "--license" || a == "--license-key") && i + 1 < argv.len() {
            i += 1;
            args.license_key = Some(argv[i].clone());
        } else if !a.starts_with('-') {
            if !consumed_subcommand && args.targets.is_empty() && a == "scan" {
                let rest = &argv[i + 1..];
                let has_later_positional = rest.iter().enumerate().any(|(idx, tok)| {
                    if tok.starts_with('-') {
                        return false;
                    }
                    let prev = if idx > 0 { rest[idx - 1].as_str() } else { "" };
                    !takes_val_flags.contains(&prev)
                });
                if has_later_positional || !resolve_abs(a).exists() {
                    consumed_subcommand = true;
                    i += 1;
                    continue;
                }
            }
            args.targets.push(argv[i].clone());
        }
        i += 1;
    }

    if args.targets.is_empty() {
        args.targets.push(".".to_string());
    }
    args
}

fn load_ruleset_config(config_path: &str) -> Result<RulesetConfig, String> {
    let abs = resolve_abs(config_path);
    let abs_str = abs.to_string_lossy();
    if !abs.exists() {
        return Err(format!("StackGuard: Config file not found: {abs_str}"));
    }
    let raw = fs::read_to_string(&abs)
        .map_err(|e| format!("StackGuard: Config file not found: {abs_str}: {e}"))?;
    let parsed: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("StackGuard: Invalid JSON in config file {abs_str}: {e}"))?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| format!("StackGuard: Config file must contain a JSON object: {abs_str}"))?;

    let mut cfg = RulesetConfig::default();

    let raw_disabled = obj
        .get("disabledRules")
        .or_else(|| obj.get("stackguard.disabledRules"));
    if let Some(val) = raw_disabled
        && !val.is_null() {
            let arr = val.as_array().ok_or_else(|| {
                format!(
                    "StackGuard: disabledRules must be an array of rule ID strings in {abs_str}"
                )
            })?;
            let mut list = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    format!(
                        "StackGuard: disabledRules must be an array of rule ID strings in {abs_str}"
                    )
                })?;
                list.push(s.to_string());
            }
            cfg.disabled_rules = list;
        }

    let raw_min = obj
        .get("minimumSeverity")
        .or_else(|| obj.get("stackguard.minimumSeverity"));
    if let Some(val) = raw_min
        && !val.is_null() {
            let s = val.as_str().and_then(Severity::from_str_opt).ok_or_else(|| {
                format!(
                    "StackGuard: minimumSeverity must be \"info\", \"warning\", or \"error\" in {abs_str}"
                )
            })?;
            cfg.minimum_severity = Some(s);
        }

    Ok(cfg)
}

fn print_help(version: &str) {
    let rule_count = rule_catalog().len();
    println!(
        concat!(
            "StackGuard CLI v{version} — 100% Local MCP, n8n, Docker & Caddy/Traefik Security Auditor\n",
            "\n",
            "Usage:\n",
            "  stackguard [scan] [path ...] [options]\n",
            "  stackguard --mcp [--license <key>]        Run as a local zero-egress stdio MCP server\n",
            "\n",
            "Options:\n",
            "  --mcp                                     Start local JSON-RPC 2.0 stdio MCP server (Cursor / Claude Code / Windsurf)\n",
            "  --format <text|json|sarif|markdown|html>  Output format (default: text; sarif/markdown require Pro license)\n",
            "  --out <file>                              Write primary output to file instead of stdout\n",
            "  --html-out <file>                         Write client-ready executive HTML print-PDF audit report\n",
            "  --client <name>                           Client / workspace name displayed on the HTML executive report\n",
            "  --agency <name>                           Agency / auditor name displayed on the HTML executive report\n",
            "  --sarif-out <file>                        Also write SARIF 2.1.0 report in the same pass (Pro)\n",
            "  --markdown-out <file>                     Also write SOC 2/ISO/DORA Markdown dossier in the same pass (Pro)\n",
            "  --json-out <file>                         Also write JSON findings report in the same pass\n",
            "  -c, --config <ruleset.json>               Load ruleset JSON (supports disabledRules & minimumSeverity)\n",
            "  --fail-on <error|warning|none>            Exit code 1 threshold (default: error)\n",
            "  --license <key>                           Polar.sh Pro license key (or env STACKGUARD_LICENSE_KEY)\n",
            "  --free                                    Run 25 free critical rules strictly offline\n",
            "  --list-rules                              List all {rule_count} built-in rules\n",
            "  -v, --version                             Print StackGuard CLI version\n",
            "  -h, --help                                Show this help\n"
        ),
        version = version,
        rule_count = rule_count
    );
}

fn build_stackguard_tip(has_findings: bool) -> String {
    let report_hint = if has_findings {
        "Export a white-label client HTML/PDF report: `stackguard scan . --html-out audit.html` · "
    } else {
        ""
    };
    format!(
        "Tip: {report_hint}0-upload browser checker → https://stackguard.oriancy.com/checker.html\n\
Open source (MIT) — star or file rule requests: https://github.com/oriancy/stackguard"
    )
}

fn format_text(results: &[AuditResult], base_dir: &Path, pro_enabled: bool) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut total_suppressed_pro = 0usize;
    let mut suppressed_ids: HashSet<String> = HashSet::new();

    for r in results {
        let rel = relative_path(base_dir, Path::new(&r.file_path));
        total_suppressed_pro += r.suppressed_pro_count;
        if let Some(ids) = &r.suppressed_pro_rule_ids {
            for id in ids {
                suppressed_ids.insert(id.clone());
            }
        }
        let pro_tag = if !pro_enabled && r.suppressed_pro_count > 0 {
            format!(" · +{} Pro", r.suppressed_pro_count)
        } else {
            String::new()
        };
        lines.push(format!(
            "\n{} [{}] — Score {}/100 ({} finding(s){})",
            rel,
            r.target_type.as_str().to_uppercase(),
            r.score,
            r.findings.len(),
            pro_tag
        ));
        for f in &r.findings {
            total += 1;
            match f.severity {
                Severity::Error => error_count += 1,
                Severity::Warning => warning_count += 1,
                Severity::Info => {}
            }
            let sev_upper = f.severity.as_str().to_uppercase();
            lines.push(format!(
                "  {}:{}  {:<7}  {}  {}",
                f.line, f.column, sev_upper, f.rule_id, f.message
            ));
        }
    }

    if results.is_empty() {
        lines.push(
            "\nSummary: 0 file(s) audited — nothing was checked, so no score. Pass an MCP config, n8n export, Docker Compose or Caddy/Traefik file."
                .to_string(),
        );
    } else {
        let sum: u64 = results.iter().map(|r| u64::from(r.score)).sum();
        let avg_score = ((sum as f64) / (results.len() as f64)).round() as u32;
        lines.push(format!(
            "\nSummary: {} file(s) audited, {} finding(s) ({} error, {} warning) · Avg score {}/100.",
            results.len(),
            total,
            error_count,
            warning_count,
            avg_score
        ));
    }

    if !pro_enabled && total_suppressed_pro > 0 {
        let mut all_ids: Vec<String> = suppressed_ids.into_iter().collect();
        all_ids.sort();
        let sample_len = all_ids.len().min(5);
        let sample_ids = &all_ids[..sample_len];
        let remaining = all_ids.len().saturating_sub(sample_len);
        let id_suffix = if !sample_ids.is_empty() {
            let list_text = if remaining > 0 {
                format!("{}, +{} more", sample_ids.join(", "), remaining)
            } else {
                sample_ids.join(", ")
            };
            if total_suppressed_pro != all_ids.len() {
                format!(" (across {} rules: {})", all_ids.len(), list_text)
            } else {
                format!(" ({})", list_text)
            }
        } else {
            String::new()
        };
        lines.push(format!(
            "+{} Pro checks available{} — unlock all {} rules: https://stackguard.oriancy.com/?s=cli&discount_code=FOUNDING#pricing",
            total_suppressed_pro,
            id_suffix,
            rule_catalog().len()
        ));
    }

    lines.push(build_stackguard_tip(total > 0));
    lines.join("\n")
}

fn write_out_file(target_path: &str, content: &str) -> Result<(), String> {
    let abs = resolve_abs(target_path);
    if let Some(parent) = abs.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&abs, content).map_err(|e| e.to_string())
}

fn run() -> Result<i32, String> {
    let version = STACKGUARD_VERSION;
    let raw_argv: Vec<String> = env::args().skip(1).collect();
    let args = parse_args(&raw_argv);

    if args.help {
        print_help(version);
        return Ok(0);
    }
    if args.version {
        println!("{version}");
        return Ok(0);
    }
    if args.list_rules {
        for r in rule_catalog() {
            println!(
                "{}  [{:<6}] [{:<7}] [{:<4}]  {}",
                r.id,
                r.category.as_str(),
                r.severity.as_str(),
                r.tier.as_str(),
                r.title
            );
        }
        return Ok(0);
    }

    let ruleset = if let Some(ref cfg_path) = args.config_path {
        load_ruleset_config(cfg_path)?
    } else {
        RulesetConfig::default()
    };

    let mut pro_enabled = false;
    if !args.offline_free
        && let Some(ref key) = args.license_key
            && !key.is_empty() {
                let validation = validate_polar_license(key, None);
                if !validation.valid {
                    eprintln!(
                        "StackGuard: License key validation failed (HTTP {}).",
                        validation.status_code
                    );
                    return Ok(2);
                }
                pro_enabled = true;
            }

    if args.mcp_mode {
        run_mcp_stdio_server(&McpServerOptions {
            version,
            pro_enabled,
        })?;
        return Ok(0);
    }

    let requires_pro = matches!(args.format, OutputFormat::Sarif | OutputFormat::Markdown)
        || args.sarif_out.is_some()
        || args.markdown_out.is_some();

    if requires_pro && !pro_enabled {
        eprintln!(
            "StackGuard: SARIF/Markdown exports require a valid StackGuard Pro license key (--license or STACKGUARD_LICENSE_KEY)."
        );
        return Ok(2);
    }

    let audit_options = AuditOptions {
        pro_enabled,
        disabled_rules: ruleset.disabled_rules,
        minimum_severity: ruleset.minimum_severity,
    };

    let mut results: Vec<AuditResult> = Vec::new();
    let mut base_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    for (idx, target) in args.targets.iter().enumerate() {
        let abs_target = resolve_abs(target);
        if !abs_target.exists() {
            eprintln!(
                "StackGuard: Target not found: {}",
                abs_target.to_string_lossy()
            );
            return Ok(2);
        }
        let is_dir = abs_target.is_dir();
        if idx == 0 && args.targets.len() == 1 {
            base_dir = if is_dir {
                abs_target.clone()
            } else {
                abs_target
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| base_dir.clone())
            };
        }
        if is_dir {
            results.extend(audit_workspace_directory(&abs_target, &audit_options));
        } else {
            let content = fs::read_to_string(&abs_target).map_err(|e| e.to_string())?;
            let single = audit_content(&abs_target.to_string_lossy(), &content, &audit_options);
            if single.target_type != TargetType::Unknown {
                results.push(single);
            }
        }
    }

    let base_dir_str = base_dir.to_string_lossy().to_string();
    let ws_name = base_dir
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| base_dir_str.clone());

    let output = match args.format {
        OutputFormat::Sarif => serde_json::to_string_pretty(&build_sarif_report(
            &results,
            &SarifOptions {
                base_dir: &base_dir_str,
                tool_version: version,
            },
        ))
        .map_err(|e| e.to_string())?,
        OutputFormat::Markdown => build_compliance_markdown_report(
            &results,
            &ComplianceOptions {
                workspace_name: args.client_name.as_deref().unwrap_or(&ws_name),
                base_dir: &base_dir_str,
                tool_version: version,
            },
        ),
        OutputFormat::Html => build_html_audit_report(
            &results,
            &HtmlReportOptions {
                workspace_name: &ws_name,
                client: args.client_name.as_deref(),
                agency: args.agency_name.as_deref(),
                base_dir: &base_dir_str,
                tool_version: version,
                pro_enabled,
            },
        ),
        OutputFormat::Json => {
            serde_json::to_string_pretty(&serde_json::json!({ "results": results }))
                .map_err(|e| e.to_string())?
        }
        OutputFormat::Text => format_text(&results, &base_dir, pro_enabled),
    };

    if let Some(ref out_file) = args.out_file {
        write_out_file(out_file, &output)?;
    } else {
        println!("{output}");
    }

    if let Some(ref sarif_out) = args.sarif_out {
        let sarif = serde_json::to_string_pretty(&build_sarif_report(
            &results,
            &SarifOptions {
                base_dir: &base_dir_str,
                tool_version: version,
            },
        ))
        .map_err(|e| e.to_string())?;
        write_out_file(sarif_out, &sarif)?;
    }
    if let Some(ref md_out) = args.markdown_out {
        let md = build_compliance_markdown_report(
            &results,
            &ComplianceOptions {
                workspace_name: args.client_name.as_deref().unwrap_or(&ws_name),
                base_dir: &base_dir_str,
                tool_version: version,
            },
        );
        write_out_file(md_out, &md)?;
    }
    if let Some(ref html_out) = args.html_out {
        let html = build_html_audit_report(
            &results,
            &HtmlReportOptions {
                workspace_name: &ws_name,
                client: args.client_name.as_deref(),
                agency: args.agency_name.as_deref(),
                base_dir: &base_dir_str,
                tool_version: version,
                pro_enabled,
            },
        );
        write_out_file(html_out, &html)?;
    }
    if let Some(ref json_out) = args.json_out {
        let j = serde_json::to_string_pretty(&serde_json::json!({ "results": results }))
            .map_err(|e| e.to_string())?;
        write_out_file(json_out, &j)?;
    }

    let mut has_error = false;
    let mut has_warning = false;
    for r in &results {
        for f in &r.findings {
            match f.severity {
                Severity::Error => has_error = true,
                Severity::Warning => has_warning = true,
                Severity::Info => {}
            }
        }
    }

    if args.fail_on == FailOn::Error && has_error {
        return Ok(1);
    }
    if args.fail_on == FailOn::Warning && (has_error || has_warning) {
        return Ok(1);
    }
    Ok(0)
}

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(err) => {
            eprintln!("{err}");
            process::exit(2);
        }
    }
}
