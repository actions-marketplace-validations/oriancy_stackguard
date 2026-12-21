use crate::engine::auditor::{audit_content, audit_workspace_directory};
use crate::rules::catalog::rule_catalog;
use crate::types::{AuditOptions, AuditResult, RuleCategory, RuleTier, Severity};
use serde_json::{json, Map, Value};
use std::env;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

pub struct McpServerOptions<'a> {
    pub version: &'a str,
    pub pro_enabled: bool,
}

fn mcp_tools() -> Value {
    json!([
        {
            "name": "stackguard_audit_content",
            "description": "Audit raw configuration content (mcp.json, n8n workflow JSON, docker-compose.yml, Caddyfile, or traefik.yml/toml) 100% locally with zero network egress. Returns a 0-100 health score and line-accurate security findings with CWE/SOC2/ISO27001/DORA references and remediations.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["filePath", "content"],
                "properties": {
                    "filePath": {
                        "type": "string",
                        "description": "Virtual or real filename used to detect the config format (e.g. 'mcp.json', 'workflow.n8n.json', 'docker-compose.yml', 'Caddyfile', 'traefik.yml')."
                    },
                    "content": {
                        "type": "string",
                        "description": "Raw text content of the configuration file to audit locally."
                    },
                    "minimumSeverity": {
                        "type": "string",
                        "enum": ["error", "warning", "info"],
                        "description": "Minimum finding severity to include (default: 'info')."
                    },
                    "disabledRules": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of rule IDs to suppress (e.g. ['DKR012', 'N8N015'])."
                    }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "stackguard_audit_workspace",
            "description": "Discover and audit all supported MCP, n8n, Docker Compose, Caddyfile, and Traefik configuration files inside a local workspace directory with zero egress.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["directory"],
                "properties": {
                    "directory": {
                        "type": "string",
                        "description": "Path to the local directory to scan (defaults to current working directory if '.')."
                    },
                    "minimumSeverity": {
                        "type": "string",
                        "enum": ["error", "warning", "info"],
                        "description": "Minimum finding severity to include (default: 'info')."
                    },
                    "disabledRules": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of rule IDs to suppress."
                    }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "stackguard_list_rules",
            "description": "List StackGuard static security rules across MCP, n8n, Docker Compose, and Caddy/Traefik stacks, optionally filtered by category, severity, or tier.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": ["mcp", "n8n", "docker", "proxy"],
                        "description": "Filter by stack category."
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["error", "warning", "info"],
                        "description": "Filter by rule severity."
                    },
                    "tier": {
                        "type": "string",
                        "enum": ["free", "pro"],
                        "description": "Filter by rule tier."
                    }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "stackguard_explain_rule",
            "description": "Get full documentation, remediation guidance, CWE, and SOC 2 / ISO 27001 / DORA compliance mappings for a specific StackGuard rule ID (e.g. MCP001, N8N002, DKR001, PRX001).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["ruleId"],
                "properties": {
                    "ruleId": {
                        "type": "string",
                        "description": "StackGuard rule ID (case-insensitive, e.g. 'MCP001', 'DKR001')."
                    }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }
    ])
}

fn parse_audit_options(args: &Map<String, Value>, pro_enabled: bool) -> AuditOptions {
    let mut opts = AuditOptions {
        pro_enabled,
        disabled_rules: Vec::new(),
        minimum_severity: None,
    };
    if let Some(sev) = args
        .get("minimumSeverity")
        .and_then(Value::as_str)
        .and_then(Severity::from_str_opt)
    {
        opts.minimum_severity = Some(sev);
    }
    if let Some(arr) = args.get("disabledRules").and_then(Value::as_array) {
        opts.disabled_rules = arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect();
    }
    opts
}

fn summarize_results(results: &[AuditResult], pro_enabled: bool) -> Value {
    let mut errors = 0usize;
    let mut warnings = 0usize;
    let mut infos = 0usize;
    let mut suppressed_pro_count = 0usize;
    for r in results {
        suppressed_pro_count += r.suppressed_pro_count;
        for f in &r.findings {
            match f.severity {
                Severity::Error => errors += 1,
                Severity::Warning => warnings += 1,
                Severity::Info => infos += 1,
            }
        }
    }
    let avg_score = if results.is_empty() {
        100
    } else {
        let sum: u64 = results.iter().map(|r| u64::from(r.score)).sum();
        ((sum as f64) / (results.len() as f64)).round() as u32
    };
    let mode = if pro_enabled { "pro" } else { "free-offline" };
    let mut obj = Map::new();
    obj.insert("filesAudited".to_string(), json!(results.len()));
    obj.insert("averageScore".to_string(), json!(avg_score));
    obj.insert("errors".to_string(), json!(errors));
    obj.insert("warnings".to_string(), json!(warnings));
    obj.insert("infos".to_string(), json!(infos));
    obj.insert("suppressedProCount".to_string(), json!(suppressed_pro_count));
    obj.insert("mode".to_string(), json!(mode));
    if suppressed_pro_count > 0 && !pro_enabled {
        obj.insert(
            "proHint".to_string(),
            json!(format!(
                "{suppressed_pro_count} additional Pro finding(s) detected. Test all 74 rules free in-browser at https://stackguard.oriancy.com/checker.html or set STACKGUARD_LICENSE_KEY."
            )),
        );
    }
    Value::Object(obj)
}

fn format_audit_result_text(results: &[AuditResult], pro_enabled: bool) -> String {
    let summary = summarize_results(results, pro_enabled);
    let mode = summary.get("mode").and_then(Value::as_str).unwrap_or("free-offline");
    let files_audited = summary.get("filesAudited").and_then(Value::as_u64).unwrap_or(0);
    let avg = summary.get("averageScore").and_then(Value::as_u64).unwrap_or(100);
    let errs = summary.get("errors").and_then(Value::as_u64).unwrap_or(0);
    let warns = summary.get("warnings").and_then(Value::as_u64).unwrap_or(0);
    let infos = summary.get("infos").and_then(Value::as_u64).unwrap_or(0);

    if results.is_empty() {
        return format!(
            "StackGuard Local Audit ({mode}) — 0 file(s) audited — nothing was checked, so no score. Pass an MCP config, n8n export, Docker Compose or Caddy/Traefik file."
        );
    }

    let mut lines = vec![format!(
        "StackGuard Local Audit ({mode}) — {files_audited} file(s), avg score {avg}/100, {errs} error(s), {warns} warning(s), {infos} info(s)."
    )];
    for r in results {
        lines.push(format!(
            "\n{} [{}] — {}/100 ({} finding(s))",
            r.file_path,
            r.target_type.as_str(),
            r.score,
            r.findings.len()
        ));
        for f in &r.findings {
            let cwe = match &f.compliance.cwe {
                Some(c) if !c.is_empty() => format!(" ({c})"),
                _ => String::new(),
            };
            lines.push(format!(
                "  L{}:{} [{}] {}{}: {}",
                f.line,
                f.column,
                f.severity.as_str().to_uppercase(),
                f.rule_id,
                cwe,
                f.message
            ));
            lines.push(format!("    Fix: {}", f.remediation));
        }
    }
    if let Some(hint) = summary.get("proHint").and_then(Value::as_str) {
        lines.push(format!("\nNote: {hint}"));
    }
    lines.join("\n")
}

fn resolve_abs(p: &str) -> PathBuf {
    let pb = PathBuf::from(p);
    let joined = if pb.is_absolute() {
        pb
    } else {
        env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(pb)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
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

fn execute_tool_call(name: &str, raw_args: &Map<String, Value>, pro_enabled: bool) -> Value {
    if name == "stackguard_audit_content" {
        let file_path = raw_args
            .get("filePath")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let content = raw_args
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("");
        if file_path.is_empty() || content.is_empty() {
            return json!({
                "isError": true,
                "content": [{ "type": "text", "text": "Both 'filePath' and non-empty 'content' are required." }]
            });
        }
        let result = audit_content(file_path, content, &parse_audit_options(raw_args, pro_enabled));
        let slice = std::slice::from_ref(&result);
        let summary = summarize_results(slice, pro_enabled);
        let text = format_audit_result_text(slice, pro_enabled);
        return json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": { "summary": summary, "result": result }
        });
    }

    if name == "stackguard_audit_workspace" {
        let dir = raw_args
            .get("directory")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(".");
        let abs_dir = resolve_abs(dir);
        if !abs_dir.exists() || !abs_dir.is_dir() {
            return json!({
                "isError": true,
                "content": [{ "type": "text", "text": format!("Directory not found: {}", abs_dir.to_string_lossy()) }]
            });
        }
        let results = audit_workspace_directory(&abs_dir, &parse_audit_options(raw_args, pro_enabled));
        let summary = summarize_results(&results, pro_enabled);
        let text = format_audit_result_text(&results, pro_enabled);
        return json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": { "summary": summary, "results": results }
        });
    }

    if name == "stackguard_list_rules" {
        let category = raw_args
            .get("category")
            .and_then(Value::as_str)
            .and_then(RuleCategory::from_str_opt);
        let severity = raw_args
            .get("severity")
            .and_then(Value::as_str)
            .and_then(Severity::from_str_opt);
        let tier = raw_args
            .get("tier")
            .and_then(Value::as_str)
            .and_then(RuleTier::from_str_opt);

        let rules: Vec<_> = rule_catalog()
            .iter()
            .filter(|r| {
                category.is_none_or(|c| r.category == c)
                    && severity.is_none_or(|s| r.severity == s)
                    && tier.is_none_or(|t| r.tier == t)
            })
            .collect();
        let text = rules
            .iter()
            .map(|r| {
                format!(
                    "{} [{}] [{}] [{}] {}",
                    r.id,
                    r.category.as_str(),
                    r.severity.as_str(),
                    r.tier.as_str(),
                    r.title
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        return json!({
            "content": [{ "type": "text", "text": format!("{} rule(s):\n{}", rules.len(), text) }],
            "structuredContent": { "count": rules.len(), "rules": rules }
        });
    }

    if name == "stackguard_explain_rule" {
        let id = raw_args
            .get("ruleId")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_uppercase())
            .unwrap_or_default();
        let rule = rule_catalog()
            .iter()
            .find(|r| r.id.to_uppercase() == id);
        let Some(rule) = rule else {
            let shown = if id.is_empty() { "(empty)" } else { id.as_str() };
            return json!({
                "isError": true,
                "content": [{ "type": "text", "text": format!("Unknown StackGuard rule ID: {shown}") }]
            });
        };
        let cwe = rule.compliance.cwe.as_deref().unwrap_or("N/A");
        let soc2 = rule
            .compliance
            .soc2
            .as_ref()
            .filter(|v| !v.is_empty())
            .map(|v| v.join(", "))
            .unwrap_or_else(|| "N/A".to_string());
        let iso = rule
            .compliance
            .iso27001
            .as_ref()
            .filter(|v| !v.is_empty())
            .map(|v| v.join(", "))
            .unwrap_or_else(|| "N/A".to_string());
        let dora = rule
            .compliance
            .dora
            .as_ref()
            .filter(|v| !v.is_empty())
            .map(|v| v.join(", "))
            .unwrap_or_else(|| "N/A".to_string());
        let text = [
            format!("{} — {}", rule.id, rule.title),
            format!(
                "Category: {} | Severity: {} | Tier: {}",
                rule.category.as_str(),
                rule.severity.as_str(),
                rule.tier.as_str()
            ),
            format!("Description: {}", rule.description),
            format!("Remediation: {}", rule.remediation),
            format!("Compliance: CWE={cwe} | SOC2={soc2} | ISO27001={iso} | DORA={dora}"),
            format!("Docs: {}", rule.help_uri),
        ]
        .join("\n");
        return json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": { "rule": rule }
        });
    }

    json!({
        "isError": true,
        "content": [{ "type": "text", "text": format!("Unknown tool: {name}") }]
    })
}

pub fn handle_mcp_message(msg: &Value, opts: &McpServerOptions<'_>) -> Option<Value> {
    let has_id = msg.get("id").is_some();
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    let method = msg.get("method").and_then(Value::as_str);

    if let Some(m) = method
        && m.starts_with("notifications/") && !has_id {
            return None;
        }

    if method == Some("initialize") {
        let client_proto = msg
            .get("params")
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("2025-03-26");
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": client_proto,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "stackguard",
                    "version": opts.version
                },
                "instructions": "StackGuard runs 100% locally with zero egress. Use stackguard_audit_content or stackguard_audit_workspace to audit mcp.json, n8n workflows, Docker Compose, Caddyfile, and Traefik configurations."
            }
        }));
    }

    if method == Some("ping") {
        return Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} }));
    }

    if method == Some("tools/list") {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": mcp_tools() }
        }));
    }

    if method == Some("tools/call") {
        let params = msg.get("params").and_then(Value::as_object);
        let tool_name = params
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let empty = Map::new();
        let tool_args = params
            .and_then(|p| p.get("arguments"))
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        if tool_name.is_empty() {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32602, "message": "Missing required params.name" }
            }));
        }
        let call_result = execute_tool_call(tool_name, tool_args, opts.pro_enabled);
        return Some(json!({ "jsonrpc": "2.0", "id": id, "result": call_result }));
    }

    if !has_id {
        return None;
    }

    Some(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32601, "message": format!("Method not found: {}", method.unwrap_or("")) }
    }))
}

fn process_json_text(raw: &str, opts: &McpServerOptions<'_>, stdout: &mut io::StdoutLock<'_>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let parsed: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error: invalid JSON" }
            });
            let _ = writeln!(stdout, "{err_resp}");
            let _ = stdout.flush();
            return;
        }
    };
    if let Some(resp) = handle_mcp_message(&parsed, opts) {
        let _ = writeln!(stdout, "{resp}");
        let _ = stdout.flush();
    }
}

fn starts_with_content_length(buf: &[u8]) -> bool {
    const PREFIX: &[u8] = b"content-length:";
    buf.len() >= PREFIX.len() && buf[..PREFIX.len()].eq_ignore_ascii_case(PREFIX)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_content_length(header: &str) -> Option<usize> {
    for line in header.split('\n') {
        let trimmed = line.trim();
        if trimmed.len() >= 15 && trimmed[..15].eq_ignore_ascii_case("content-length:") {
            let num = trimmed[15..].trim();
            if let Ok(n) = num.parse::<usize>() {
                return Some(n);
            }
        }
    }
    None
}

pub fn run_mcp_stdio_server(opts: &McpServerOptions<'_>) -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let stdout = io::stdout();
    let mut stdout_lock = stdout.lock();

    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];

    loop {
        let n = stdin_lock.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            if !buf.is_empty() {
                let s = String::from_utf8_lossy(&buf);
                if !s.trim().is_empty() {
                    process_json_text(&s, opts, &mut stdout_lock);
                }
            }
            break;
        }
        buf.extend_from_slice(&chunk[..n]);

        loop {
            if buf.is_empty() {
                break;
            }
            if starts_with_content_length(&buf) {
                let Some(header_end) = find_subslice(&buf, b"\r\n\r\n") else {
                    break;
                };
                let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let body_start = header_end + 4;
                let Some(len) = parse_content_length(&header_str) else {
                    buf.drain(..body_start);
                    continue;
                };
                if buf.len() < body_start + len {
                    break;
                }
                let json_text =
                    String::from_utf8_lossy(&buf[body_start..body_start + len]).to_string();
                buf.drain(..body_start + len);
                process_json_text(&json_text, opts, &mut stdout_lock);
                continue;
            }

            let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
                break;
            };
            let line = String::from_utf8_lossy(&buf[..nl]).to_string();
            buf.drain(..=nl);
            process_json_text(&line, opts, &mut stdout_lock);
        }
    }

    let _ = Path::new(".");
    Ok(())
}
