use crate::rules::catalog::rule_catalog;
use crate::types::{AuditResult, Severity};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

pub struct SarifOptions<'a> {
    pub base_dir: &'a str,
    pub tool_version: &'a str,
}

fn to_sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    }
}

fn to_security_severity(sev: Severity) -> &'static str {
    match sev {
        Severity::Error => "8.5",
        Severity::Warning => "5.5",
        Severity::Info => "2.5",
    }
}

pub(crate) fn path_relative_posix(base_dir: &str, file_path: &str) -> String {
    if base_dir.is_empty() {
        return file_path.replace('\\', "/");
    }
    let base = Path::new(base_dir);
    let target = Path::new(file_path);
    let base_comps: Vec<Component<'_>> = base.components().collect();
    let target_comps: Vec<Component<'_>> = target.components().collect();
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
    rel.to_string_lossy().replace('\\', "/")
}

fn normalize_uri(file_path: &str, base_dir: &str) -> String {
    let rel = if !base_dir.is_empty() {
        path_relative_posix(base_dir, file_path)
    } else {
        file_path.replace('\\', "/")
    };
    rel.strip_prefix("./").unwrap_or(&rel).to_string()
}

pub(crate) fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

pub fn build_sarif_report(results: &[AuditResult], opts: &SarifOptions<'_>) -> Value {
    let all_findings: Vec<_> = results.iter().flat_map(|r| r.findings.iter()).collect();
    let triggered: HashSet<&str> = all_findings.iter().map(|f| f.rule_id.as_str()).collect();

    let rules: Vec<Value> = rule_catalog()
        .iter()
        .filter(|r| triggered.is_empty() || triggered.contains(r.id.as_str()))
        .map(|r| {
            let name: String = r
                .title
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect();
            let mut tags: Vec<Value> = vec![json!("security"), json!(r.category.as_str())];
            if let Some(ref cwe) = r.compliance.cwe {
                tags.push(json!(cwe));
            }
            if let Some(ref soc2) = r.compliance.soc2 {
                for c in soc2 {
                    tags.push(json!(format!("SOC2:{c}")));
                }
            }
            if let Some(ref iso) = r.compliance.iso27001 {
                for c in iso {
                    tags.push(json!(format!("ISO27001:{c}")));
                }
            }
            if let Some(ref dora) = r.compliance.dora {
                for c in dora {
                    tags.push(json!(format!("DORA:{c}")));
                }
            }

            let mut props = Map::new();
            props.insert("tags".to_string(), Value::Array(tags));
            props.insert(
                "security-severity".to_string(),
                json!(to_security_severity(r.severity)),
            );
            props.insert("precision".to_string(), json!("high"));

            json!({
                "id": r.id,
                "name": name,
                "shortDescription": { "text": r.title },
                "fullDescription": { "text": r.description },
                "help": {
                    "text": format!("{}\n\nRemediation: {}", r.description, r.remediation),
                    "markdown": format!("**{}**\n\n{}\n\n**Remediation:** {}", r.title, r.description, r.remediation),
                },
                "helpUri": r.help_uri,
                "defaultConfiguration": {
                    "level": to_sarif_level(r.severity),
                },
                "properties": Value::Object(props),
            })
        })
        .collect();

    let sarif_results: Vec<Value> = all_findings
        .iter()
        .map(|f| {
            let uri = normalize_uri(&f.file_path, opts.base_dir);
            let fp_full = sha256_hex(&format!("{}|{}|{}|{}", f.rule_id, uri, f.line, f.snippet));
            let fingerprint = &fp_full[..32];

            json!({
                "ruleId": f.rule_id,
                "level": to_sarif_level(f.severity),
                "message": { "text": f.message },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": { "uri": uri },
                            "region": {
                                "startLine": f.line.max(1),
                                "startColumn": f.column.max(1),
                                "endLine": f.end_line.max(1),
                                "endColumn": f.end_column.max(1),
                                "snippet": { "text": f.snippet },
                            }
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": fingerprint,
                },
                "properties": {
                    "category": f.category,
                    "remediation": f.remediation,
                    "compliance": f.compliance,
                }
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "StackGuard",
                        "fullName": "StackGuard — Local MCP, n8n, Docker & Caddy/Traefik Security Auditor",
                        "version": opts.tool_version,
                        "informationUri": "https://stackguard.oriancy.com/",
                        "rules": rules,
                    }
                },
                "results": sarif_results,
                "columnKind": "utf16CodeUnits",
            }
        ]
    })
}
