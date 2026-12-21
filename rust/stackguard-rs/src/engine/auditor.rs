use crate::engine::text_utils::{compute_health_score, detect_target_type, meets_minimum_severity};
use crate::rules::catalog::get_rules_by_category;
use crate::rules::{docker, mcp, n8n, proxy};
use crate::types::{AuditOptions, AuditResult, Finding, RuleTier, Severity, TargetType};
use std::collections::HashSet;
#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

#[cfg(not(target_arch = "wasm32"))]
const IGNORED_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".wrangler",
    "coverage",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
];

#[cfg(not(target_arch = "wasm32"))]
const ALLOWED_HIDDEN_DIRS: &[&str] = &[".cursor", ".vscode", ".windsurf", ".claude"];

pub fn audit_content(file_path: &str, content: &str, options: &AuditOptions) -> AuditResult {
    #[cfg(not(target_arch = "wasm32"))]
    let start = Instant::now();
    let elapsed_ms = || -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            start.elapsed().as_millis() as u64
        }
        #[cfg(target_arch = "wasm32")]
        {
            0
        }
    };
    let target_type = detect_target_type(file_path, Some(content));
    if target_type == TargetType::Unknown {
        return AuditResult {
            file_path: file_path.to_string(),
            target_type: TargetType::Unknown,
            findings: Vec::new(),
            suppressed_pro_count: 0,
            suppressed_pro_rule_ids: Some(Vec::new()),
            score: 100,
            rule_count_evaluated: 0,
            duration_ms: elapsed_ms(),
        };
    }

    let raw_findings: Vec<Finding> = match target_type {
        TargetType::Mcp => mcp::audit_mcp(file_path, content),
        TargetType::N8n => n8n::audit_n8n(file_path, content),
        TargetType::Docker => docker::audit_docker_compose(file_path, content),
        TargetType::Proxy => proxy::audit_proxy_config(file_path, content),
        TargetType::Unknown => Vec::new(),
    };

    let disabled: HashSet<String> = options
        .disabled_rules
        .iter()
        .map(|r| r.to_uppercase())
        .collect();
    let min_sev = options.minimum_severity.unwrap_or(Severity::Info);

    let mut suppressed_pro_count = 0usize;
    let mut suppressed_pro_rule_set: HashSet<String> = HashSet::new();
    let mut filtered: Vec<Finding> = Vec::new();

    for f in raw_findings {
        if disabled.contains(&f.rule_id.to_uppercase()) {
            continue;
        }
        if f.tier == RuleTier::Pro && !options.pro_enabled {
            suppressed_pro_count += 1;
            suppressed_pro_rule_set.insert(f.rule_id);
            continue;
        }
        if !meets_minimum_severity(f.severity, min_sev) {
            continue;
        }
        filtered.push(f);
    }

    filtered.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let cat = target_type.as_category().unwrap();
    let category_rules = get_rules_by_category(cat);
    let evaluated = if options.pro_enabled {
        category_rules.len()
    } else {
        category_rules
            .iter()
            .filter(|r| r.tier == RuleTier::Free)
            .count()
    };

    let mut suppressed_ids: Vec<String> = suppressed_pro_rule_set.into_iter().collect();
    suppressed_ids.sort();

    let score = compute_health_score(&filtered);

    AuditResult {
        file_path: file_path.to_string(),
        target_type,
        findings: filtered,
        suppressed_pro_count,
        suppressed_pro_rule_ids: Some(suppressed_ids),
        score,
        rule_count_evaluated: evaluated,
        duration_ms: elapsed_ms(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
const MAX_SNIFFED_JSON_BYTES: u64 = 5 * 1024 * 1024;

/// n8n names exports after the workflow ("Lead sync.json"), so the file name alone cannot identify them.
#[cfg(not(target_arch = "wasm32"))]
fn is_n8n_export(path: &Path, path_str: &str) -> bool {
    let is_json = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    if !is_json || !fs::metadata(path).is_ok_and(|m| m.len() <= MAX_SNIFFED_JSON_BYTES) {
        return false;
    }
    fs::read_to_string(path)
        .is_ok_and(|content| detect_target_type(path_str, Some(&content)) == TargetType::N8n)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn discover_auditable_files(root_dir: &Path, max_depth: usize) -> Vec<String> {
    let mut results: Vec<String> = Vec::new();
    walk_dir(root_dir, 0, max_depth, &mut results);
    results.sort();
    results
}

#[cfg(not(target_arch = "wasm32"))]
fn walk_dir(dir: &Path, depth: usize, max_depth: usize, results: &mut Vec<String>) {
    if depth > max_depth {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path: PathBuf = entry.path();
        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if ft.is_dir() {
            if IGNORED_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            if name_str.starts_with('.') && !ALLOWED_HIDDEN_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            walk_dir(&path, depth + 1, max_depth, results);
        } else if ft.is_file() {
            let full_str = path.to_string_lossy().to_string();
            if detect_target_type(&full_str, None) != TargetType::Unknown
                || is_n8n_export(&path, &full_str)
            {
                results.push(full_str);
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn audit_workspace_directory(root_dir: &Path, options: &AuditOptions) -> Vec<AuditResult> {
    let files = discover_auditable_files(root_dir, 6);
    let mut results = Vec::new();
    for file_path in files {
        if let Ok(content) = fs::read_to_string(&file_path) {
            let res = audit_content(&file_path, &content, options);
            if res.target_type != TargetType::Unknown {
                results.push(res);
            }
        }
    }
    results
}
