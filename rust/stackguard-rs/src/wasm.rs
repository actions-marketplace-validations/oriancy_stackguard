use crate::engine::auditor::audit_content;
use crate::engine::text_utils::detect_target_type;
use crate::exporters::sarif::{build_sarif_report, SarifOptions};
use crate::rules::catalog::rule_catalog;
use crate::rules::docker::audit_dot_env;
use crate::types::{AuditOptions, AuditResult, Severity, STACKGUARD_VERSION};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn version() -> String {
    STACKGUARD_VERSION.to_string()
}

#[wasm_bindgen]
pub fn rule_catalog_json() -> String {
    serde_json::to_string(rule_catalog()).unwrap_or_else(|_| "[]".to_string())
}

#[wasm_bindgen]
pub fn detect_target_type_str(file_path: &str, content: &str) -> String {
    detect_target_type(file_path, Some(content))
        .as_str()
        .to_string()
}

#[wasm_bindgen]
pub fn audit_content_json(
    file_path: &str,
    content: &str,
    pro_enabled: bool,
    minimum_severity: Option<String>,
) -> String {
    let min_sev = minimum_severity
        .as_deref()
        .and_then(Severity::from_str_opt);
    let res = audit_content(
        file_path,
        content,
        &AuditOptions {
            pro_enabled,
            disabled_rules: Vec::new(),
            minimum_severity: min_sev,
        },
    );
    serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string())
}

#[wasm_bindgen]
pub fn audit_dot_env_json(file_path: &str, content: &str) -> String {
    let findings = audit_dot_env(file_path, content);
    serde_json::to_string(&findings).unwrap_or_else(|_| "[]".to_string())
}

#[wasm_bindgen]
pub fn build_sarif_json(results_json: &str, base_dir: &str) -> String {
    let results: Vec<AuditResult> = serde_json::from_str(results_json).unwrap_or_default();
    let sarif = build_sarif_report(
        &results,
        &SarifOptions {
            base_dir,
            tool_version: STACKGUARD_VERSION,
        },
    );
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}
