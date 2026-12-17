//! Rust port of `src/rules/n8nRules.ts` (N8N001–N8N022).

use crate::engine::text_utils::{LineIndex, detect_hardcoded_secret};
use crate::rules::finding_builder::{FindingParams, make_finding};
use crate::rules::mcp::js;
use crate::rules::mcp::json_ast::{self, JsVal, JsonCtx, get_property, get_property_entry};
use crate::types::{Finding, QuickFixEdit};
use jsonc_parser::ast::Value;
use regex::Regex;
use std::sync::OnceLock;

macro_rules! lazy_re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).expect("valid regex"))
        }
    };
}

fn dangerous_code_patterns() -> &'static [(&'static str, Regex)] {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATS.get_or_init(|| {
        [
            ("eval()", r"\beval\s*\("),
            ("new Function()", r"\bnew\s+Function\s*\("),
            ("child_process", r"\bchild_process\b"),
            ("execSync/spawnSync", r"\b(?:exec|execSync|spawn|spawnSync)\s*\("),
            ("fs.writeFile/rm", r"\bfs\.(?:writeFile|writeFileSync|rm|rmSync|unlink|unlinkSync)\s*\("),
        ]
        .into_iter()
        .map(|(label, pat)| (label, Regex::new(pat).expect("valid regex")))
        .collect()
    })
}

const SQL_NODE_TYPES: &[&str] = &[
    "n8n-nodes-base.postgres",
    "n8n-nodes-base.mySql",
    "n8n-nodes-base.microsoftSql",
    "n8n-nodes-base.sqlite",
    "n8n-nodes-base.snowflake",
];

lazy_re!(
    paid_ai_or_enrich_re,
    r"(?i)(?:openAi|anthropic|langchain|lmChat|apify|clay|clearbit|apollo|perplexity|gemini)"
);
lazy_re!(
    critical_write_node_re,
    r"(?i)(?:postgres|mySql|stripe|hubspot|salesforce|shopify|jira|slack|gmail|emailSend|httpRequest)"
);
lazy_re!(
    local_http_url_re,
    r"(?i)^http://(?:localhost|127\.0\.0\.1|\[::1\]|host\.docker\.internal|n8n|postgres|redis)(?::[0-9]+)?(?:/|$)"
);
lazy_re!(
    imds_or_ssrf_target_re,
    r"(?i)(?:::ffff:169\.254\.169\.254|::ffff:a9fe:a9fe|169\.254\.169\.254|169\.254\.170\.2|fd00:ec2::254|metadata\.google\.internal|metadata\.goog|100\.100\.100\.200|metadata\.azure\.internal|\b(?:file|gopher|dict)://)"
);
lazy_re!(expr_block_re, r"\{\{[\s\S]*?\}\}");
lazy_re!(expr_block_capture_re, r"\{\{([\s\S]*?)\}\}");
lazy_re!(env_or_vars_expr_re, r"(?i)^\$(?:env|vars)\b");
lazy_re!(dynamic_host_re, r"(?i)^https?://[^/?#]*\{\{");
lazy_re!(http_prefix_re, r"(?i)^http://");
lazy_re!(http_anywhere_re, r"(?i)http://");
lazy_re!(env_secret_expr_re, r"(?i)\$env\.[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASS|PWD|CRED|AUTH)[A-Z0-9_]*");
lazy_re!(query_env_re, r"(?i)\?[^#]*\$env\.");
lazy_re!(bearer_prefix_re, r"(?i)^Bearer\s+");

/// `walkObjectStrings(node, cb)` — visits every string property (and n8n `{name, value}` pairs).
fn walk_object_strings<'a>(node: &'a Value<'a>, cb: &mut dyn FnMut(&'a str, &'a Value<'a>, &'a str)) {
    match node {
        Value::Object(obj) => {
            // Handle n8n header/query parameter pairs: { "name": "Authorization", "value": "Bearer ..." }
            let name_str = get_property(Some(node), "name").and_then(|n| json_ast::value_of(n).as_str());
            let val_node = get_property(Some(node), "value");
            if let (Some(name), Some(val_node)) = (name_str, val_node)
                && let Some(val) = json_ast::value_of(val_node).as_str() {
                    cb(name, val_node, val);
                }

            for prop in &obj.properties {
                let k = prop.name.as_str();
                let v = &prop.value;
                if let Value::StringLit(s) = v {
                    // Avoid double-reporting {name, value} pair when k === "value"
                    if !(k == "value" && name_str.is_some()) {
                        cb(k, v, s.value.as_ref());
                    }
                } else {
                    walk_object_strings(v, cb);
                }
            }
        }
        Value::Array(arr) => {
            for child in &arr.elements {
                walk_object_strings(child, cb);
            }
        }
        _ => {}
    }
}

fn is_local_http_url(u: &str) -> bool {
    local_http_url_re().is_match(u)
}

fn strip_leading_eq(s: &str) -> &str {
    s.strip_prefix('=').unwrap_or(s)
}

fn is_unrestricted_dynamic_http_url(raw_url: &str) -> bool {
    let expr_url = js::trim(strip_leading_eq(js::trim(raw_url)));
    if !expr_block_re().is_match(expr_url) {
        return false;
    }

    let blocks: Vec<&str> = expr_block_capture_re()
        .captures_iter(expr_url)
        .map(|c| js::trim(c.get(1).map_or("", |m| m.as_str())))
        .collect();
    let all_env_or_vars = !blocks.is_empty() && blocks.iter().all(|b| env_or_vars_expr_re().is_match(b));
    if all_env_or_vars {
        return false;
    }

    // Case 1: entire URL starts with an expression (e.g., "={{ $json.url }}", "={{ $fromAI('url') }}")
    if expr_url.starts_with("{{") {
        return true;
    }

    // Case 2: expression interpolated inside the host portion (e.g., "=https://{{ $json.host }}/api")
    dynamic_host_re().is_match(expr_url)
}

struct Emitter<'a> {
    file_path: &'a str,
    line_index: &'a LineIndex<'a>,
    findings: Vec<Finding>,
}

impl Emitter<'_> {
    fn push(&mut self, rule_id: &str, start: usize, end: usize, message: String, quick_fix: Option<QuickFixEdit>) {
        self.findings.push(make_finding(FindingParams {
            rule_id,
            file_path: self.file_path,
            line_index: self.line_index,
            start_offset: start,
            end_offset: end,
            message: Some(message),
            quick_fix,
        }));
    }
}

fn quick_fix(title: &str, start: usize, end: usize, replacement: String) -> Option<QuickFixEdit> {
    Some(QuickFixEdit {
        title: title.to_string(),
        start_offset: start,
        end_offset: end,
        replacement,
    })
}

fn val<'a>(node: Option<&'a Value<'a>>) -> JsVal<'a> {
    node.map_or(JsVal::Undefined, json_ast::value_of)
}

/// `!node || typeof node.value !== "number" || node.value <= 0`
fn lacks_positive_number(node: Option<&Value<'_>>) -> bool {
    match val(node).as_num() {
        Some(n) => n <= 0.0,
        None => true,
    }
}

pub fn audit_n8n(file_path: &str, content: &str) -> Vec<Finding> {
    let line_index = LineIndex::new(content);
    let ctx = JsonCtx {
        line_index: &line_index,
    };
    let mut out = Emitter {
        file_path,
        line_index: &line_index,
        findings: Vec::new(),
    };

    let parse_src = json_ast::bom_neutral(content);
    let Some(root) = json_ast::parse(&parse_src) else {
        return out.findings;
    };
    if !matches!(root, Value::Object(_)) {
        return out.findings;
    }
    let root_ref = Some(&root);

    let Some(Value::Array(nodes_array)) = get_property(root_ref, "nodes") else {
        return out.findings;
    };

    let settings_node = get_property(root_ref, "settings");
    let meta_node = get_property(root_ref, "meta");
    let pin_data_node = get_property(root_ref, "pinData");
    let pin_data_entry = get_property_entry(root_ref, "pinData");

    // N8N006: missing settings.errorWorkflow
    let error_workflow_node = get_property(settings_node, "errorWorkflow");
    if error_workflow_node.is_none() || js::trim(&val(error_workflow_node).to_js_string_or("")).is_empty() {
        let anchor = settings_node.unwrap_or(&root);
        out.push(
            "N8N006",
            ctx.offset(anchor),
            ctx.end_capped(anchor, 30),
            "Workflow settings do not configure 'errorWorkflow'. Production failures will be silent.".to_string(),
            None,
        );
    }

    // N8N015: error execution logging disabled
    if let Some(save_err) = get_property(settings_node, "saveDataErrorExecution")
        && json_ast::value_of(save_err).to_js_string() == "none" {
            out.push(
                "N8N015",
                ctx.offset(save_err),
                ctx.end(save_err),
                "Workflow sets settings.saveDataErrorExecution to 'none', eliminating incident forensics.".to_string(),
                quick_fix(
                    "Set saveDataErrorExecution to \"all\"",
                    ctx.offset(save_err),
                    ctx.end(save_err),
                    "\"all\"".to_string(),
                ),
            );
        }

    // N8N018: missing executionTimeout
    let exec_timeout_node = get_property(settings_node, "executionTimeout");
    if lacks_positive_number(exec_timeout_node) {
        let anchor = exec_timeout_node.or(settings_node).unwrap_or(&root);
        out.push(
            "N8N018",
            ctx.offset(anchor),
            ctx.end_capped(anchor, 30),
            "Workflow settings lack a positive 'executionTimeout'. Stuck runs can tie up workers indefinitely."
                .to_string(),
            None,
        );
    }

    // N8N009: meta.instanceId leak
    if let Some(instance_entry) = get_property_entry(meta_node, "instanceId") {
        let instance_val = &instance_entry.value;
        if !js::trim(&json_ast::value_of(instance_val).to_js_string_or("")).is_empty() {
            out.push(
                "N8N009",
                ctx.offset(instance_entry),
                ctx.end(instance_entry),
                "Workflow JSON leaks 'meta.instanceId'. Strip it before committing to Git.".to_string(),
                quick_fix(
                    "Sanitize meta.instanceId to \"\"",
                    ctx.offset(instance_val),
                    ctx.end(instance_val),
                    "\"\"".to_string(),
                ),
            );
        }
    }

    // N8N020: non-empty pinData committed
    if let (Some(pin_node), Some(pin_entry)) = (pin_data_node, pin_data_entry) {
        let pin_count = match pin_node {
            Value::Object(pin_obj) => pin_obj.properties.len(),
            _ => 0,
        };
        if pin_count > 0 {
            out.push(
                "N8N020",
                ctx.offset(pin_entry),
                ctx.end_capped(pin_entry, 80),
                format!(
                    "Workflow JSON contains {pin_count} pinned sample dataset(s) in 'pinData' (PII/token leak risk)."
                ),
                quick_fix(
                    "Clear pinData to empty object {}",
                    ctx.offset(pin_node),
                    ctx.end(pin_node),
                    "{}".to_string(),
                ),
            );
        }
    }

    // Track workflow-level loop / rate-limit nodes for N8N013
    let mut loop_node: Option<&Value<'_>> = None;
    let mut has_paid_api_node = false;
    let mut has_wait_or_limit_node = false;

    for node_obj in &nodes_array.elements {
        if !matches!(node_obj, Value::Object(_)) {
            continue;
        }
        let node = Some(node_obj);
        let node_name = val(get_property(node, "name")).to_js_string_or("Unnamed Node");
        let node_type = val(get_property(node, "type")).to_js_string_or("");
        let node_type = node_type.as_str();
        let params = get_property(node, "parameters");
        let options = get_property(params, "options");

        if node_type == "n8n-nodes-base.splitInBatches" {
            loop_node = Some(node_obj);
        }
        if paid_ai_or_enrich_re().is_match(node_type) || node_type == "n8n-nodes-base.httpRequest" {
            has_paid_api_node = true;
        }
        if node_type == "n8n-nodes-base.wait" || node_type == "n8n-nodes-base.limit" {
            has_wait_or_limit_node = true;
        }

        // N8N001: Webhook without authentication
        if node_type == "n8n-nodes-base.webhook" || node_type == "n8n-nodes-base.formTrigger" {
            let auth_node = get_property(params, "authentication");
            let auth_val = val(auth_node).as_str().unwrap_or("none");
            if node_type == "n8n-nodes-base.webhook" && (auth_node.is_none() || auth_val == "none" || auth_val.is_empty()) {
                let anchor = auth_node.or(params).unwrap_or(node_obj);
                out.push(
                    "N8N001",
                    ctx.offset(anchor),
                    ctx.end_capped(anchor, 60),
                    format!(
                        "Webhook node '{node_name}' has no authentication ('{auth_val}'). Enable Header/Basic/JWT Auth."
                    ),
                    auth_node.and_then(|a| {
                        quick_fix(
                            "Switch webhook authentication to \"headerAuth\"",
                            ctx.offset(a),
                            ctx.end(a),
                            "\"headerAuth\"".to_string(),
                        )
                    }),
                );
            }

            // N8N014: Webhook returns allEntries or raw lastNode
            let resp_mode = get_property(params, "responseMode");
            let resp_data = get_property(params, "responseData");
            if val(resp_data) == JsVal::Str("allEntries") || val(resp_mode) == JsVal::Str("lastNode") {
                let target = resp_data.or(resp_mode).unwrap_or(node_obj);
                out.push(
                    "N8N014",
                    ctx.offset(target),
                    ctx.end(target),
                    format!(
                        "Webhook '{node_name}' returns unfiltered workflow output ({}). Use an explicit Respond to Webhook node.",
                        json_ast::value_of(target).to_js_string()
                    ),
                    None,
                );
            }

            // N8N019: Wildcard CORS allowedOrigins: "*"
            if let Some(cors) = get_property(options, "allowedOrigins")
                && js::trim(&json_ast::value_of(cors).to_js_string()) == "*" {
                    out.push(
                        "N8N019",
                        ctx.offset(cors),
                        ctx.end(cors),
                        format!(
                            "Webhook '{node_name}' allows wildcard CORS (allowedOrigins: \"*\"). Restrict to explicit origins."
                        ),
                        quick_fix(
                            "Restrict CORS allowedOrigins to explicit domain",
                            ctx.offset(cors),
                            ctx.end(cors),
                            "\"https://app.example.com\"".to_string(),
                        ),
                    );
                }
        }

        // N8N002: Execute Command with dynamic expression
        if node_type == "n8n-nodes-base.executeCommand"
            && let Some(cmd) = get_property(params, "command")
                && json_ast::value_of(cmd).as_str().is_some_and(|c| expr_block_re().is_match(c)) {
                    out.push(
                        "N8N002",
                        ctx.offset(cmd),
                        ctx.end(cmd),
                        format!(
                            "Execute Command node '{node_name}' interpolates dynamic n8n expressions directly into a shell command (command injection)."
                        ),
                        None,
                    );
                }

        // N8N003: Code / Function dangerous patterns + N8N012 deprecated Function node
        if matches!(
            node_type,
            "n8n-nodes-base.code" | "n8n-nodes-base.function" | "n8n-nodes-base.functionItem"
        ) {
            if node_type == "n8n-nodes-base.function" || node_type == "n8n-nodes-base.functionItem" {
                let type_node = get_property(node, "type").unwrap_or(node_obj);
                out.push(
                    "N8N012",
                    ctx.offset(type_node),
                    ctx.end(type_node),
                    format!("Node '{node_name}' uses deprecated '{node_type}'. Migrate to 'n8n-nodes-base.code'."),
                    None,
                );
            }
            let code_node = get_property(params, "jsCode")
                .or_else(|| get_property(params, "functionCode"))
                .or_else(|| get_property(params, "pythonCode"));
            if let Some(code_node) = code_node
                && let Some(code) = json_ast::value_of(code_node).as_str()
                    && let Some((label, _)) = dangerous_code_patterns().iter().find(|(_, re)| re.is_match(code)) {
                        out.push(
                            "N8N003",
                            ctx.offset(code_node),
                            ctx.end_capped(code_node, 100),
                            format!("Code node '{node_name}' invokes dangerous API '{label}'."),
                            None,
                        );
                    }
        }

        // N8N004: allowUnauthorizedCerts: true (in options or params)
        let allow_unauth =
            get_property(options, "allowUnauthorizedCerts").or_else(|| get_property(params, "allowUnauthorizedCerts"));
        if let Some(allow_unauth) = allow_unauth
            && json_ast::value_of(allow_unauth) == JsVal::Bool(true) {
                out.push(
                    "N8N004",
                    ctx.offset(allow_unauth),
                    ctx.end(allow_unauth),
                    format!("Node '{node_name}' disables TLS validation (allowUnauthorizedCerts: true)."),
                    quick_fix(
                        "Set allowUnauthorizedCerts to false",
                        ctx.offset(allow_unauth),
                        ctx.end(allow_unauth),
                        "false".to_string(),
                    ),
                );
            }

        // HTTP Request checks: N8N007 (retryOnFail), N8N008 (timeout), N8N016 (http://)
        if node_type == "n8n-nodes-base.httpRequest" {
            let retry_node = get_property(node, "retryOnFail");
            if val(retry_node) != JsVal::Bool(true) {
                let name_prop = get_property(node, "name").unwrap_or(node_obj);
                let qf = match retry_node {
                    Some(r) if json_ast::value_of(r) == JsVal::Bool(false) => {
                        quick_fix("Enable retryOnFail: true", ctx.offset(r), ctx.end(r), "true".to_string())
                    }
                    _ => {
                        let insert_at = ctx.offset(node_obj) + 1;
                        quick_fix(
                            "Add \"retryOnFail\": true, \"maxTries\": 3 to HTTP Request node",
                            insert_at,
                            insert_at,
                            "\n      \"retryOnFail\": true,\n      \"maxTries\": 3,".to_string(),
                        )
                    }
                };
                let target = retry_node.unwrap_or(name_prop);
                out.push(
                    "N8N007",
                    ctx.offset(target),
                    ctx.end(target),
                    format!("HTTP Request node '{node_name}' does not enable retryOnFail."),
                    qf,
                );
            }

            let timeout_node = get_property(options, "timeout");
            if lacks_positive_number(timeout_node) {
                let anchor = timeout_node.or(options).or(params).unwrap_or(node_obj);
                out.push(
                    "N8N008",
                    ctx.offset(anchor),
                    ctx.end_capped(anchor, 60),
                    format!("HTTP Request node '{node_name}' is missing an explicit options.timeout."),
                    None,
                );
            }

            if let Some(url_node) = get_property(params, "url")
                && let Some(url_value) = json_ast::value_of(url_node).as_str() {
                    let raw_url = js::trim(url_value);
                    let u = strip_leading_eq(raw_url);
                    let (s, e) = (ctx.offset(url_node), ctx.end(url_node));
                    if imds_or_ssrf_target_re().is_match(u) {
                        out.push(
                            "N8N021",
                            s,
                            e,
                            format!(
                                "HTTP Request node '{node_name}' targets cloud metadata (IMDS) or an unsafe SSRF scheme ({u})."
                            ),
                            None,
                        );
                    } else if is_unrestricted_dynamic_http_url(raw_url) {
                        out.push(
                            "N8N022",
                            s,
                            e,
                            format!(
                                "HTTP Request node '{node_name}' builds its full URL or hostname from an unrestricted dynamic expression ({raw_url}). Pin a fixed HTTPS host or allowlist domains."
                            ),
                            None,
                        );
                    }

                    if http_prefix_re().is_match(u) && !is_local_http_url(u) && !imds_or_ssrf_target_re().is_match(u) {
                        out.push(
                            "N8N016",
                            s,
                            e,
                            format!("HTTP Request node '{node_name}' uses cleartext HTTP ({u}). Upgrade to HTTPS."),
                            quick_fix(
                                "Upgrade HTTP Request URL to HTTPS",
                                s,
                                e,
                                js::json_stringify(&http_anywhere_re().replace(url_value, "https://")),
                            ),
                        );
                    }
                }
        }

        // N8N011: SQL node interpolation without queryReplacement
        if SQL_NODE_TYPES.contains(&node_type) {
            let query_node = get_property(params, "query");
            let replacement_node = get_property(options, "queryReplacement");
            if let Some(query_node) = query_node {
                let has_expr = json_ast::value_of(query_node)
                    .as_str()
                    .is_some_and(|q| expr_block_re().is_match(q));
                if has_expr && replacement_node.is_none() {
                    out.push(
                        "N8N011",
                        ctx.offset(query_node),
                        ctx.end_capped(query_node, 100),
                        format!(
                            "SQL node '{node_name}' interpolates dynamic expression directly into SQL query without parameterized queryReplacement."
                        ),
                        None,
                    );
                }
            }
        }

        // N8N017: continueOnFail / silent error swallowing on critical node
        if critical_write_node_re().is_match(node_type) {
            let continue_node = get_property(node, "continueOnFail");
            let on_error_node = get_property(node, "onError");
            if (val(continue_node) == JsVal::Bool(true) || val(on_error_node) == JsVal::Str("continueRegularOutput"))
                && let Some(target) = continue_node.or(on_error_node) {
                    out.push(
                        "N8N017",
                        ctx.offset(target),
                        ctx.end(target),
                        format!(
                            "Critical node '{node_name}' silently swallows errors instead of routing to an error/DLQ branch."
                        ),
                        None,
                    );
                }
        }

        // Walk all parameter strings for N8N005 (hardcoded secrets) and N8N010 ($env in query / respondToWebhook)
        if let Some(params) = params {
            walk_object_strings(params, &mut |k, v_node, v_str| {
                let (s, e) = (ctx.offset(v_node), ctx.end(v_node));

                // N8N010: $env secret leaked in query URL or Respond to Webhook body
                if env_secret_expr_re().is_match(v_str) {
                    let is_query_leak = (k == "url" && query_env_re().is_match(v_str))
                        || node_type == "n8n-nodes-base.respondToWebhook";
                    if is_query_leak {
                        out.push(
                            "N8N010",
                            s,
                            e,
                            format!(
                                "Node '{node_name}' exposes sensitive $env variable in URL query string or webhook response."
                            ),
                            None,
                        );
                    }
                }

                // N8N005: hardcoded API key / Bearer token / password
                if let Some(secret_kind) = detect_hardcoded_secret(v_str, Some(k)) {
                    let safe_env = js::safe_env_name(k, "API_SECRET");
                    let is_bearer = bearer_prefix_re().is_match(js::trim(v_str));
                    let replacement = if is_bearer {
                        format!("\"=Bearer {{{{ $env.{safe_env} }}}}\"")
                    } else {
                        format!("\"={{{{ $env.{safe_env} }}}}\"")
                    };
                    out.push(
                        "N8N005",
                        s,
                        e,
                        format!(
                            "Node '{node_name}' contains {secret_kind} in '{k}'. Move to n8n Credentials or $env."
                        ),
                        quick_fix("Replace secret with n8n $env expression", s, e, replacement),
                    );
                }
            });
        }
    }

    // N8N013: Unbounded SplitInBatches loop with paid LLM/HTTP node and no Wait/Limit guard
    if let Some(loop_node) = loop_node
        && has_paid_api_node && !has_wait_or_limit_node {
            let loop_name = val(get_property(Some(loop_node), "name")).to_js_string_or("SplitInBatches");
            out.push(
                "N8N013",
                ctx.offset(loop_node),
                ctx.end_capped(loop_node, 60),
                format!(
                    "Loop node '{loop_name}' invokes external/LLM APIs without a Wait/Limit rate guard (runaway API cost risk)."
                ),
                None,
            );
        }

    out.findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    fn find<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
        findings
            .iter()
            .find(|f| f.rule_id == id)
            .unwrap_or_else(|| panic!("missing {id} in {:?}", ids(findings)))
    }

    #[test]
    fn requires_nodes_array() {
        assert!(audit_n8n("w.json", "{}").is_empty());
        assert!(audit_n8n("w.json", "{\"nodes\": {}}").is_empty());
        assert!(audit_n8n("w.json", "[1]").is_empty());
        assert!(audit_n8n("w.json", "{\"nodes\": [").is_empty());
    }

    #[test]
    fn workflow_level_rules() {
        let content = r#"{"nodes": [], "settings": {"saveDataErrorExecution": "none"},
"meta": {"instanceId": "abc123"}, "pinData": {"Webhook": [{"json": {}}]}}"#;
        let f = audit_n8n("w.json", content);
        assert_eq!(ids(&f), vec!["N8N006", "N8N015", "N8N018", "N8N009", "N8N020"]);
        let n8n009 = find(&f, "N8N009");
        assert_eq!(&content[n8n009.start_offset..n8n009.end_offset], "\"instanceId\": \"abc123\"");
        let qf = n8n009.quick_fix.as_ref().unwrap();
        assert_eq!(&content[qf.start_offset..qf.end_offset], "\"abc123\"");
        let n8n020 = find(&f, "N8N020");
        assert_eq!(
            n8n020.message,
            "Workflow JSON contains 1 pinned sample dataset(s) in 'pinData' (PII/token leak risk)."
        );
        let n8n006 = find(&f, "N8N006");
        assert_eq!(n8n006.end_offset - n8n006.start_offset, 30);
    }

    #[test]
    fn leading_bom_is_whitespace_like_js() {
        // TS reference: N8N006 + N8N018 on `{}` at column 25 (UTF-16 offset 24, BOM = 1 unit).
        let content = "\u{FEFF}{\"nodes\":[],\"settings\":{}}";
        let f = audit_n8n("w.json", content);
        assert_eq!(ids(&f), vec!["N8N006", "N8N018"]);
        assert_eq!((f[0].line, f[0].column, f[0].end_column), (1, 25, 27));
    }

    #[test]
    fn clean_settings_produce_no_workflow_findings() {
        let content = r#"{"nodes": [], "settings": {"errorWorkflow": "42", "executionTimeout": 300}}"#;
        assert!(audit_n8n("w.json", content).is_empty());
    }

    #[test]
    fn webhook_http_code_and_secret_rules() {
        let content = r#"{
  "nodes": [
    {"name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"authentication": "none", "responseMode": "lastNode", "options": {"allowedOrigins": "*"}}},
    {"name": "Fetch", "type": "n8n-nodes-base.httpRequest", "parameters": {"url": "http://api.example.com/x?k={{ $env.API_KEY }}",
      "headerParameters": {"parameters": [{"name": "Authorization", "value": "Bearer abcdefghijklmnopqrstuvwxyz0123"}]},
      "options": {"allowUnauthorizedCerts": true}}, "continueOnFail": true},
    {"name": "Fn", "type": "n8n-nodes-base.function", "parameters": {"functionCode": "require('child_process')"}},
    {"name": "Loop", "type": "n8n-nodes-base.splitInBatches", "parameters": {}}
  ],
  "settings": {"errorWorkflow": "1", "executionTimeout": 60}
}"#;
        let f = audit_n8n("w.json", content);
        assert_eq!(
            ids(&f),
            vec![
                "N8N001", "N8N014", "N8N019", "N8N004", "N8N007", "N8N008", "N8N016", "N8N017", "N8N010", "N8N005",
                "N8N012", "N8N003", "N8N013"
            ]
        );
        let n8n001 = find(&f, "N8N001");
        assert_eq!(
            n8n001.message,
            "Webhook node 'Hook' has no authentication ('none'). Enable Header/Basic/JWT Auth."
        );
        assert_eq!(n8n001.quick_fix.as_ref().unwrap().replacement, "\"headerAuth\"");
        assert_eq!(
            find(&f, "N8N014").message,
            "Webhook 'Hook' returns unfiltered workflow output (lastNode). Use an explicit Respond to Webhook node."
        );
        let n8n005 = find(&f, "N8N005");
        assert_eq!(
            n8n005.message,
            "Node 'Fetch' contains Bearer JWT/token in 'Authorization'. Move to n8n Credentials or $env."
        );
        assert_eq!(
            n8n005.quick_fix.as_ref().unwrap().replacement,
            "\"=Bearer {{ $env.AUTHORIZATION }}\""
        );
        let n8n007 = find(&f, "N8N007");
        let qf = n8n007.quick_fix.as_ref().unwrap();
        assert_eq!(qf.start_offset, qf.end_offset);
        assert_eq!(&content[qf.start_offset - 1..qf.start_offset], "{");
        assert_eq!(
            find(&f, "N8N016").quick_fix.as_ref().unwrap().replacement,
            "\"https://api.example.com/x?k={{ $env.API_KEY }}\""
        );
        assert_eq!(
            find(&f, "N8N003").message,
            "Code node 'Fn' invokes dangerous API 'child_process'."
        );
        assert_eq!(
            find(&f, "N8N013").message,
            "Loop node 'Loop' invokes external/LLM APIs without a Wait/Limit rate guard (runaway API cost risk)."
        );
    }

    #[test]
    fn ssrf_and_dynamic_url_rules() {
        let content = r#"{"nodes": [
{"name": "A", "type": "n8n-nodes-base.httpRequest", "retryOnFail": true, "parameters": {"url": "http://169.254.169.254/latest", "options": {"timeout": 1000}}},
{"name": "B", "type": "n8n-nodes-base.httpRequest", "retryOnFail": true, "parameters": {"url": "={{ $json.target }}", "options": {"timeout": 1000}}},
{"name": "C", "type": "n8n-nodes-base.httpRequest", "retryOnFail": true, "parameters": {"url": "=https://{{ $env.HOST }}/x", "options": {"timeout": 1000}}},
{"name": "D", "type": "n8n-nodes-base.postgres", "parameters": {"query": "SELECT * FROM t WHERE id = {{ $json.id }}"}},
{"name": "E", "type": "n8n-nodes-base.executeCommand", "parameters": {"command": "ls {{ $json.dir }}"}}
], "settings": {"errorWorkflow": "1", "executionTimeout": 60}}"#;
        let f = audit_n8n("w.json", content);
        assert_eq!(ids(&f), vec!["N8N021", "N8N022", "N8N011", "N8N002"]);
        assert_eq!(
            find(&f, "N8N021").message,
            "HTTP Request node 'A' targets cloud metadata (IMDS) or an unsafe SSRF scheme (http://169.254.169.254/latest)."
        );
    }

    #[test]
    fn unrestricted_dynamic_url_helper() {
        assert!(is_unrestricted_dynamic_http_url("={{ $json.url }}"));
        assert!(is_unrestricted_dynamic_http_url("=https://{{ $json.host }}/api"));
        assert!(!is_unrestricted_dynamic_http_url("=https://api.example.com/{{ $json.id }}"));
        assert!(!is_unrestricted_dynamic_http_url("={{ $env.BASE_URL }}"));
        assert!(!is_unrestricted_dynamic_http_url("https://api.example.com"));
    }

    #[test]
    fn n8n005_ignores_dynamic_runtime_expressions_but_catches_real_secrets() {
        let content = r#"{"nodes": [
{"name": "Creds", "type": "n8n-nodes-base.set", "parameters": {
  "AUTH": "={{ $json.AUTH }}",
  "application_token": "={{ $json.body['auth[application_token]'] }}",
  "access_token": "={{ $('Get Token').first().json.access_token }}",
  "Authorization": "=Bearer {{ $json.access_token }}",
  "CLIENT_SECRET": "example_hardcoded_client_secret_99887766"
}}
], "settings": {"errorWorkflow": "1", "executionTimeout": 60}}"#;
        let f = audit_n8n("bitrix.json", content);
        let n8n005: Vec<_> = f.iter().filter(|x| x.rule_id == "N8N005").collect();
        assert_eq!(n8n005.len(), 1, "expected only hardcoded CLIENT_SECRET, got {:?}", n8n005);
        assert!(n8n005[0].message.contains("CLIENT_SECRET"));

        // Hardcoded secret prefix inside an n8n expression must remain caught
        let leaked = format!("={{{{ \"{}_{}_{}\" }}}}", "sk", "live", "1234567890abcdefghijklmnop");
        assert_eq!(
            crate::engine::text_utils::detect_hardcoded_secret(&leaked, Some("API_KEY")).as_deref(),
            Some("Stripe live key")
        );
    }
}
