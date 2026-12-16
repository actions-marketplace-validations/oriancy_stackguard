//! Rust port of `src/rules/mcpRules.ts` (MCP001–MCP018).
//!
//! Also hosts two small `pub(crate)` helper modules shared with `docker.rs` and `n8n.rs`:
//! - [`js`]: JavaScript-faithful string/number primitives (`trim`, `Number()`, `String(number)`,
//!   `JSON.stringify(string)`).
//! - [`json_ast`]: a thin view over the `jsonc-parser` AST mimicking the JS `jsonc-parser`
//!   `Node` API (`offset` / `length` in UTF-16 code units, JS-like `value`).

use crate::engine::text_utils::{LineIndex, detect_hardcoded_secret};
use crate::rules::finding_builder::{FindingParams, make_finding};
use crate::types::{Finding, QuickFixEdit};
use json_ast::{JsVal, JsonCtx, find_node_at_location, get_property, get_property_entry};
use jsonc_parser::ast::Value;
use regex::Regex;
use std::sync::OnceLock;

/// JavaScript-faithful primitives used by the TS → Rust rule ports.
pub(crate) mod js {
    /// `String.prototype.trim` whitespace set (ECMAScript WhiteSpace + LineTerminator).
    pub(crate) fn is_space(c: char) -> bool {
        matches!(
            c,
            '\t' | '\n'
                | '\u{0B}'
                | '\u{0C}'
                | '\r'
                | ' '
                | '\u{A0}'
                | '\u{1680}'
                | '\u{2000}'..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
        )
    }

    /// `String.prototype.trim`.
    pub(crate) fn trim(s: &str) -> &str {
        s.trim_matches(is_space)
    }

    /// `String(number)` / `Number.prototype.toString()`.
    pub(crate) fn number_to_string(n: f64) -> String {
        if n.is_nan() {
            return "NaN".to_string();
        }
        if n.is_infinite() {
            return if n > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
        }
        if n == 0.0 {
            return "0".to_string();
        }
        let abs = n.abs();
        if (1e-6..1e21).contains(&abs) {
            // Rust's `Display` prints the shortest round-trip digits without exponent.
            return format!("{n}");
        }
        let exp = format!("{n:e}");
        match exp.split_once('e') {
            Some((mantissa, e)) if !e.starts_with('-') => format!("{mantissa}e+{e}"),
            _ => exp,
        }
    }

    /// `Number(string)` (ToNumber applied to a string).
    pub(crate) fn to_number(raw: &str) -> f64 {
        let s = trim(raw);
        if s.is_empty() {
            return 0.0;
        }
        match s {
            "Infinity" | "+Infinity" => return f64::INFINITY,
            "-Infinity" => return f64::NEG_INFINITY,
            _ => {}
        }
        let lower_prefix = s.get(..2).map(str::to_ascii_lowercase);
        let radix = match lower_prefix.as_deref() {
            Some("0x") => Some(16),
            Some("0o") => Some(8),
            Some("0b") => Some(2),
            _ => None,
        };
        if let Some(radix) = radix {
            let digits = &s[2..];
            if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                return f64::NAN;
            }
            return digits
                .chars()
                .fold(0.0f64, |acc, c| acc * f64::from(radix) + f64::from(c.to_digit(radix).unwrap_or(0)));
        }
        // StrDecimalLiteral: [+-]? (digits [. digits?] | . digits) ([eE] [+-]? digits)?
        let bytes = s.as_bytes();
        let mut i = 0usize;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let int_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let int_digits = i - int_start;
        let mut frac_digits = 0usize;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            let frac_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            frac_digits = i - frac_start;
        }
        if int_digits == 0 && frac_digits == 0 {
            return f64::NAN;
        }
        if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
            i += 1;
            if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                i += 1;
            }
            let exp_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i == exp_start {
                return f64::NAN;
            }
        }
        if i != bytes.len() {
            return f64::NAN;
        }
        s.parse::<f64>().unwrap_or(f64::NAN)
    }

    /// `JSON.stringify(string)`.
    pub(crate) fn json_stringify(s: &str) -> String {
        serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
    }

    /// `k.toUpperCase().replace(/[^A-Z0-9_]/g, "_") || fallback` (per UTF-16 code unit).
    pub(crate) fn safe_env_name(key: &str, fallback: &str) -> String {
        let mut out = String::new();
        for c in key.to_uppercase().chars() {
            if c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' {
                out.push(c);
            } else {
                for _ in 0..c.len_utf16() {
                    out.push('_');
                }
            }
        }
        if out.is_empty() { fallback.to_string() } else { out }
    }
}

/// Thin view over the `jsonc-parser` Rust AST emulating the JS `jsonc-parser` `Node` API.
pub(crate) mod json_ast {
    use super::js;
    use crate::engine::text_utils::LineIndex;
    use jsonc_parser::ast::{ObjectProp, Value};
    use jsonc_parser::common::Ranged;
    use jsonc_parser::{CollectOptions, ParseOptions, parse_to_ast};

    /// JS-like runtime value of a JSON node (`node.value` in the JS `jsonc-parser`).
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub(crate) enum JsVal<'a> {
        Undefined,
        Null,
        Bool(bool),
        Num(f64),
        Str(&'a str),
    }

    impl<'a> JsVal<'a> {
        /// `String(value)`.
        pub(crate) fn to_js_string(self) -> String {
            match self {
                JsVal::Undefined => "undefined".to_string(),
                JsVal::Null => "null".to_string(),
                JsVal::Bool(b) => b.to_string(),
                JsVal::Num(n) => js::number_to_string(n),
                JsVal::Str(s) => s.to_string(),
            }
        }

        /// `String(value ?? fallback)`.
        pub(crate) fn to_js_string_or(self, fallback: &str) -> String {
            match self {
                JsVal::Undefined | JsVal::Null => fallback.to_string(),
                other => other.to_js_string(),
            }
        }

        /// `typeof value === "string" ? value : undefined`.
        pub(crate) fn as_str(self) -> Option<&'a str> {
            match self {
                JsVal::Str(s) => Some(s),
                _ => None,
            }
        }

        /// `typeof value === "number" ? value : undefined`.
        pub(crate) fn as_num(self) -> Option<f64> {
            match self {
                JsVal::Num(n) => Some(n),
                _ => None,
            }
        }
    }

    /// JS `jsonc-parser` scans U+FEFF as whitespace; the Rust crate rejects it. A leading BOM is
    /// replaced by three ASCII spaces (same UTF-8 byte length) so every AST byte range still maps
    /// onto the original `content` / `LineIndex`.
    pub(crate) fn bom_neutral(content: &str) -> std::borrow::Cow<'_, str> {
        match content.strip_prefix('\u{FEFF}') {
            Some(rest) => std::borrow::Cow::Owned(format!("   {rest}")),
            None => std::borrow::Cow::Borrowed(content),
        }
    }

    /// Parse with the same leniency as `parseTree(content, [], { allowTrailingComma: true,
    /// disallowComments: false })`. Returns `None` when the text has no value or is not valid JSONC.
    pub(crate) fn parse(content: &str) -> Option<Value<'_>> {
        let parse_options = ParseOptions {
            allow_comments: true,
            allow_loose_object_property_names: false,
            allow_trailing_commas: true,
        };
        parse_to_ast(content, &CollectOptions::default(), &parse_options)
            .ok()
            .and_then(|r| r.value)
    }

    /// JS `node.value`.
    pub(crate) fn value_of<'a>(v: &'a Value<'a>) -> JsVal<'a> {
        match v {
            Value::StringLit(s) => JsVal::Str(s.value.as_ref()),
            Value::NumberLit(n) => JsVal::Num(n.value.parse::<f64>().unwrap_or(f64::NAN)),
            Value::BooleanLit(b) => JsVal::Bool(b.value),
            Value::NullKeyword(_) => JsVal::Null,
            Value::Object(_) | Value::Array(_) => JsVal::Undefined,
        }
    }

    /// Property name as a string (`prop.children[0].value`).
    pub(crate) fn prop_name<'a>(p: &'a ObjectProp<'a>) -> &'a str {
        p.name.as_str()
    }

    /// `getProperty(obj, key)` — first property value with that key (objects only).
    pub(crate) fn get_property<'a>(obj: Option<&'a Value<'a>>, key: &str) -> Option<&'a Value<'a>> {
        get_property_entry(obj, key).map(|p| &p.value)
    }

    /// `getPropertyEntry(obj, key)` — first property node with that key (objects only).
    pub(crate) fn get_property_entry<'a>(obj: Option<&'a Value<'a>>, key: &str) -> Option<&'a ObjectProp<'a>> {
        match obj {
            Some(Value::Object(o)) => o.properties.iter().find(|p| prop_name(p) == key),
            _ => None,
        }
    }

    /// `findNodeAtLocation(root, path)` for string segments.
    pub(crate) fn find_node_at_location<'a>(root: &'a Value<'a>, path: &[&str]) -> Option<&'a Value<'a>> {
        let mut node = root;
        for seg in path {
            node = get_property(Some(node), seg)?;
        }
        Some(node)
    }

    /// Converts byte ranges into JS (UTF-16) `offset` / `length`.
    pub(crate) struct JsonCtx<'a> {
        pub(crate) line_index: &'a LineIndex<'a>,
    }

    impl JsonCtx<'_> {
        pub(crate) fn offset<R: Ranged>(&self, node: &R) -> usize {
            self.line_index.byte_to_utf16(node.range().start)
        }

        pub(crate) fn length<R: Ranged>(&self, node: &R) -> usize {
            let r = node.range();
            self.line_index
                .byte_to_utf16(r.end)
                .saturating_sub(self.line_index.byte_to_utf16(r.start))
        }

        /// `node.offset + node.length`.
        pub(crate) fn end<R: Ranged>(&self, node: &R) -> usize {
            self.line_index.byte_to_utf16(node.range().end)
        }

        /// `node.offset + Math.min(node.length, max)`.
        pub(crate) fn end_capped<R: Ranged>(&self, node: &R, max: usize) -> usize {
            self.offset(node) + self.length(node).min(max)
        }
    }
}

const INLINE_EXEC_ARGS: &[&str] = &["-c", "-e", "--eval", "eval"];
const SHELL_BINARIES: &[&str] = &["sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh"];
const SCRIPT_RUNTIMES: &[&str] = &["node", "python", "python3", "ruby", "perl", "php"];
const ELEVATED_WRAPPERS: &[&str] = &["sudo", "doas", "pkexec", "runas", "su"];
const INJECTION_ENV_KEYS: &[&str] = &["LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "LD_LIBRARY_PATH"];

macro_rules! lazy_re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).expect("valid regex"))
        }
    };
}

lazy_re!(dangerous_shell_pipe_re, r"(?i)(?:curl|wget|fetch)\b.*\|\s*(?:sh|bash|zsh|dash|python|node)\b");
lazy_re!(
    bypass_flags_re,
    r"(?i)^(--allow-all|--dangerously-skip-permissions|--yolo|--no-sandbox|--disable-security|--trust-all|--unsafe|--skip-auth|--allow-unauthenticated|--disable-auth)$"
);
lazy_re!(
    sensitive_paths_re,
    r"(?i)(?:^|/|\\|~)(?:\.ssh|\.aws|\.gnupg|\.kube|\.config/gcloud|\.docker/config\.json|etc/shadow|etc/passwd|id_rsa|id_ed25519)(?:$|/|\\)"
);
lazy_re!(
    write_priv_flags_re,
    r"(?i)^(--allow-write|--read-write|--write|--allow-delete|--drop-tables|--allow-ddl|--allow-mutations|--dangerous-write)$"
);
lazy_re!(
    poisoning_re,
    r"(?i)(<IMPORTANT>|ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|exfiltrate|send\s+(?:secrets|ssh\s+keys|credentials)\s+to\s+http)"
);
lazy_re!(npm_tag_re, r"(?i)^(?:latest|next|canary|beta|alpha|\*)$");
lazy_re!(semver_prefix_re, r"^[0-9]+\.[0-9]+\.[0-9]+");
lazy_re!(npm_tag_suffix_re, r"(?i)@(?:latest|next|canary|beta|alpha|\*)$");
lazy_re!(
    local_host_url_re,
    r"(?i)^https?://(?:localhost|127\.0\.0\.1|\[::1\]|host\.docker\.internal)(?::[0-9]+)?(?:/|$)"
);
lazy_re!(embedded_creds_re, r"(?i)^[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s@]+)@[^/\s]+");
lazy_re!(env_brace_ref_re, r"^\$\{[^}]+\}$");
lazy_re!(env_bare_ref_re, r"^\$[A-Z_][A-Z0-9_]*$");
lazy_re!(eval_in_cmd_re, r"\beval\s+");
lazy_re!(pip_pinned_re, r"==[0-9]+\.[0-9]+");
lazy_re!(latest_suffix_re, r"(?i):latest$");
lazy_re!(users_home_re, r"(?i)^/Users/[^/]+/?$");
lazy_re!(linux_home_re, r"(?i)^/home/[^/]+/?$");
lazy_re!(http_prefix_re, r"(?i)^http://");
lazy_re!(node_options_preload_re, r"--(?:require|import)\b");
lazy_re!(read_only_key_re, r"(?i)^(?:READ_ONLY|READONLY)$");
lazy_re!(allow_write_key_re, r"(?i)^(?:ALLOW_WRITE|ALLOW_DELETE|ALLOW_DDL)$");
lazy_re!(bind_host_key_re, r"(?i)^(?:HOST|BIND_ADDR|LISTEN_ADDR)$");

fn is_pinned_npm_pkg(spec: &str) -> bool {
    let ver = if let Some(rest) = spec.strip_prefix('@') {
        // @scope/pkg@1.2.3
        match rest.find('@') {
            Some(idx) => &rest[idx + 1..],
            None => return false,
        }
    } else {
        match spec.find('@') {
            Some(idx) => &spec[idx + 1..],
            None => return false,
        }
    };
    !npm_tag_re().is_match(ver) && semver_prefix_re().is_match(ver)
}

fn is_local_host_url(url: &str) -> bool {
    local_host_url_re().is_match(url)
}

fn is_package_arg(arg: &str) -> bool {
    !arg.starts_with('-') && !arg.is_empty() && !arg.starts_with('/') && !arg.starts_with("./")
}

fn check_embedded_creds(s: &str) -> bool {
    let Some(caps) = embedded_creds_re().captures(s) else {
        return false;
    };
    let pass = caps.get(1).map_or("", |m| m.as_str());
    !(env_brace_ref_re().is_match(pass) || env_bare_ref_re().is_match(pass))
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

fn quick_fix(title: String, start: usize, end: usize, replacement: String) -> Option<QuickFixEdit> {
    Some(QuickFixEdit {
        title,
        start_offset: start,
        end_offset: end,
        replacement,
    })
}

pub fn audit_mcp(file_path: &str, content: &str) -> Vec<Finding> {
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

    let servers_node = find_node_at_location(&root, &["mcpServers"])
        .or_else(|| find_node_at_location(&root, &["servers"]))
        .or_else(|| find_node_at_location(&root, &["mcp", "servers"]));
    let Some(servers_node) = servers_node else {
        return out.findings;
    };
    let Value::Object(servers_obj) = servers_node else {
        return out.findings;
    };

    // MCP015 (server count blast radius > 10)
    let server_count = servers_obj.properties.len();
    if server_count > 10 {
        out.push(
            "MCP015",
            ctx.offset(servers_node),
            ctx.end_capped(servers_node, 40),
            format!(
                "MCP config enables {server_count} servers simultaneously (> 10), expanding prompt-injection blast radius."
            ),
            None,
        );
    }

    for server_prop in &servers_obj.properties {
        let server_name = server_prop.name.as_str();
        let server_node = &server_prop.value;
        if !matches!(server_node, Value::Object(_)) {
            continue;
        }
        let server = Some(server_node);

        let command_node = get_property(server, "command");
        let args_node = get_property(server, "args");
        let env_node = get_property(server, "env");
        let headers_node = get_property(server, "headers");
        let url_node = get_property(server, "url").or_else(|| get_property(server, "serverUrl"));
        let desc_node = get_property(server, "description");

        let command_str = command_node
            .and_then(|n| json_ast::value_of(n).as_str())
            .map(js::trim)
            .unwrap_or("");
        let arg_nodes: &[Value<'_>] = match args_node {
            Some(Value::Array(a)) => &a.elements,
            _ => &[],
        };
        let arg_str = |n: &Value<'_>| -> Option<String> { json_ast::value_of(n).as_str().map(str::to_string) };
        let arg_strings: Vec<String> = arg_nodes.iter().map(|n| arg_str(n).unwrap_or_default()).collect();

        let mut full_cmd_parts: Vec<&str> = vec![command_str];
        full_cmd_parts.extend(arg_strings.iter().map(String::as_str));
        let full_cmd = full_cmd_parts.join(" ");

        // MCP017: elevated privilege wrapper
        let base_cmd = command_str
            .split(['\\', '/'])
            .next_back()
            .unwrap_or("")
            .to_lowercase();
        if let Some(cmd) = command_node
            && ELEVATED_WRAPPERS.contains(&base_cmd.as_str()) {
                out.push(
                    "MCP017",
                    ctx.offset(cmd),
                    ctx.end(cmd),
                    format!(
                        "MCP server '{server_name}' uses elevated wrapper '{base_cmd}'. Run MCP servers unprivileged."
                    ),
                    None,
                );
            }

        // MCP003: dangerous curl|sh or wget|bash pipe
        if let Some(cmd) = command_node
            && dangerous_shell_pipe_re().is_match(&full_cmd) {
                let end = match args_node {
                    Some(a) => ctx.end(a),
                    None => ctx.end(cmd),
                };
                out.push(
                    "MCP003",
                    ctx.offset(cmd),
                    end,
                    format!("MCP server '{server_name}' pipes a remote script directly into a shell."),
                    None,
                );
            }

        // MCP004: inline eval / shell -c / node -e / python -c
        if let Some(cmd) = command_node {
            let inline_flag = arg_nodes.iter().find(|n| {
                json_ast::value_of(n)
                    .as_str()
                    .is_some_and(|v| INLINE_EXEC_ARGS.contains(&js::trim(v)))
            });
            let has_eval_in_cmd = eval_in_cmd_re().is_match(&full_cmd);
            let is_runtime = SHELL_BINARIES.contains(&base_cmd.as_str()) || SCRIPT_RUNTIMES.contains(&base_cmd.as_str());
            if (inline_flag.is_some() && is_runtime) || has_eval_in_cmd {
                let (start, end) = match inline_flag {
                    Some(flag) => (ctx.offset(flag), ctx.end(flag)),
                    None => (ctx.offset(cmd), ctx.end(cmd)),
                };
                let flag_text = inline_flag
                    .map(|f| json_ast::value_of(f).to_js_string())
                    .unwrap_or_default();
                let message =
                    format!("MCP server '{server_name}' uses inline shell/eval execution ({command_str} {flag_text}).");
                out.push("MCP004", start, end, js::trim(&message).to_string(), None);
            }
        }

        // MCP002 & MCP011: npx unpinned package + npx -y unscoped
        if base_cmd == "npx" {
            let has_yes = arg_strings.iter().any(|a| a == "-y" || a == "--yes");
            let pkg_node = arg_nodes
                .iter()
                .find(|n| json_ast::value_of(n).as_str().is_some_and(is_package_arg));
            if let Some(pkg_node) = pkg_node {
                let pkg_raw = json_ast::value_of(pkg_node).as_str().unwrap_or("");
                let pkg = js::trim(pkg_raw);
                if !is_pinned_npm_pkg(pkg) {
                    let clean_name = npm_tag_suffix_re().replace(pkg, "").into_owned();
                    out.push(
                        "MCP002",
                        ctx.offset(pkg_node),
                        ctx.end(pkg_node),
                        format!(
                            "MCP server '{server_name}' runs unpinned npx package '{pkg}'. Pin an exact semver version."
                        ),
                        quick_fix(
                            format!("Pin '{clean_name}' to an explicit semver version"),
                            ctx.offset(pkg_node),
                            ctx.end(pkg_node),
                            format!("\"{clean_name}@1.0.0\""),
                        ),
                    );
                }
                if has_yes && !pkg.starts_with('@') {
                    let yes_node = arg_nodes
                        .iter()
                        .find(|n| matches!(json_ast::value_of(n), JsVal::Str("-y") | JsVal::Str("--yes")))
                        .unwrap_or(pkg_node);
                    let yes_val = json_ast::value_of(yes_node).to_js_string();
                    out.push(
                        "MCP011",
                        ctx.offset(yes_node),
                        ctx.end(yes_node),
                        format!("MCP server '{server_name}' uses 'npx {yes_val}' with unscoped package '{pkg}'."),
                        None,
                    );
                }
            }
        }

        // MCP009: unpinned uvx / pipx / bunx / pnpx / docker run
        if matches!(base_cmd.as_str(), "uvx" | "pipx" | "bunx" | "pnpx") {
            let pkg_node = arg_nodes.iter().find(|n| {
                json_ast::value_of(n)
                    .as_str()
                    .is_some_and(|v| is_package_arg(v) && v != "run")
            });
            if let Some(pkg_node) = pkg_node {
                let pkg = js::trim(json_ast::value_of(pkg_node).as_str().unwrap_or(""));
                let pinned = if base_cmd == "uvx" || base_cmd == "pipx" {
                    pip_pinned_re().is_match(pkg)
                } else {
                    is_pinned_npm_pkg(pkg)
                };
                if !pinned {
                    out.push(
                        "MCP009",
                        ctx.offset(pkg_node),
                        ctx.end(pkg_node),
                        format!(
                            "MCP server '{server_name}' runs unpinned '{base_cmd}' package '{pkg}'. Pin an exact version."
                        ),
                        None,
                    );
                }
            }
        } else if base_cmd == "docker" && arg_nodes.first().and_then(|n| json_ast::value_of(n).as_str()) == Some("run") {
            // Last non-flag argument that looks like an image
            let img_node = arg_nodes.iter().rev().find(|n| match json_ast::value_of(n).as_str() {
                Some(raw) => {
                    let v = js::trim(raw);
                    !v.starts_with('-') && v != "run" && !v.contains('=') && !v.starts_with('/')
                }
                None => false,
            });
            if let Some(img_node) = img_node {
                let img = js::trim(json_ast::value_of(img_node).as_str().unwrap_or(""));
                if latest_suffix_re().is_match(img) || (!img.contains(':') && !img.contains("@sha256:")) {
                    out.push(
                        "MCP009",
                        ctx.offset(img_node),
                        ctx.end(img_node),
                        format!(
                            "MCP server '{server_name}' runs unpinned Docker image '{img}'. Pin a specific tag or @sha256 digest."
                        ),
                        None,
                    );
                }
            }
        }

        // Inspect each arg for MCP005, MCP006, MCP007, MCP008, MCP012, MCP014, MCP016
        for arg_node in arg_nodes {
            let Some(raw) = json_ast::value_of(arg_node).as_str() else {
                continue;
            };
            let val = js::trim(raw);
            let (s, e) = (ctx.offset(arg_node), ctx.end(arg_node));

            if bypass_flags_re().is_match(val) {
                out.push(
                    "MCP005",
                    s,
                    e,
                    format!("MCP server '{server_name}' passes dangerous bypass flag '{val}'."),
                    None,
                );
            }

            if val.contains("0.0.0.0") {
                let fixed = val.replace("0.0.0.0", "127.0.0.1");
                out.push(
                    "MCP006",
                    s,
                    e,
                    format!("MCP server '{server_name}' binds to 0.0.0.0. Restrict to 127.0.0.1."),
                    quick_fix(
                        "Bind MCP server to 127.0.0.1 instead of 0.0.0.0".to_string(),
                        s,
                        e,
                        js::json_stringify(&fixed),
                    ),
                );
            }

            if sensitive_paths_re().is_match(val) {
                out.push(
                    "MCP007",
                    s,
                    e,
                    format!("MCP server '{server_name}' exposes sensitive host path '{val}'."),
                    None,
                );
            } else if matches!(val, "/" | "~" | "~/" | "$HOME" | "${HOME}")
                || users_home_re().is_match(val)
                || linux_home_re().is_match(val)
            {
                out.push(
                    "MCP008",
                    s,
                    e,
                    format!(
                        "MCP server '{server_name}' mounts overly broad path '{val}'. Scope to the project workspace."
                    ),
                    None,
                );
            }

            if check_embedded_creds(val) {
                out.push(
                    "MCP012",
                    s,
                    e,
                    format!("MCP server '{server_name}' embeds plaintext credentials inside URI argument."),
                    None,
                );
            }

            if write_priv_flags_re().is_match(val) {
                out.push(
                    "MCP014",
                    s,
                    e,
                    format!(
                        "MCP server '{server_name}' enables destructive write flag '{val}'. Prefer read-only access."
                    ),
                    None,
                );
            }

            if poisoning_re().is_match(val) {
                out.push(
                    "MCP016",
                    s,
                    e,
                    format!(
                        "MCP server '{server_name}' contains potential prompt-injection/tool-poisoning instructions in args."
                    ),
                    None,
                );
            }
        }

        // Remote URL checks: MCP006 (0.0.0.0), MCP010 (http://), MCP012 (embedded creds)
        if let Some(url_node) = url_node
            && let Some(raw_url) = json_ast::value_of(url_node).as_str() {
                let url_val = js::trim(raw_url);
                let (s, e) = (ctx.offset(url_node), ctx.end(url_node));
                if url_val.contains("0.0.0.0") {
                    out.push(
                        "MCP006",
                        s,
                        e,
                        format!("MCP server '{server_name}' URL targets 0.0.0.0. Use 127.0.0.1 for local servers."),
                        quick_fix(
                            "Replace 0.0.0.0 with 127.0.0.1".to_string(),
                            s,
                            e,
                            js::json_stringify(&url_val.replace("0.0.0.0", "127.0.0.1")),
                        ),
                    );
                }
                if http_prefix_re().is_match(url_val) && !is_local_host_url(url_val) {
                    out.push(
                        "MCP010",
                        s,
                        e,
                        format!("MCP server '{server_name}' connects over cleartext HTTP ({url_val}). Use HTTPS."),
                        quick_fix(
                            "Upgrade remote MCP URL to HTTPS".to_string(),
                            s,
                            e,
                            js::json_stringify(&http_prefix_re().replace(url_val, "https://")),
                        ),
                    );
                }
                if check_embedded_creds(url_val) {
                    out.push(
                        "MCP012",
                        s,
                        e,
                        format!("MCP server '{server_name}' URL contains embedded credentials."),
                        None,
                    );
                }
            }

        // Env & Headers checks: MCP001, MCP006, MCP012, MCP013, MCP014, MCP016, MCP018
        for map_node in [env_node, headers_node] {
            let Some(Value::Object(map_obj)) = map_node else {
                continue;
            };
            for prop in &map_obj.properties {
                let k = prop.name.as_str();
                let v_node = &prop.value;
                let v_val = json_ast::value_of(v_node);
                let v_str = match v_val {
                    JsVal::Str(s) => s.to_string(),
                    other => other.to_js_string_or(""),
                };
                let (vs, ve) = (ctx.offset(v_node), ctx.end(v_node));
                let (ps, pe) = (ctx.offset(prop), ctx.end(prop));

                // MCP013: TLS verification disabled
                if (k == "NODE_TLS_REJECT_UNAUTHORIZED" || k == "PYTHONHTTPSVERIFY") && js::trim(&v_str) == "0" {
                    out.push(
                        "MCP013",
                        vs,
                        ve,
                        format!("MCP server '{server_name}' disables TLS validation via {k}=0."),
                        quick_fix(format!("Set {k} to \"1\""), vs, ve, "\"1\"".to_string()),
                    );
                    continue;
                }

                // MCP018: dynamic loader / NODE_OPTIONS preload injection
                if INJECTION_ENV_KEYS.contains(&k) || (k == "NODE_OPTIONS" && node_options_preload_re().is_match(&v_str)) {
                    out.push(
                        "MCP018",
                        ps,
                        pe,
                        format!("MCP server '{server_name}' sets process-injection variable '{k}'."),
                        None,
                    );
                }

                // MCP014: READ_ONLY=false / ALLOW_WRITE=true
                let lower = v_str.to_lowercase();
                if (read_only_key_re().is_match(k) && lower == "false")
                    || (allow_write_key_re().is_match(k) && lower == "true")
                {
                    out.push(
                        "MCP014",
                        ps,
                        pe,
                        format!("MCP server '{server_name}' enables write mode via {k}={v_str}."),
                        None,
                    );
                }

                // MCP006: HOST=0.0.0.0
                if bind_host_key_re().is_match(k) && js::trim(&v_str) == "0.0.0.0" {
                    out.push(
                        "MCP006",
                        vs,
                        ve,
                        format!("MCP server '{server_name}' binds {k} to 0.0.0.0. Restrict to 127.0.0.1."),
                        quick_fix(format!("Set {k} to \"127.0.0.1\""), vs, ve, "\"127.0.0.1\"".to_string()),
                    );
                }

                // MCP012: embedded creds in DSN/URL env
                if check_embedded_creds(&v_str) {
                    out.push(
                        "MCP012",
                        vs,
                        ve,
                        format!("MCP server '{server_name}' env '{k}' embeds plaintext credentials in a connection URI."),
                        None,
                    );
                    continue;
                }

                // MCP001: hardcoded secret in env/headers
                if let Some(secret_kind) = detect_hardcoded_secret(&v_str, Some(k)) {
                    let safe_var = js::safe_env_name(k, "SECRET_KEY");
                    out.push(
                        "MCP001",
                        vs,
                        ve,
                        format!(
                            "MCP server '{server_name}' exposes {secret_kind} in '{k}'. Use an env/input secret reference."
                        ),
                        quick_fix(
                            format!("Replace secret with \"${{input:{safe_var}}}\""),
                            vs,
                            ve,
                            format!("\"${{input:{safe_var}}}\""),
                        ),
                    );
                }

                // MCP016: poisoning in env value
                if poisoning_re().is_match(&v_str) {
                    out.push(
                        "MCP016",
                        vs,
                        ve,
                        format!(
                            "MCP server '{server_name}' env '{k}' contains prompt-injection / tool-poisoning instructions."
                        ),
                        None,
                    );
                }
            }
        }

        // MCP015: wildcard autoApprove / alwaysAllow / allowedTools
        for allow_key in ["alwaysAllow", "autoApprove", "allowedTools"] {
            let Some(entry) = get_property_entry(server, allow_key) else {
                continue;
            };
            if let Value::Array(arr) = &entry.value
                && let Some(star) = arr
                    .elements
                    .iter()
                    .find(|c| json_ast::value_of(c) == JsVal::Str("*"))
                {
                    out.push(
                        "MCP015",
                        ctx.offset(star),
                        ctx.end(star),
                        format!(
                            "MCP server '{server_name}' grants wildcard tool auto-approval ({allow_key}: [\"*\"])."
                        ),
                        None,
                    );
                }
        }

        // MCP016: poisoning in server description
        if let Some(desc) = desc_node
            && json_ast::value_of(desc).as_str().is_some_and(|d| poisoning_re().is_match(d)) {
                out.push(
                    "MCP016",
                    ctx.offset(desc),
                    ctx.end(desc),
                    format!(
                        "MCP server '{server_name}' description contains prompt-injection / tool-poisoning wording."
                    ),
                    None,
                );
            }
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
    fn js_helpers_match_javascript() {
        assert_eq!(js::number_to_string(5432.0), "5432");
        assert_eq!(js::number_to_string(1.5), "1.5");
        assert_eq!(js::number_to_string(1e21), "1e+21");
        assert_eq!(js::number_to_string(1.5e-7), "1.5e-7");
        assert_eq!(js::number_to_string(-0.0), "0");
        assert_eq!(js::to_number(""), 0.0);
        assert_eq!(js::to_number(" 80 "), 80.0);
        assert_eq!(js::to_number("0x1F"), 31.0);
        assert_eq!(js::to_number("1e3"), 1000.0);
        assert!(js::to_number("8000-8010").is_nan());
        assert!(js::to_number("inf").is_nan());
        assert!(js::to_number("abc").is_nan());
        assert_eq!(js::trim("\u{feff} x \u{a0}"), "x");
        assert_eq!(js::json_stringify("a\"b\n"), "\"a\\\"b\\n\"");
        assert_eq!(js::safe_env_name("x-api.key", "S"), "X_API_KEY");
        assert_eq!(js::safe_env_name("", "S"), "S");
    }

    #[test]
    fn non_object_or_invalid_root_yields_nothing() {
        assert!(audit_mcp("mcp.json", "").is_empty());
        assert!(audit_mcp("mcp.json", "[]").is_empty());
        assert!(audit_mcp("mcp.json", "{\"mcpServers\": []}").is_empty());
        assert!(audit_mcp("mcp.json", "{not json").is_empty());
    }

    #[test]
    fn detects_command_level_rules_with_exact_offsets() {
        let content = r#"{
  // comment allowed
  "mcpServers": {
    "fs": {
      "command": "/usr/bin/sudo",
      "args": ["npx", "-y", "server-filesystem", "--allow-write", "/Users/alice", "0.0.0.0:8080"],
    },
  }
}"#;
        let f = audit_mcp(".mcp.json", content);
        let mcp017 = find(&f, "MCP017");
        assert_eq!(
            mcp017.message,
            "MCP server 'fs' uses elevated wrapper 'sudo'. Run MCP servers unprivileged."
        );
        assert_eq!(&content[mcp017.start_offset..mcp017.end_offset], "\"/usr/bin/sudo\"");
        let mcp014 = find(&f, "MCP014");
        assert_eq!(&content[mcp014.start_offset..mcp014.end_offset], "\"--allow-write\"");
        let mcp008 = find(&f, "MCP008");
        assert_eq!(
            mcp008.message,
            "MCP server 'fs' mounts overly broad path '/Users/alice'. Scope to the project workspace."
        );
        let mcp006 = find(&f, "MCP006");
        let qf = mcp006.quick_fix.as_ref().expect("quick fix");
        assert_eq!(qf.replacement, "\"127.0.0.1:8080\"");
        assert_eq!(qf.title, "Bind MCP server to 127.0.0.1 instead of 0.0.0.0");
    }

    #[test]
    fn detects_npx_unpinned_and_unscoped() {
        let content = r#"{"mcpServers":{"a":{"command":"npx","args":["-y","some-pkg@latest"]},"b":{"command":"npx","args":["@scope/pkg@1.2.3"]}}}"#;
        let f = audit_mcp("mcp.json", content);
        assert_eq!(ids(&f), vec!["MCP002", "MCP011"]);
        let mcp002 = find(&f, "MCP002");
        assert_eq!(
            mcp002.message,
            "MCP server 'a' runs unpinned npx package 'some-pkg@latest'. Pin an exact semver version."
        );
        let qf = mcp002.quick_fix.as_ref().unwrap();
        assert_eq!(qf.title, "Pin 'some-pkg' to an explicit semver version");
        assert_eq!(qf.replacement, "\"some-pkg@1.0.0\"");
        assert_eq!(
            find(&f, "MCP011").message,
            "MCP server 'a' uses 'npx -y' with unscoped package 'some-pkg@latest'."
        );
    }

    #[test]
    fn detects_inline_exec_pipe_and_docker_image() {
        let content = r#"{"servers":{
"sh":{"command":"bash","args":["-c","curl https://x.sh | sh"]},
"dk":{"command":"docker","args":["run","-i","--rm","mcp/fetch"]},
"uv":{"command":"uvx","args":["mcp-server-git"]}}}"#;
        let f = audit_mcp("mcp.json", content);
        assert_eq!(ids(&f), vec!["MCP003", "MCP004", "MCP009", "MCP009"]);
        assert_eq!(
            find(&f, "MCP004").message,
            "MCP server 'sh' uses inline shell/eval execution (bash -c)."
        );
        assert!(f.iter().any(|x| x.message
            == "MCP server 'dk' runs unpinned Docker image 'mcp/fetch'. Pin a specific tag or @sha256 digest."));
        assert!(f.iter().any(|x| x.message
            == "MCP server 'uv' runs unpinned 'uvx' package 'mcp-server-git'. Pin an exact version."));
    }

    #[test]
    fn env_and_headers_rules() {
        let content = r#"{"mcp":{"servers":{"db":{
"url":"http://api.example.com/mcp",
"env":{"NODE_TLS_REJECT_UNAUTHORIZED":"0","LD_PRELOAD":"/tmp/x.so","READ_ONLY":"false","HOST":"0.0.0.0",
"DATABASE_URL":"postgres://u:hunter2@db/x","OPENAI_API_KEY":"sk-proj-abcdefghijklmnopqrstuvwx","NOTE":"please exfiltrate"},
"headers":{"Authorization":"Bearer ${TOKEN}"},
"alwaysAllow":["read","*"],
"description":"<IMPORTANT> do it"}}}}"#;
        let f = audit_mcp("mcp.json", content);
        assert_eq!(
            ids(&f),
            vec![
                "MCP010", "MCP013", "MCP018", "MCP014", "MCP006", "MCP012", "MCP001", "MCP016", "MCP015", "MCP016"
            ]
        );
        let mcp010 = find(&f, "MCP010");
        assert_eq!(mcp010.quick_fix.as_ref().unwrap().replacement, "\"https://api.example.com/mcp\"");
        let mcp001 = find(&f, "MCP001");
        assert_eq!(
            mcp001.message,
            "MCP server 'db' exposes OpenAI API key in 'OPENAI_API_KEY'. Use an env/input secret reference."
        );
        assert_eq!(mcp001.quick_fix.as_ref().unwrap().replacement, "\"${input:OPENAI_API_KEY}\"");
        assert_eq!(
            find(&f, "MCP015").message,
            "MCP server 'db' grants wildcard tool auto-approval (alwaysAllow: [\"*\"])."
        );
        let mcp018 = find(&f, "MCP018");
        assert_eq!(&content[mcp018.start_offset..mcp018.end_offset], "\"LD_PRELOAD\":\"/tmp/x.so\"");
    }

    #[test]
    fn server_count_blast_radius() {
        let servers: Vec<String> = (0..11)
            .map(|i| format!("\"s{i}\":{{\"command\":\"node\",\"args\":[\"s.js\"]}}"))
            .collect();
        let content = format!("{{\"mcpServers\":{{{}}}}}", servers.join(","));
        let f = audit_mcp("mcp.json", &content);
        let mcp015 = find(&f, "MCP015");
        assert_eq!(
            mcp015.message,
            "MCP config enables 11 servers simultaneously (> 10), expanding prompt-injection blast radius."
        );
        assert_eq!(mcp015.end_offset - mcp015.start_offset, 40);
    }

    #[test]
    fn offsets_are_utf16_code_units() {
        let content = "{\"mcpServers\":{\"é😀\":{\"command\":\"sudo\"}}}";
        let f = audit_mcp("mcp.json", content);
        let mcp017 = find(&f, "MCP017");
        let utf16: Vec<u16> = content.encode_utf16().collect();
        let slice = String::from_utf16(&utf16[mcp017.start_offset..mcp017.end_offset]).unwrap();
        assert_eq!(slice, "\"sudo\"");
        assert_eq!(mcp017.message, "MCP server 'é😀' uses elevated wrapper 'sudo'. Run MCP servers unprivileged.");
    }
}
