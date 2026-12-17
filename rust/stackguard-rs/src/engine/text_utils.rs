use crate::types::{Finding, Severity, TargetType};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

fn posix_basename(normalized_path: &str) -> &str {
    let trimmed = normalized_path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

/// Line index using UTF-16 code unit offsets (matching JavaScript string offsets).
/// Also provides byte <-> UTF-16 offset conversion for Rust regex/parsers.
pub struct LineIndex<'a> {
    text: &'a str,
    utf16_len: usize,
    /// UTF-16 offset of the start of each line.
    line_starts: Vec<usize>,
    /// True if text is pure ASCII (byte offset == UTF-16 offset).
    is_ascii: bool,
}

impl<'a> LineIndex<'a> {
    pub fn new(text: &'a str) -> Self {
        let is_ascii = text.is_ascii();
        let mut line_starts = vec![0usize];
        let mut utf16_len = 0usize;
        if is_ascii {
            for (i, b) in text.bytes().enumerate() {
                if b == b'\n' {
                    line_starts.push(i + 1);
                }
            }
            utf16_len = text.len();
        } else {
            for ch in text.chars() {
                let len16 = ch.len_utf16();
                utf16_len += len16;
                if ch == '\n' {
                    line_starts.push(utf16_len);
                }
            }
        }
        Self {
            text,
            utf16_len,
            line_starts,
            is_ascii,
        }
    }

    pub fn text(&self) -> &'a str {
        self.text
    }

    pub fn utf16_len(&self) -> usize {
        self.utf16_len
    }

    /// Convert a UTF-8 byte offset in `self.text` into a UTF-16 code-unit offset.
    pub fn byte_to_utf16(&self, byte_offset: usize) -> usize {
        let clamped = byte_offset.min(self.text.len());
        if self.is_ascii {
            return clamped;
        }
        let mut b = clamped;
        while b > 0 && !self.text.is_char_boundary(b) {
            b -= 1;
        }
        self.text[..b].encode_utf16().count()
    }

    /// Convert a UTF-16 code-unit offset into a valid UTF-8 byte offset in `self.text`.
    pub fn utf16_to_byte(&self, utf16_offset: usize) -> usize {
        let clamped = utf16_offset.min(self.utf16_len);
        if self.is_ascii {
            return clamped;
        }
        let mut acc = 0usize;
        for (byte_idx, ch) in self.text.char_indices() {
            if acc >= clamped {
                return byte_idx;
            }
            acc += ch.len_utf16();
        }
        self.text.len()
    }

    /// 1-based line and column from a UTF-16 offset.
    pub fn position_at(&self, offset: usize) -> (usize, usize) {
        let clamped = offset.min(self.utf16_len);
        let mut low = 0usize;
        let mut high = self.line_starts.len();
        while low < high {
            let mid = (low + high) >> 1;
            if self.line_starts[mid] <= clamped {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        let line_idx = low.saturating_sub(1);
        (line_idx + 1, clamped - self.line_starts[line_idx] + 1)
    }

    pub fn line_text(&self, line_one_based: usize) -> String {
        if self.line_starts.is_empty() {
            return String::new();
        }
        let idx = line_one_based
            .saturating_sub(1)
            .min(self.line_starts.len() - 1);
        let start16 = self.line_starts[idx];
        let end16 = if idx + 1 < self.line_starts.len() {
            self.line_starts[idx + 1].saturating_sub(1)
        } else {
            self.utf16_len
        };
        let s = self.utf16_to_byte(start16);
        let e = self.utf16_to_byte(end16);
        self.text[s..e].trim_end_matches('\r').to_string()
    }

    pub fn snippet_at(&self, start_offset: usize, end_offset: usize) -> String {
        let s = self.utf16_to_byte(start_offset);
        let e = self.utf16_to_byte(end_offset.max(start_offset));
        let raw = &self.text[s..e];
        let single_line = collapse_whitespace(raw);
        let utf16_count = single_line.encode_utf16().count();
        if utf16_count <= 120 {
            return single_line;
        }
        let mut out = String::new();
        let mut acc = 0usize;
        for ch in single_line.chars() {
            let w = ch.len_utf16();
            if acc + w > 117 {
                break;
            }
            out.push(ch);
            acc += w;
        }
        out.push_str("...");
        out
    }
}

fn collapse_whitespace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_ws = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() && !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn secret_prefix_patterns() -> &'static Vec<(&'static str, Regex)> {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            ("Anthropic API key", Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b").unwrap()),
            ("OpenAI API key", Regex::new(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b").unwrap()),
            ("GitHub token", Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b").unwrap()),
            ("AWS access key", Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap()),
            ("Slack token", Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").unwrap()),
            ("Stripe live key", Regex::new(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b").unwrap()),
            ("Polar OAT token", Regex::new(r"\bpolar_(?:oat|pat)_[A-Za-z0-9_-]{16,}\b").unwrap()),
            ("Supabase key", Regex::new(r"\bsbp_[a-f0-9]{32,}\b|\bsb_secret_[A-Za-z0-9_-]{20,}\b").unwrap()),
            ("Groq API key", Regex::new(r"\bgsk_[A-Za-z0-9]{20,}\b").unwrap()),
            ("HuggingFace token", Regex::new(r"\bhf_[A-Za-z0-9]{20,}\b").unwrap()),
            ("n8n API key", Regex::new(r"\bn8n_api_[A-Za-z0-9_-]{16,}\b").unwrap()),
            ("Perplexity API key", Regex::new(r"\bpplx-[A-Za-z0-9]{20,}\b").unwrap()),
            ("Resend API key", Regex::new(r"\bre_[A-Za-z0-9_]{20,}\b").unwrap()),
            ("Telegram Bot token", Regex::new(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b").unwrap()),
            ("Google API key", Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap()),
            ("Private key PEM", Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap()),
            ("Bearer JWT/token", Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._-]{20,}\b").unwrap()),
            ("Basic auth header", Regex::new(r"\bBasic\s+[A-Za-z0-9+/=]{12,}\b").unwrap()),
        ]
    })
}

fn sensitive_key_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|auth(?:orization)?|credential|access[_-]?key|client[_-]?secret|webhook[_-]?secret|encryption[_-]?key|signing[_-]?key|dsn|connection[_-]?string)").unwrap()
    })
}

fn placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:your[_-].*|replace[_-].*|changeme|change[_-]?me|example.*|placeholder.*|todo.*|dummy.*|test[_-]?key|xxx+|redacted|\*+|<[^>]+>|\[\[.*\]\])$").unwrap()
    })
}

fn non_secret_metadata_suffixes() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "method", "methods", "type", "types", "mode", "modes", "provider", "providers",
            "strategy", "strategies", "mechanism", "mechanisms", "scheme", "schemes", "driver",
            "drivers", "enabled", "required", "disabled", "backend", "backends", "flow", "flows",
            "policy", "policies", "header", "headers", "file", "filepath", "path", "ttl", "expiry",
            "timeout", "interval", "algorithm", "alg", "issuer", "audience", "scope", "scopes",
            "url", "uri", "endpoint",
        ]
        .into_iter()
        .collect()
    })
}

fn non_secret_auth_enum_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:true|false|none|null|headerAuth|basicAuth|digestAuth|customAuth|queryAuth|bearerAuth|jwtAuth|oAuth1|oAuth2|oAuth1Api|oAuth2Api|apiKey|serviceAccount|genericCredentialType|predefinedCredentialType|httpHeaderAuth|httpBasicAuth|httpDigestAuth|httpQueryAuth|httpCustomAuth)$").unwrap()
    })
}

fn is_non_secret_metadata_key(key_name: &str) -> bool {
    static CAMEL_RE: OnceLock<Regex> = OnceLock::new();
    let camel = CAMEL_RE.get_or_init(|| Regex::new(r"([a-z0-9])([A-Z])").unwrap());
    let snake = camel.replace_all(key_name, "${1}_${2}").to_lowercase();
    let tokens: Vec<&str> = snake
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return false;
    }
    let last = tokens[tokens.len() - 1];
    if non_secret_metadata_suffixes().contains(last) {
        return true;
    }
    if tokens.len() >= 2 && tokens[tokens.len() - 2] == "header" && last == "name" {
        return true;
    }
    false
}

pub fn is_env_var_reference(raw: &str) -> bool {
    static R1: OnceLock<Regex> = OnceLock::new();
    static R2: OnceLock<Regex> = OnceLock::new();
    static R3: OnceLock<Regex> = OnceLock::new();
    static R4: OnceLock<Regex> = OnceLock::new();

    let v = raw.trim();
    if v.is_empty() {
        return true;
    }
    if R1.get_or_init(|| Regex::new(r"^\$\{[^}]+\}$").unwrap()).is_match(v) {
        return true;
    }
    if R2.get_or_init(|| Regex::new(r"^\$[A-Z_][A-Z0-9_]*$").unwrap()).is_match(v) {
        return true;
    }
    if R3
        .get_or_init(|| Regex::new(r"^=\{\{\s*\$(?:env|vars|credentials)\b[^}]*\}\}$").unwrap())
        .is_match(v)
    {
        return true;
    }
    if R4
        .get_or_init(|| {
            Regex::new(r"(?i)^Bearer\s+(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{\{\s*\$env\.[^}]+\}\})$")
                .unwrap()
        })
        .is_match(v)
    {
        return true;
    }
    false
}

pub fn detect_hardcoded_secret(value: &str, key_name: Option<&str>) -> Option<String> {
    static URL_CRED_RE: OnceLock<Regex> = OnceLock::new();
    static URL_PASS_RE: OnceLock<Regex> = OnceLock::new();
    static ENV_INTERP1: OnceLock<Regex> = OnceLock::new();
    static ENV_INTERP2: OnceLock<Regex> = OnceLock::new();

    let trimmed = value.trim();
    if trimmed.encode_utf16().count() < 6 {
        return None;
    }
    if is_env_var_reference(trimmed) {
        return None;
    }
    if placeholder_re().is_match(trimmed) {
        return None;
    }

    for (name, re) in secret_prefix_patterns() {
        if re.is_match(trimmed) {
            return Some((*name).to_string());
        }
    }

    if URL_CRED_RE
        .get_or_init(|| Regex::new(r"(?i)^[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s@]+)@[^/\s]+").unwrap())
        .is_match(trimmed)
        && let Some(caps) = URL_PASS_RE
            .get_or_init(|| Regex::new(r"(?i)^[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s@]+)@").unwrap())
            .captures(trimmed)
            && let Some(pass) = caps.get(1) {
                let p = pass.as_str();
                if !is_env_var_reference(p) && !placeholder_re().is_match(p) {
                    return Some("embedded URL credentials".to_string());
                }
            }

    if let Some(key) = key_name
        && sensitive_key_name_re().is_match(key) {
            if is_non_secret_metadata_key(key) {
                return None;
            }
            if non_secret_auth_enum_re().is_match(trimmed) {
                return None;
            }
            if ENV_INTERP1
                .get_or_init(|| Regex::new(r"\$\{[^}]+\}").unwrap())
                .is_match(trimmed)
                || ENV_INTERP2
                    .get_or_init(|| {
                        Regex::new(r"\{\{\s*\$(?:(?:env|vars|credentials|json|node|input|item|items|binary|execution|workflow|fromAI)\b|\()").unwrap()
                    })
                    .is_match(trimmed)
            {
                return None;
            }
            if trimmed.starts_with('/') && !trimmed.contains("PRIVATE KEY") {
                return None;
            }
            if trimmed.encode_utf16().count() >= 8 {
                return Some(format!("{key} value"));
            }
        }

    None
}

pub fn detect_target_type(file_path: &str, content: Option<&str>) -> TargetType {
    static MCP_PATH_RE: OnceLock<Regex> = OnceLock::new();
    static DOCKER_BASE_RE: OnceLock<Regex> = OnceLock::new();
    static CADDY_BASE_RE: OnceLock<Regex> = OnceLock::new();
    static TRAEFIK_BASE_RE: OnceLock<Regex> = OnceLock::new();
    static NGINX_BASE_RE: OnceLock<Regex> = OnceLock::new();
    static WORKFLOW_RE: OnceLock<Regex> = OnceLock::new();
    static JSON_MCP1: OnceLock<Regex> = OnceLock::new();
    static JSON_MCP2: OnceLock<Regex> = OnceLock::new();
    static JSON_MCP3: OnceLock<Regex> = OnceLock::new();
    static JSON_N8N1: OnceLock<Regex> = OnceLock::new();
    static JSON_N8N2: OnceLock<Regex> = OnceLock::new();
    static YML_DOCKER1: OnceLock<Regex> = OnceLock::new();
    static YML_DOCKER2: OnceLock<Regex> = OnceLock::new();
    static YML_PRX1: OnceLock<Regex> = OnceLock::new();
    static YML_PRX2: OnceLock<Regex> = OnceLock::new();
    static YML_PRX3: OnceLock<Regex> = OnceLock::new();
    static TOML_PRX: OnceLock<Regex> = OnceLock::new();
    static CADDY_CONTENT1: OnceLock<Regex> = OnceLock::new();
    static CADDY_CONTENT2: OnceLock<Regex> = OnceLock::new();

    let normalized = file_path.replace('\\', "/");
    let base = posix_basename(&normalized).to_lowercase();

    if base == "mcp.json"
        || base == ".mcp.json"
        || base == "mcp_config.json"
        || base == "mcp.config.json"
        || base == "claude_desktop_config.json"
        || MCP_PATH_RE
            .get_or_init(|| {
                Regex::new(r"(?i)/(?:\.cursor|\.vscode|\.windsurf|\.claude)/mcp[^/]*\.json$").unwrap()
            })
            .is_match(&normalized)
    {
        return TargetType::Mcp;
    }

    if DOCKER_BASE_RE
        .get_or_init(|| Regex::new(r"(?i)^(?:docker-)?compose(?:[.-][^/]+)?\.ya?ml$").unwrap())
        .is_match(&base)
    {
        return TargetType::Docker;
    }

    if CADDY_BASE_RE
        .get_or_init(|| Regex::new(r"(?i)^caddyfile(?:[.-][^/]+)?$").unwrap())
        .is_match(&base)
        || base.ends_with(".caddy")
        || base.ends_with(".caddyfile")
        || TRAEFIK_BASE_RE
            .get_or_init(|| Regex::new(r"(?i)^traefik(?:[.-][^/]+)?\.(?:ya?ml|toml)$").unwrap())
            .is_match(&base)
        || NGINX_BASE_RE
            .get_or_init(|| Regex::new(r"(?i)^nginx(?:[.-][^/]+)?\.conf$").unwrap())
            .is_match(&base)
    {
        return TargetType::Proxy;
    }

    if base.ends_with(".n8n.json")
        || (base.ends_with(".json")
            && WORKFLOW_RE
                .get_or_init(|| Regex::new(r"(?i)workflow").unwrap())
                .is_match(&base))
    {
        return TargetType::N8n;
    }

    if let Some(c) = content {
        if base.ends_with(".json") {
            if JSON_MCP1
                .get_or_init(|| Regex::new(r#""mcpServers"\s*:"#).unwrap())
                .is_match(c)
                || (JSON_MCP2
                    .get_or_init(|| Regex::new(r#""servers"\s*:"#).unwrap())
                    .is_match(c)
                    && JSON_MCP3
                        .get_or_init(|| Regex::new(r#""command"\s*:"#).unwrap())
                        .is_match(c))
            {
                return TargetType::Mcp;
            }
            if JSON_N8N1
                .get_or_init(|| Regex::new(r#""nodes"\s*:\s*\["#).unwrap())
                .is_match(c)
                && JSON_N8N2
                    .get_or_init(|| Regex::new(r#""connections"\s*:\s*\{"#).unwrap())
                    .is_match(c)
            {
                return TargetType::N8n;
            }
        }

        if base.ends_with(".yml") || base.ends_with(".yaml") {
            if YML_DOCKER1
                .get_or_init(|| Regex::new(r"(?m)^services\s*:").unwrap())
                .is_match(c)
                && YML_DOCKER2
                    .get_or_init(|| Regex::new(r"(?m)\b(?:image|build|ports|volumes)\s*:").unwrap())
                    .is_match(c)
            {
                return TargetType::Docker;
            }
            if YML_PRX1
                .get_or_init(|| {
                    Regex::new(r"(?m)^\s*(?:entryPoints|providers|serversTransport)\s*:").unwrap()
                })
                .is_match(c)
                || (YML_PRX2
                    .get_or_init(|| Regex::new(r"(?m)^\s*(?:api|http|tls)\s*:").unwrap())
                    .is_match(c)
                    && YML_PRX3
                        .get_or_init(|| {
                            Regex::new(r"\b(?:exposedByDefault|insecureSkipVerify|redirections|minVersion|basicAuth|rateLimit|routers|middlewares|insecure)\b").unwrap()
                        })
                        .is_match(c))
            {
                return TargetType::Proxy;
            }
        }

        if base.ends_with(".toml")
            && TOML_PRX
                .get_or_init(|| {
                    Regex::new(r"(?m)^\s*\[(?:api|entryPoints|providers|serversTransport|tls|http)(?:\.[^\]]+)?\]").unwrap()
                })
                .is_match(c)
        {
            return TargetType::Proxy;
        }

        if CADDY_CONTENT1
            .get_or_init(|| {
                Regex::new(r"\b(?:reverse_proxy|file_server|auto_https|tls_insecure_skip_verify|log_credentials)\b").unwrap()
            })
            .is_match(c)
            || (CADDY_CONTENT2
                .get_or_init(|| Regex::new(r"(?m)^\s*admin\s+\S+").unwrap())
                .is_match(c)
                && c.contains('{'))
        {
            return TargetType::Proxy;
        }
    }

    TargetType::Unknown
}

pub fn meets_minimum_severity(sev: Severity, min: Severity) -> bool {
    sev.rank() >= min.rank()
}

pub fn compute_health_score(findings: &[Finding]) -> u32 {
    let mut penalty: i32 = 0;
    for f in findings {
        match f.severity {
            Severity::Error => penalty += 15,
            Severity::Warning => penalty += 6,
            Severity::Info => penalty += 2,
        }
    }
    (100 - penalty).clamp(0, 100) as u32
}

/// Guards against YAML "billion laughs" alias expansion bombs before passing untrusted YAML to `saphyr`.
pub fn is_safe_yaml_input(content: &str) -> bool {
    const MAX_YAML_BYTES: usize = 10 * 1024 * 1024;
    const MAX_YAML_ALIASES: usize = 100;
    if content.len() > MAX_YAML_BYTES {
        return false;
    }
    let bytes = content.as_bytes();
    let mut anchors = 0usize;
    let mut aliases = 0usize;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if (b == b'&' || b == b'*')
            && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b'\r' | b'[' | b',' | b':' | b'-'))
            && i + 1 < bytes.len()
            && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'_')
        {
            if b == b'&' {
                anchors += 1;
            } else {
                aliases += 1;
                if anchors > 0 && aliases > MAX_YAML_ALIASES {
                    return false;
                }
            }
        }
    }
    true
}
