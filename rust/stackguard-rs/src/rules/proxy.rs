use crate::engine::text_utils::LineIndex;
use crate::rules::finding_builder::{FindingParams, make_finding};
use crate::types::{Finding, QuickFixEdit};
use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use saphyr::{AnnotatedMapping, LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

// ============================================================================
// OFFSET & TEXT HELPERS
// ============================================================================

/// Maps `saphyr::Marker::index()` (which counts Rust `char`s / Unicode scalar values)
/// to UTF-16 code-unit offsets used by `LineIndex` (matching JavaScript string indices).
struct CharIndexMap {
    is_ascii: bool,
    ascii_len: usize,
    char_to_utf16: Vec<usize>,
}

impl CharIndexMap {
    fn new(text: &str) -> Self {
        if text.is_ascii() {
            Self {
                is_ascii: true,
                ascii_len: text.len(),
                char_to_utf16: Vec::new(),
            }
        } else {
            let mut map = Vec::with_capacity(text.chars().count() + 1);
            let mut utf16 = 0usize;
            map.push(0);
            for ch in text.chars() {
                utf16 += ch.len_utf16();
                map.push(utf16);
            }
            Self {
                is_ascii: false,
                ascii_len: 0,
                char_to_utf16: map,
            }
        }
    }

    fn char_to_utf16(&self, char_idx: usize) -> usize {
        if self.is_ascii {
            char_idx.min(self.ascii_len)
        } else {
            let clamped = char_idx.min(self.char_to_utf16.len().saturating_sub(1));
            self.char_to_utf16[clamped]
        }
    }
}

fn slice_utf16<'a>(content: &'a str, line_index: &LineIndex<'_>, start16: usize, end16: usize) -> &'a str {
    let s = line_index.utf16_to_byte(start16);
    let e = line_index.utf16_to_byte(end16.max(start16));
    &content[s..e]
}

fn strip_outer_quotes(s: &str) -> &str {
    let s = s
        .strip_prefix('"')
        .or_else(|| s.strip_prefix('\''))
        .unwrap_or(s);
    s.strip_suffix('"')
        .or_else(|| s.strip_suffix('\''))
        .unwrap_or(s)
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (byte_idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '#' && !in_single && !in_double {
            return &line[..byte_idx];
        }
    }
    line
}

struct LineSpan<'a> {
    #[allow(dead_code)]
    raw: &'a str,
    code: &'a str,
    byte_start: usize,
    byte_end: usize,
}

fn split_line_spans<'a>(content: &'a str) -> Vec<LineSpan<'a>> {
    let mut spans = Vec::new();
    let mut byte_offset = 0usize;
    for raw in content.split('\n') {
        let byte_start = byte_offset;
        let byte_end = byte_start + raw.len();
        spans.push(LineSpan {
            raw,
            code: strip_inline_comment(raw),
            byte_start,
            byte_end,
        });
        byte_offset = byte_end + 1;
    }
    spans
}

// ============================================================================
// YAML HELPERS (saphyr MarkedYaml)
// ============================================================================

fn unwrap_tagged<'a, 'b>(mut node: &'b MarkedYaml<'a>) -> &'b MarkedYaml<'a> {
    while let YamlData::Tagged(_, inner) = &node.data {
        node = inner;
    }
    node
}

fn get_range(
    node: &MarkedYaml<'_>,
    content: &str,
    line_index: &LineIndex<'_>,
    char_map: &CharIndexMap,
) -> (usize, usize) {
    let s16 = char_map.char_to_utf16(node.span.start.index());
    let mut e16 = char_map.char_to_utf16(node.span.end.index());
    if e16 > s16 {
        let s_byte = line_index.utf16_to_byte(s16);
        let e_byte = line_index.utf16_to_byte(e16);
        let raw = &content[s_byte..e_byte];
        // A block scalar's span starts at its first content character in
        // Saphyr. JS includes the header, indentation and final line break.
        let prefix = &content[..s_byte];
        if let Some((before, indent)) = prefix.rsplit_once('\n')
            && indent.trim().is_empty()
        {
            static BLOCK_HEADER: OnceLock<Regex> = OnceLock::new();
            let header = before.trim_end_matches(char::is_whitespace);
            let line = header.rsplit('\n').next().unwrap_or("");
            let code = strip_inline_comment(line).trim_end();
            let pattern =
                BLOCK_HEADER.get_or_init(|| Regex::new(r"(?:^|\s)([|>][+1-9-]{0,2})$").unwrap());
            if indent.len() > line.len() - line.trim_start().len()
                && let Some(marker) = pattern.captures(code).and_then(|c| c.get(1))
            {
                let start = header.len() - line.len() + marker.start();
                let end = if marker.as_str().contains('+') {
                    e_byte
                } else {
                    let last = raw.trim_end_matches(['\r', '\n']).len();
                    s_byte + last + raw[last..].find('\n').map_or(0, |i| i + 1)
                };
                return (
                    line_index.byte_to_utf16(start),
                    line_index.byte_to_utf16(end),
                );
            }
        }
        if let Some(rest) = raw.strip_prefix('"') {
            let mut escaped = false;
            for (idx, ch) in rest.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    e16 = line_index.byte_to_utf16(s_byte + 1 + idx + 1);
                    return (s16, e16);
                }
            }
        } else if raw.starts_with('\'') {
            let bytes = raw.as_bytes();
            let mut idx = 1usize;
            while idx < bytes.len() {
                if bytes[idx] == b'\'' {
                    if idx + 1 < bytes.len() && bytes[idx + 1] == b'\'' {
                        idx += 2;
                        continue;
                    }
                    e16 = line_index.byte_to_utf16(s_byte + idx + 1);
                    return (s16, e16);
                }
                idx += 1;
            }
        } else if !raw.contains('\n') {
            let trimmed = strip_inline_comment(raw).trim_end();
            e16 = line_index.byte_to_utf16(s_byte + trimmed.len());
        } else {
            let trimmed = raw.trim_end();
            e16 = line_index.byte_to_utf16(s_byte + trimmed.len());
        }
    }
    (s16, e16)
}

fn yaml_scalar_as_key_string(node: &MarkedYaml<'_>) -> Option<String> {
    match &unwrap_tagged(node).data {
        YamlData::Value(Scalar::String(s)) => Some(s.to_string()),
        YamlData::Value(Scalar::Integer(i)) => Some(i.to_string()),
        YamlData::Value(Scalar::FloatingPoint(f)) => Some(f.into_inner().to_string()),
        YamlData::Value(Scalar::Boolean(b)) => Some(if *b { "true" } else { "false" }.to_string()),
        YamlData::Value(Scalar::Null) => Some("null".to_string()),
        YamlData::Representation(s, _, _) => Some(s.to_string()),
        _ => None,
    }
}

fn yaml_scalar_to_string_or_empty(node: &MarkedYaml<'_>) -> Option<String> {
    match &unwrap_tagged(node).data {
        YamlData::Value(Scalar::String(s)) => Some(s.to_string()),
        YamlData::Value(Scalar::Integer(i)) => Some(i.to_string()),
        YamlData::Value(Scalar::FloatingPoint(f)) => Some(f.into_inner().to_string()),
        YamlData::Value(Scalar::Boolean(b)) => Some(if *b { "true" } else { "false" }.to_string()),
        YamlData::Value(Scalar::Null) => Some(String::new()),
        YamlData::Representation(s, _, _) => Some(s.to_string()),
        _ => None,
    }
}

fn yaml_scalar_str<'a>(node: &'a MarkedYaml<'a>) -> Option<&'a str> {
    match &unwrap_tagged(node).data {
        YamlData::Value(Scalar::String(s)) => Some(s.as_ref()),
        YamlData::Representation(s, _, _) => Some(s.as_ref()),
        _ => None,
    }
}

// The JS YAML AST keeps aliases as distinct nodes. Saphyr copies the target
// into the alias span, which would otherwise report (and edit) the wrong node.
fn yaml_root<'a>(content: &'a str) -> Option<MarkedYaml<'a>> {
    if !crate::engine::text_utils::is_safe_yaml_input(content) {
        return None;
    }
    let mut root = MarkedYaml::load_from_str(content)
        .ok()?
        .into_iter()
        .next()?;
    if content.contains('&') && content.contains('*') {
        // Marker indices count Unicode scalars, including in comments.
        let stars: Vec<bool> = content.chars().map(|ch| ch == '*').collect();
        let mut pending = vec![&mut root];
        while let Some(node) = pending.pop() {
            if stars.get(node.span.start.index()) == Some(&true) {
                node.data = YamlData::BadValue;
                continue;
            }
            match &mut node.data {
                YamlData::Mapping(map) => pending.extend(map.values_mut()),
                YamlData::Sequence(items) => pending.extend(items.iter_mut()),
                YamlData::Tagged(_, inner) => pending.push(inner.as_mut()),
                _ => {}
            }
        }
    }
    Some(root)
}

fn yaml_as_mapping<'a, 'b>(
    node: &'b MarkedYaml<'a>,
) -> Option<&'b AnnotatedMapping<'a, MarkedYaml<'a>>> {
    match &unwrap_tagged(node).data {
        YamlData::Mapping(m) => Some(m),
        _ => None,
    }
}

fn yaml_as_sequence<'a, 'b>(node: &'b MarkedYaml<'a>) -> Option<&'b [MarkedYaml<'a>]> {
    match &unwrap_tagged(node).data {
        YamlData::Sequence(seq) => Some(seq.as_slice()),
        _ => None,
    }
}

fn get_map_pair_ci<'a, 'b>(
    map: &'b AnnotatedMapping<'a, MarkedYaml<'a>>,
    key: &str,
) -> Option<(&'b MarkedYaml<'a>, &'b MarkedYaml<'a>)> {
    let target = key.to_lowercase();
    for (k, v) in map.iter() {
        if let Some(k_str) = yaml_scalar_as_key_string(k)
            && k_str.to_lowercase() == target {
                return Some((k, v));
            }
    }
    None
}

// ============================================================================
// CADDYFILE AUDITOR (PRX001 - PRX008)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaddyBlockKind {
    Global,
    Snippet,
    Site,
}

struct CaddyBlock<'a> {
    kind: CaddyBlockKind,
    header: String,
    snippet_name: Option<String>,
    header_start_byte: usize,
    header_end_byte: usize,
    open_brace_byte: usize,
    body_start_byte: usize,
    body_end_byte: usize,
    body_text: &'a str,
}

struct PendingCaddyBlock {
    kind: CaddyBlockKind,
    header: String,
    snippet_name: Option<String>,
    header_start_byte: usize,
    header_end_byte: usize,
    open_brace_byte: usize,
    body_start_byte: usize,
}

fn parse_caddy_blocks<'a>(content: &'a str, lines: &[LineSpan<'a>]) -> Vec<CaddyBlock<'a>> {
    static PLACEHOLDER_RE: OnceLock<Regex> = OnceLock::new();
    static SNIPPET_RE: OnceLock<Regex> = OnceLock::new();

    let placeholder_re = PLACEHOLDER_RE.get_or_init(|| Regex::new(r"^\{[^\s{}]+\}").unwrap());
    let snippet_re = SNIPPET_RE.get_or_init(|| Regex::new(r"^\(([^)\s]+)\)$").unwrap());

    let mut blocks: Vec<CaddyBlock<'a>> = Vec::new();
    let mut depth = 0usize;
    let mut current: Option<PendingCaddyBlock> = None;

    for ln in lines {
        let code = ln.code;
        if code.trim().is_empty() {
            continue;
        }

        // Scan braces outside quotes
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut i = 0usize;
        while i < code.len() {
            let ch = code[i..].chars().next().unwrap();
            let ch_len = ch.len_utf8();
            if escaped {
                escaped = false;
                i += ch_len;
                continue;
            }
            if ch == '\\' && in_double {
                escaped = true;
                i += ch_len;
                continue;
            }
            if ch == '"' && !in_single {
                in_double = !in_double;
            } else if ch == '\'' && !in_double {
                in_single = !in_single;
            } else if !in_single && !in_double {
                if ch == '{' {
                    // Skip inline Caddy placeholders such as {$HOSTNAME}, {env.FOO}, {host}, {uri}
                    if let Some(m) = placeholder_re.find(&code[i..]) {
                        i += m.end();
                        continue;
                    }
                    if depth == 0 {
                        let before_brace = code[..i].trim();
                        let open_brace_byte = ln.byte_start + i;
                        if before_brace.is_empty() {
                            current = Some(PendingCaddyBlock {
                                kind: CaddyBlockKind::Global,
                                header: String::new(),
                                snippet_name: None,
                                header_start_byte: open_brace_byte,
                                header_end_byte: open_brace_byte + 1,
                                open_brace_byte,
                                body_start_byte: open_brace_byte + 1,
                            });
                        } else {
                            let snippet_cap = snippet_re.captures(before_brace);
                            let header_rel_start = code.find(before_brace).unwrap_or(0);
                            let header_start_byte = ln.byte_start + header_rel_start;
                            let header_end_byte = header_start_byte + before_brace.len();
                            current = Some(PendingCaddyBlock {
                                kind: if snippet_cap.is_some() {
                                    CaddyBlockKind::Snippet
                                } else {
                                    CaddyBlockKind::Site
                                },
                                header: before_brace.to_string(),
                                snippet_name: snippet_cap.map(|c| c[1].to_string()),
                                header_start_byte,
                                header_end_byte,
                                open_brace_byte,
                                body_start_byte: open_brace_byte + 1,
                            });
                        }
                    }
                    depth += 1;
                } else if ch == '}' {
                    depth = depth.saturating_sub(1);
                    if depth == 0
                        && let Some(curr) = current.take() {
                            let body_end_byte = ln.byte_start + i;
                            blocks.push(CaddyBlock {
                                kind: curr.kind,
                                header: curr.header,
                                snippet_name: curr.snippet_name,
                                header_start_byte: curr.header_start_byte,
                                header_end_byte: curr.header_end_byte,
                                open_brace_byte: curr.open_brace_byte,
                                body_start_byte: curr.body_start_byte,
                                body_end_byte,
                                body_text: &content[curr.body_start_byte..body_end_byte],
                            });
                        }
                }
            }
            i += ch_len;
        }
    }

    // Fallback for braceless single-site Caddyfile (e.g. first non-empty line is domain/http://...)
    if blocks.is_empty()
        && let Some(first) = lines.iter().find(|l| !l.code.trim().is_empty()) {
            let header = first.code.trim();
            let first_rel = first.code.find(header).unwrap_or(0);
            let header_start_byte = first.byte_start + first_rel;
            let header_end_byte = header_start_byte + header.len();
            blocks.push(CaddyBlock {
                kind: CaddyBlockKind::Site,
                header: header.to_string(),
                snippet_name: None,
                header_start_byte,
                header_end_byte,
                open_brace_byte: first.byte_end,
                body_start_byte: first.byte_end,
                body_end_byte: content.len(),
                body_text: &content[first.byte_end..],
            });
        }

    blocks
}

fn is_safe_admin_address(addr: &str) -> bool {
    static UNIX_RE: OnceLock<Regex> = OnceLock::new();
    static LOOPBACK_RE: OnceLock<Regex> = OnceLock::new();

    let cleaned = strip_outer_quotes(addr.trim());
    if cleaned.eq_ignore_ascii_case("off") {
        return true;
    }
    if UNIX_RE
        .get_or_init(|| Regex::new(r"(?i)^unix/").unwrap())
        .is_match(cleaned)
    {
        return true;
    }
    if LOOPBACK_RE
        .get_or_init(|| Regex::new(r"(?i)^(?:localhost|127\.0\.0\.1|\[::1\]|::1)(?::\d+)?$").unwrap())
        .is_match(cleaned)
    {
        return true;
    }
    false
}

fn is_loopback_http_site(label: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/.*)?$").unwrap()
    })
    .is_match(label)
}

fn is_redirect_only_body(body_code: &str) -> bool {
    static REDIR_RE: OnceLock<Regex> = OnceLock::new();
    let redir_re = REDIR_RE.get_or_init(|| Regex::new(r"(?i)^redir\b").unwrap());

    let meaningful: Vec<&str> = body_code
        .split('\n')
        .map(|l| strip_inline_comment(l).trim())
        .filter(|l| !l.is_empty() && *l != "{" && *l != "}")
        .collect();
    if meaningful.is_empty() {
        return false;
    }
    meaningful.iter().all(|l| redir_re.is_match(l))
}

fn audit_caddyfile(file_path: &str, content: &str) -> Vec<Finding> {
    static ADMIN_RE: OnceLock<Regex> = OnceLock::new();
    static PORT_RE: OnceLock<Regex> = OnceLock::new();
    static AUTO_HTTPS_RE: OnceLock<Regex> = OnceLock::new();
    static SKIP_VERIFY_RE: OnceLock<Regex> = OnceLock::new();
    static FS_INLINE_RE: OnceLock<Regex> = OnceLock::new();
    static FS_BLOCK_OPEN_RE: OnceLock<Regex> = OnceLock::new();
    static BROWSE_BLOCK_RE: OnceLock<Regex> = OnceLock::new();
    static GLOBAL_DEBUG_RE: OnceLock<Regex> = OnceLock::new();
    static LEVEL_DEBUG_RE: OnceLock<Regex> = OnceLock::new();
    static LOG_CREDS_RE: OnceLock<Regex> = OnceLock::new();
    static IMPORT_RE: OnceLock<Regex> = OnceLock::new();
    static HTTPS_REDIR_RE: OnceLock<Regex> = OnceLock::new();
    static LABEL_SPLIT_RE: OnceLock<Regex> = OnceLock::new();
    static PLAIN_HTTP_RE: OnceLock<Regex> = OnceLock::new();
    static PORT80_RE: OnceLock<Regex> = OnceLock::new();
    static LOCALHOST_RE: OnceLock<Regex> = OnceLock::new();
    static HSTS_RE: OnceLock<Regex> = OnceLock::new();
    static NOSNIFF_RE: OnceLock<Regex> = OnceLock::new();
    static CLICKJACK_RE: OnceLock<Regex> = OnceLock::new();

    let admin_re = ADMIN_RE.get_or_init(|| Regex::new(r"^(\s*admin\s+)(\S+)").unwrap());
    let port_re = PORT_RE.get_or_init(|| Regex::new(r":(\d+)$").unwrap());
    let auto_https_re = AUTO_HTTPS_RE
        .get_or_init(|| Regex::new(r"(?i)^(\s*)(auto_https\s+(?:off|disable_certs))\b").unwrap());
    let skip_verify_re =
        SKIP_VERIFY_RE.get_or_init(|| Regex::new(r"\btls_insecure_skip_verify\b").unwrap());
    let fs_inline_re =
        FS_INLINE_RE.get_or_init(|| Regex::new(r"^(\s*file_server\b[^\n]*?)(\s+browse\b)").unwrap());
    let fs_block_open_re =
        FS_BLOCK_OPEN_RE.get_or_init(|| Regex::new(r"^\s*file_server\b.*\{\s*$").unwrap());
    let browse_block_re = BROWSE_BLOCK_RE.get_or_init(|| Regex::new(r"^(\s*)(browse)\b").unwrap());
    let global_debug_re =
        GLOBAL_DEBUG_RE.get_or_init(|| Regex::new(r"^(\s*)(debug)\s*$").unwrap());
    let level_debug_re =
        LEVEL_DEBUG_RE.get_or_init(|| Regex::new(r"(?i)^(\s*level\s+)(DEBUG)\b").unwrap());
    let log_creds_re =
        LOG_CREDS_RE.get_or_init(|| Regex::new(r"^(\s*)(log_credentials)\b").unwrap());
    let import_re = IMPORT_RE.get_or_init(|| Regex::new(r"(?m)^\s*import\s+([^\s#]+)").unwrap());
    let https_redir_re =
        HTTPS_REDIR_RE.get_or_init(|| Regex::new(r"(?i)\bredir\b[^\n]*https://").unwrap());
    let label_split_re = LABEL_SPLIT_RE.get_or_init(|| Regex::new(r"[,\s]+").unwrap());
    let plain_http_re = PLAIN_HTTP_RE.get_or_init(|| Regex::new(r"(?i)^http://").unwrap());
    let port80_re = PORT80_RE.get_or_init(|| Regex::new(r"(?i)^0\.0\.0\.0:80$").unwrap());
    let localhost_re = LOCALHOST_RE.get_or_init(|| Regex::new(r"(?i)^localhost(?::\d+)?$").unwrap());
    let hsts_re = HSTS_RE.get_or_init(|| Regex::new(r"(?i)Strict-Transport-Security").unwrap());
    let nosniff_re = NOSNIFF_RE.get_or_init(|| Regex::new(r"(?i)X-Content-Type-Options").unwrap());
    let clickjack_re =
        CLICKJACK_RE.get_or_init(|| Regex::new(r"(?i)(?:X-Frame-Options|frame-ancestors)").unwrap());

    let mut findings: Vec<Finding> = Vec::new();
    let line_index = LineIndex::new(content);
    let lines = split_line_spans(content);
    let blocks = parse_caddy_blocks(content, &lines);

    let mut snippets: HashMap<&str, &str> = HashMap::new();
    for b in &blocks {
        if b.kind == CaddyBlockKind::Snippet
            && let Some(ref name) = b.snippet_name {
                snippets.insert(name.as_str(), b.body_text);
            }
    }

    let global_ranges: Vec<(usize, usize)> = blocks
        .iter()
        .filter(|b| b.kind == CaddyBlockKind::Global)
        .map(|b| (b.body_start_byte, b.body_end_byte))
        .collect();
    let is_inside_global = |byte_offset: usize| -> bool {
        global_ranges
            .iter()
            .any(|&(start, end)| byte_offset >= start && byte_offset <= end)
    };

    // Track file_server { ... } nested blocks
    let mut file_server_block_depth = 0usize;

    for ln in &lines {
        let code = ln.code;
        if code.trim().is_empty() {
            continue;
        }

        // PRX001: Caddy admin API exposed outside localhost
        if let Some(cap) = admin_re.captures(code) {
            let addr = &cap[2];
            if !is_safe_admin_address(addr) {
                let addr_start_b = ln.byte_start + cap.get(1).unwrap().len();
                let addr_end_b = addr_start_b + addr.len();
                let s = line_index.byte_to_utf16(addr_start_b);
                let e = line_index.byte_to_utf16(addr_end_b);
                let safe_addr = match port_re.captures(addr) {
                    Some(pm) => format!("localhost:{}", &pm[1]),
                    None => "localhost:2019".to_string(),
                };
                findings.push(make_finding(FindingParams {
                    rule_id: "PRX001",
                    file_path,
                    line_index: &line_index,
                    start_offset: s,
                    end_offset: e,
                    message: Some(format!(
                        "Caddy admin API is bound to '{addr}' outside localhost, exposing unauthenticated runtime reconfiguration."
                    )),
                    quick_fix: Some(QuickFixEdit {
                        title: format!("Bind Caddy admin API to {safe_addr}"),
                        start_offset: s,
                        end_offset: e,
                        replacement: safe_addr,
                    }),
                }));
            }
        }

        // PRX002: auto_https off / disable_certs
        if let Some(cap) = auto_https_re.captures(code) {
            let s_b = ln.byte_start + cap.get(1).unwrap().len();
            let e_b = s_b + cap.get(2).unwrap().len();
            let s = line_index.byte_to_utf16(s_b);
            let e = line_index.byte_to_utf16(e_b);
            findings.push(make_finding(FindingParams {
                rule_id: "PRX002",
                file_path,
                line_index: &line_index,
                start_offset: s,
                end_offset: e,
                message: Some(format!(
                    "Caddyfile disables automatic HTTPS via '{}'.",
                    &cap[2]
                )),
                quick_fix: Some(QuickFixEdit {
                    title: "Re-enable Caddy automatic HTTPS".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "# auto_https enabled (default)".to_string(),
                }),
            }));
        }

        // PRX004: tls_insecure_skip_verify
        if let Some(m) = skip_verify_re.find(code) {
            let s = line_index.byte_to_utf16(ln.byte_start + m.start());
            let e = line_index.byte_to_utf16(ln.byte_start + m.end());
            findings.push(make_finding(FindingParams {
                rule_id: "PRX004",
                file_path,
                line_index: &line_index,
                start_offset: s,
                end_offset: e,
                message: Some(
                    "Caddy upstream transport sets tls_insecure_skip_verify, disabling TLS certificate validation."
                        .to_string(),
                ),
                quick_fix: Some(QuickFixEdit {
                    title: "Remove tls_insecure_skip_verify".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "# tls_insecure_skip_verify removed".to_string(),
                }),
            }));
        }

        // PRX007: file_server browse (inline or block)
        if let Some(cap) = fs_inline_re.captures(code) {
            let browse_start_b = ln.byte_start + cap.get(1).unwrap().len();
            let browse_end_b = browse_start_b + cap.get(2).unwrap().len();
            let browse_start = line_index.byte_to_utf16(browse_start_b);
            let browse_end = line_index.byte_to_utf16(browse_end_b);
            findings.push(make_finding(FindingParams {
                rule_id: "PRX007",
                file_path,
                line_index: &line_index,
                start_offset: browse_start + 1,
                end_offset: browse_end,
                message: Some(
                    "Caddy file_server enables directory browsing ('browse'), exposing directory listings publicly."
                        .to_string(),
                ),
                quick_fix: Some(QuickFixEdit {
                    title: "Remove 'browse' from file_server".to_string(),
                    start_offset: browse_start,
                    end_offset: browse_end,
                    replacement: String::new(),
                }),
            }));
        } else if fs_block_open_re.is_match(code) {
            file_server_block_depth = 1;
        } else if file_server_block_depth > 0 {
            if let Some(cap) = browse_block_re.captures(code) {
                let s_b = ln.byte_start + cap.get(1).unwrap().len();
                let e_b = s_b + cap.get(2).unwrap().len();
                let s = line_index.byte_to_utf16(s_b);
                let e = line_index.byte_to_utf16(e_b);
                findings.push(make_finding(FindingParams {
                    rule_id: "PRX007",
                    file_path,
                    line_index: &line_index,
                    start_offset: s,
                    end_offset: e,
                    message: Some(
                        "Caddy file_server block enables directory browsing ('browse')."
                            .to_string(),
                    ),
                    quick_fix: Some(QuickFixEdit {
                        title: "Disable directory browsing".to_string(),
                        start_offset: s,
                        end_offset: e,
                        replacement: "# browse disabled".to_string(),
                    }),
                }));
            }
            if code.contains('{') {
                file_server_block_depth += 1;
            }
            if code.contains('}') {
                file_server_block_depth = file_server_block_depth.saturating_sub(1);
            }
        }

        // PRX008: debug mode or sensitive logging (global debug, level DEBUG, log_credentials)
        if let Some(cap) = global_debug_re.captures(code)
            && (is_inside_global(ln.byte_start) || global_ranges.is_empty()) {
                let s_b = ln.byte_start + cap.get(1).unwrap().len();
                let e_b = s_b + cap.get(2).unwrap().len();
                let s = line_index.byte_to_utf16(s_b);
                let e = line_index.byte_to_utf16(e_b);
                findings.push(make_finding(FindingParams {
                    rule_id: "PRX008",
                    file_path,
                    line_index: &line_index,
                    start_offset: s,
                    end_offset: e,
                    message: Some(
                        "Caddy global 'debug' mode is enabled, risking verbose internal state and header leaks in logs."
                            .to_string(),
                    ),
                    quick_fix: Some(QuickFixEdit {
                        title: "Disable Caddy debug mode".to_string(),
                        start_offset: s,
                        end_offset: e,
                        replacement: "# debug disabled in production".to_string(),
                    }),
                }));
            }

        if let Some(cap) = level_debug_re.captures(code) {
            let s_b = ln.byte_start + cap.get(1).unwrap().len();
            let e_b = s_b + cap.get(2).unwrap().len();
            let s = line_index.byte_to_utf16(s_b);
            let e = line_index.byte_to_utf16(e_b);
            findings.push(make_finding(FindingParams {
                rule_id: "PRX008",
                file_path,
                line_index: &line_index,
                start_offset: s,
                end_offset: e,
                message: Some(
                    "Caddy logger sets 'level DEBUG', which can capture sensitive request metadata in production logs."
                        .to_string(),
                ),
                quick_fix: Some(QuickFixEdit {
                    title: "Set Caddy log level to INFO".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "INFO".to_string(),
                }),
            }));
        }

        if let Some(cap) = log_creds_re.captures(code) {
            let s_b = ln.byte_start + cap.get(1).unwrap().len();
            let e_b = s_b + cap.get(2).unwrap().len();
            let s = line_index.byte_to_utf16(s_b);
            let e = line_index.byte_to_utf16(e_b);
            findings.push(make_finding(FindingParams {
                rule_id: "PRX008",
                file_path,
                line_index: &line_index,
                start_offset: s,
                end_offset: e,
                message: Some(
                    "Caddy enables 'log_credentials', writing Authorization and Cookie headers to access logs in plaintext."
                        .to_string(),
                ),
                quick_fix: Some(QuickFixEdit {
                    title: "Disable log_credentials".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "# log_credentials disabled".to_string(),
                }),
            }));
        }
    }

    // Site-block checks: PRX003, PRX005, PRX006
    for block in &blocks {
        if block.kind != CaddyBlockKind::Site {
            continue;
        }

        // Resolve imported snippets for header inspection
        let mut effective_body = block.body_text.to_string();
        for im in import_re.captures_iter(block.body_text) {
            if let Some(snip) = snippets.get(&im[1]) {
                effective_body.push('\n');
                effective_body.push_str(snip);
            }
        }

        // Strip comments from effective_body for directive detection
        let clean_body = effective_body
            .split('\n')
            .map(strip_inline_comment)
            .collect::<Vec<_>>()
            .join("\n");

        let has_https_redirect = https_redir_re.is_match(&clean_body);
        let labels: Vec<&str> = label_split_re
            .split(&block.header)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();

        // PRX003: Cleartext http:// or :80 without HTTPS redirect
        for &label in &labels {
            let is_plain_http = plain_http_re.is_match(label) && !is_loopback_http_site(label);
            let is_port_80 = label == ":80" || port80_re.is_match(label);
            if (is_plain_http || is_port_80) && !has_https_redirect {
                let rel_idx = block.header.find(label).unwrap_or(0);
                let s_b = block.header_start_byte + rel_idx;
                let e_b = s_b + label.len();
                let s = line_index.byte_to_utf16(s_b);
                let e = line_index.byte_to_utf16(e_b);
                findings.push(make_finding(FindingParams {
                    rule_id: "PRX003",
                    file_path,
                    line_index: &line_index,
                    start_offset: s,
                    end_offset: e,
                    message: Some(format!(
                        "Caddy site '{label}' serves cleartext HTTP without redirecting to HTTPS."
                    )),
                    quick_fix: if is_plain_http {
                        Some(QuickFixEdit {
                            title: "Switch site scheme from http:// to https://".to_string(),
                            start_offset: s,
                            end_offset: s + 7,
                            replacement: "https://".to_string(),
                        })
                    } else {
                        None
                    },
                }));
            }
        }

        // Skip security header checks on redirect-only blocks or loopback-only dev blocks
        if is_redirect_only_body(block.body_text) {
            continue;
        }
        if !labels.is_empty()
            && labels
                .iter()
                .all(|l| is_loopback_http_site(l) || localhost_re.is_match(l))
        {
            continue;
        }

        let has_brace_block = content.as_bytes().get(block.open_brace_byte) == Some(&b'{');
        let header_start = line_index.byte_to_utf16(block.header_start_byte);
        let header_end = line_index.byte_to_utf16(block.header_end_byte);
        let after_brace = if has_brace_block {
            line_index.byte_to_utf16(block.open_brace_byte + 1)
        } else {
            0
        };

        // PRX005: Missing Strict-Transport-Security (HSTS)
        if !hsts_re.is_match(&clean_body) {
            findings.push(make_finding(FindingParams {
                rule_id: "PRX005",
                file_path,
                line_index: &line_index,
                start_offset: header_start,
                end_offset: header_end,
                message: Some(format!(
                    "Caddy site '{}' is missing a Strict-Transport-Security (HSTS) response header.",
                    block.header
                )),
                quick_fix: if has_brace_block {
                    Some(QuickFixEdit {
                        title: "Add Strict-Transport-Security header".to_string(),
                        start_offset: after_brace,
                        end_offset: after_brace,
                        replacement:
                            "\n\theader Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\""
                                .to_string(),
                    })
                } else {
                    None
                },
            }));
        }

        // PRX006: Missing X-Content-Type-Options or X-Frame-Options (or CSP frame-ancestors)
        let has_no_sniff = nosniff_re.is_match(&clean_body);
        let has_clickjack = clickjack_re.is_match(&clean_body);
        if !has_no_sniff || !has_clickjack {
            let mut missing: Vec<&str> = Vec::new();
            let mut inserts: Vec<&str> = Vec::new();
            if !has_no_sniff {
                missing.push("X-Content-Type-Options");
                inserts.push("\n\theader X-Content-Type-Options \"nosniff\"");
            }
            if !has_clickjack {
                missing.push("X-Frame-Options");
                inserts.push("\n\theader X-Frame-Options \"DENY\"");
            }
            findings.push(make_finding(FindingParams {
                rule_id: "PRX006",
                file_path,
                line_index: &line_index,
                start_offset: header_start,
                end_offset: header_end,
                message: Some(format!(
                    "Caddy site '{}' is missing security header(s): {}.",
                    block.header,
                    missing.join(", ")
                )),
                quick_fix: if has_brace_block {
                    Some(QuickFixEdit {
                        title: format!("Add {} header(s)", missing.join(" & ")),
                        start_offset: after_brace,
                        end_offset: after_brace,
                        replacement: inserts.join(""),
                    })
                } else {
                    None
                },
            }));
        }
    }

    findings
}

// ============================================================================
// TRAEFIK SHARED HELPERS (PRX009 - PRX016)
// ============================================================================

fn weak_tls_version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:VersionTLS10|VersionTLS11|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)$").unwrap()
    })
}

fn sensitive_router_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:admin|api|auth|login|signin|webhook|dashboard|oauth|token|graphql|internal)",
        )
        .unwrap()
    })
}

fn raw_unix_sock_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^unix:///var/run/docker\.sock$").unwrap())
}

fn exposed_tcp_2375_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^tcp://(?:0\.0\.0\.0|localhost|127\.0\.0\.1|\d+\.\d+\.\d+\.\d+):2375$")
            .unwrap()
    })
}

fn rate_limit_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)rate[-_]?limit|throttle").unwrap())
}

fn is_strong_basic_auth_entry(entry: &str) -> bool {
    static HASH_RE: OnceLock<Regex> = OnceLock::new();

    let trimmed = strip_outer_quotes(entry.trim());
    let Some(colon_idx) = trimmed.find(':') else {
        return false;
    };
    if colon_idx == 0 {
        return false;
    }
    let secret = trimmed[colon_idx + 1..].trim();
    if secret.is_empty() {
        return false;
    }
    // Accept bcrypt ($2a$/$2b$/$2y$, including Compose-escaped $$2y$$) or SHA-512 crypt ($6$)
    HASH_RE
        .get_or_init(|| {
            Regex::new(r"^(?:\$\$?2[aby]\$\$?\d{2}\$\$?[./A-Za-z0-9]{40,}|\$\$?6\$\$?[^\s]{20,})$")
                .unwrap()
        })
        .is_match(secret)
}

fn is_port_80_address(address: &str) -> bool {
    static PROTO_SUFFIX_RE: OnceLock<Regex> = OnceLock::new();
    static IPV4_80_RE: OnceLock<Regex> = OnceLock::new();
    static IPV6_80_RE: OnceLock<Regex> = OnceLock::new();

    let unquoted = strip_outer_quotes(address.trim());
    let cleaned = PROTO_SUFFIX_RE
        .get_or_init(|| Regex::new(r"(?i)/(?:tcp|udp)$").unwrap())
        .replace(unquoted, "");
    cleaned == ":80"
        || IPV4_80_RE
            .get_or_init(|| Regex::new(r"(?i)^0\.0\.0\.0:80$").unwrap())
            .is_match(&cleaned)
        || IPV6_80_RE
            .get_or_init(|| Regex::new(r"(?i)^\[::\]:80$").unwrap())
            .is_match(&cleaned)
}

fn strip_provider_suffix(mw: &str) -> String {
    match mw.find('@') {
        Some(idx) => mw[..idx].to_lowercase(),
        None => mw.to_lowercase(),
    }
}

fn audit_traefik_flags_and_mounts(
    file_path: &str,
    content: &str,
    line_index: &LineIndex<'_>,
    findings: &mut Vec<Finding>,
    seen_rule_lines: &mut HashSet<String>,
) {
    static API_FLAG_RE: OnceLock<FancyRegex> = OnceLock::new();
    static EXP_FLAG_RE: OnceLock<Regex> = OnceLock::new();
    static SOCK_MOUNT_RE: OnceLock<FancyRegex> = OnceLock::new();
    static SKIP_FLAG_RE: OnceLock<Regex> = OnceLock::new();
    static EP_FLAG_RE: OnceLock<Regex> = OnceLock::new();

    let api_flag_re = API_FLAG_RE.get_or_init(|| {
        FancyRegex::new(r#"(?i)--api\.insecure(?:=(true|1))?(?=\s|["',]|$)"#).unwrap()
    });
    let exp_flag_re = EXP_FLAG_RE
        .get_or_init(|| Regex::new(r"(?i)--providers\.docker\.exposedbydefault=true\b").unwrap());
    let sock_mount_re = SOCK_MOUNT_RE.get_or_init(|| {
        FancyRegex::new(r"(?i)(/var/run/docker\.sock:/var/run/docker\.sock)(?::(rw))?(?!:ro\b)")
            .unwrap()
    });
    let skip_flag_re = SKIP_FLAG_RE
        .get_or_init(|| Regex::new(r"(?i)--serversTransport\.insecureSkipVerify=true\b").unwrap());
    let ep_flag_re = EP_FLAG_RE.get_or_init(|| {
        Regex::new(r"(?i)--entrypoints\.([A-Za-z0-9_-]+)\.address=(:80|0\.0\.0\.0:80)\b").unwrap()
    });

    let lines = split_line_spans(content);
    let full_code = lines
        .iter()
        .map(|l| l.code)
        .collect::<Vec<_>>()
        .join("\n");

    let mut add_once = |rule_id: &str,
                        start_offset: usize,
                        end_offset: usize,
                        message: String,
                        quick_fix: Option<QuickFixEdit>| {
        let (line_num, _) = line_index.position_at(start_offset);
        let key = format!("{rule_id}:{line_num}");
        if seen_rule_lines.contains(&key) {
            return;
        }
        seen_rule_lines.insert(key);
        findings.push(make_finding(FindingParams {
            rule_id,
            file_path,
            line_index,
            start_offset,
            end_offset,
            message: Some(message),
            quick_fix,
        }));
    };

    for ln in &lines {
        let code = ln.code;
        if code.trim().is_empty() {
            continue;
        }

        // PRX009: --api.insecure=true or standalone --api.insecure
        if let Ok(Some(m)) = api_flag_re.find(code) {
            let s = line_index.byte_to_utf16(ln.byte_start + m.start());
            let e = line_index.byte_to_utf16(ln.byte_start + m.end());
            add_once(
                "PRX009",
                s,
                e,
                "Traefik enables '--api.insecure=true', exposing the unauthenticated dashboard publicly."
                    .to_string(),
                Some(QuickFixEdit {
                    title: "Set --api.insecure=false".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "--api.insecure=false".to_string(),
                }),
            );
        }

        // PRX010: --providers.docker.exposedbydefault=true
        if let Some(m) = exp_flag_re.find(code) {
            let s = line_index.byte_to_utf16(ln.byte_start + m.start());
            let e = line_index.byte_to_utf16(ln.byte_start + m.end());
            add_once(
                "PRX010",
                s,
                e,
                "Traefik flag '--providers.docker.exposedbydefault=true' auto-exposes every container."
                    .to_string(),
                Some(QuickFixEdit {
                    title: "Set --providers.docker.exposedbydefault=false".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "--providers.docker.exposedbydefault=false".to_string(),
                }),
            );
        }

        // PRX011: /var/run/docker.sock mounted without :ro
        if let Ok(Some(caps)) = sock_mount_re.captures(code) {
            let full = caps.get(0).unwrap();
            let base = caps.get(1).unwrap().as_str();
            let s = line_index.byte_to_utf16(ln.byte_start + full.start());
            let e = line_index.byte_to_utf16(ln.byte_start + full.end());
            add_once(
                "PRX011",
                s,
                e,
                "Traefik mounts '/var/run/docker.sock' without ':ro' read-only protection."
                    .to_string(),
                Some(QuickFixEdit {
                    title: "Append :ro to Docker socket mount".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: format!("{base}:ro"),
                }),
            );
        }

        // PRX012: --serversTransport.insecureSkipVerify=true
        if let Some(m) = skip_flag_re.find(code) {
            let s = line_index.byte_to_utf16(ln.byte_start + m.start());
            let e = line_index.byte_to_utf16(ln.byte_start + m.end());
            add_once(
                "PRX012",
                s,
                e,
                "Traefik sets '--serversTransport.insecureSkipVerify=true', disabling upstream TLS validation."
                    .to_string(),
                Some(QuickFixEdit {
                    title: "Set --serversTransport.insecureSkipVerify=false".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "--serversTransport.insecureSkipVerify=false".to_string(),
                }),
            );
        }

        // PRX013: --entrypoints.<name>.address=:80 without redirection flag
        if let Some(caps) = ep_flag_re.captures(code) {
            let ep_name = &caps[1];
            let addr_val = &caps[2];
            let redir_pat = format!(
                r"(?i)--entrypoints\.{}\.http\.redirections\.entryPoint\.(?:to|scheme)=",
                regex::escape(ep_name)
            );
            let has_redir_flag = Regex::new(&redir_pat)
                .map(|re| re.is_match(&full_code))
                .unwrap_or(false);
            if !has_redir_flag {
                let full = caps.get(0).unwrap();
                let s = line_index.byte_to_utf16(ln.byte_start + full.start());
                let e = line_index.byte_to_utf16(ln.byte_start + full.end());
                add_once(
                    "PRX013",
                    s,
                    e,
                    format!(
                        "Traefik HTTP entrypoint '{ep_name}' listens on '{addr_val}' without an HTTPS redirection rule."
                    ),
                    None,
                );
            }
        }
    }
}

// ============================================================================
// TRAEFIK YAML AUDITOR (PRX009 - PRX016)
// ============================================================================

fn detect_indent(content: &str, line_index: &LineIndex<'_>, offset_utf16: usize) -> String {
    let byte_off = line_index.utf16_to_byte(offset_utf16);
    if content.as_bytes().get(byte_off) == Some(&b'\n') {
        return String::new();
    }
    let line_start = content[..byte_off].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let prefix = &content[line_start..byte_off];
    prefix
        .chars()
        .take_while(|c| c.is_whitespace())
        .collect()
}

fn end_of_line_utf16(content: &str, line_index: &LineIndex<'_>, after_utf16: usize) -> usize {
    let byte_pos = line_index.utf16_to_byte(after_utf16);
    let line_end_byte = content[byte_pos..]
        .find('\n')
        .map(|rel| byte_pos + rel)
        .unwrap_or(content.len());
    line_index.byte_to_utf16(line_end_byte)
}

fn audit_traefik_yaml(file_path: &str, content: &str) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let line_index = LineIndex::new(content);
    let char_map = CharIndexMap::new(content);
    let mut seen_rule_lines: HashSet<String> = HashSet::new();

    let mut push_finding = |rule_id: &str,
                            start_offset: usize,
                            end_offset: usize,
                            message: String,
                            quick_fix: Option<QuickFixEdit>| {
        let (line_num, _) = line_index.position_at(start_offset);
        seen_rule_lines.insert(format!("{rule_id}:{line_num}"));
        findings.push(make_finding(FindingParams {
            rule_id,
            file_path,
            line_index: &line_index,
            start_offset,
            end_offset,
            message: Some(message),
            quick_fix,
        }));
    };

    let node_range = |node: &MarkedYaml<'_>| get_range(node, content, &line_index, &char_map);

    // Saphyr recognizes only lowercase booleans. Read the original token to
    // distinguish YAML 1.2 True/TRUE from quoted strings. For duplicate keys
    // Saphyr keeps the first key and last value, whereas getMapPairCI takes
    // the first pair. Check for an earlier plain boolean between their spans.
    let true_range = |(key, value): (&MarkedYaml<'_>, &MarkedYaml<'_>)| {
        static EARLIER_BOOL: OnceLock<Regex> = OnceLock::new();
        let (_, key_end) = node_range(key);
        let (start, end) = node_range(value);
        let gap = slice_utf16(content, &line_index, key_end, start);
        let earlier = EARLIER_BOOL.get_or_init(|| {
            Regex::new(r#"^\s*:\s*([^\s,#&!]+)[ \t]*(?:#.*)?(?:\r?\n|,)"#).unwrap()
        });
        if let Some(token) = earlier.captures(gap).and_then(|c| c.get(1)) {
            let base = line_index.utf16_to_byte(key_end);
            return matches!(token.as_str(), "true" | "True" | "TRUE").then(|| {
                (
                    line_index.byte_to_utf16(base + token.start()),
                    line_index.byte_to_utf16(base + token.end()),
                )
            });
        }
        let raw = slice_utf16(content, &line_index, start, end);
        let tag = gap
            .trim_start_matches(':')
            .split_whitespace()
            .take_while(|word| !word.starts_with('#'))
            .find(|word| word.starts_with('!'));
        let is_true = match tag {
            Some("!!bool" | "!<tag:yaml.org,2002:bool>") => {
                matches!(strip_outer_quotes(raw), "true" | "True" | "TRUE")
            }
            Some(_) => false,
            None => {
                matches!(
                    unwrap_tagged(value).data,
                    YamlData::Value(Scalar::Boolean(true))
                ) || matches!(raw, "True" | "TRUE")
            }
        };
        is_true.then_some((start, end))
    };

    if let Some(root_node) = yaml_root(content)
        && let Some(root) = yaml_as_mapping(&root_node) {
                // PRX009: api.insecure: true
                if let Some((_, api_val)) = get_map_pair_ci(root, "api")
                    && let Some(api_map) = yaml_as_mapping(api_val)
                        && let Some((s, e)) = get_map_pair_ci(api_map, "insecure").and_then(true_range) {
                                push_finding(
                                    "PRX009",
                                    s,
                                    e,
                                    "Traefik sets 'api.insecure: true', exposing the unauthenticated dashboard and route map publicly."
                                        .to_string(),
                                    Some(QuickFixEdit {
                                        title: "Set api.insecure to false".to_string(),
                                        start_offset: s,
                                        end_offset: e,
                                        replacement: "false".to_string(),
                                    }),
                                );
                            }

                // PRX010 & PRX011: providers.docker
                if let Some((_, providers_val)) = get_map_pair_ci(root, "providers")
                    && let Some(providers_map) = yaml_as_mapping(providers_val)
                        && let Some((docker_key, docker_val)) =
                            get_map_pair_ci(providers_map, "docker")
                        {
                            if let Some(docker_map) = yaml_as_mapping(docker_val) {
                                let exposed = get_map_pair_ci(docker_map, "exposedByDefault");
                                match exposed.and_then(true_range) {
                                    Some((s, e)) => {
                                        push_finding(
                                            "PRX010",
                                            s,
                                            e,
                                            "Traefik 'providers.docker.exposedByDefault: true' automatically exposes all Docker containers."
                                                .to_string(),
                                            Some(QuickFixEdit {
                                                title: "Set exposedByDefault: false".to_string(),
                                                start_offset: s,
                                                end_offset: e,
                                                replacement: "false".to_string(),
                                            }),
                                        );
                                    }
                                    None if exposed.is_none() => {
                                        let (ks, ke) = node_range(docker_key);
                                        let indent = format!(
                                            "{}  ",
                                            detect_indent(content, &line_index, ks)
                                        );
                                        let insert_at =
                                            end_of_line_utf16(content, &line_index, ke);
                                        push_finding(
                                            "PRX010",
                                            ks,
                                            ke,
                                            "Traefik 'providers.docker' omits 'exposedByDefault: false' (defaults to true, exposing every container)."
                                                .to_string(),
                                            Some(QuickFixEdit {
                                                title: "Add exposedByDefault: false under providers.docker"
                                                    .to_string(),
                                                start_offset: insert_at,
                                                end_offset: insert_at,
                                                replacement: format!(
                                                    "\n{indent}exposedByDefault: false"
                                                ),
                                            }),
                                        );
                                    }
                                    _ => {}
                                }

                                // PRX011: providers.docker.endpoint pointing to raw docker.sock or insecure 2375
                                if let Some((_, endpoint_val)) =
                                    get_map_pair_ci(docker_map, "endpoint")
                                    && let Some(ep_raw) = yaml_scalar_str(endpoint_val) {
                                        let ep = ep_raw.trim();
                                        let is_raw_unix_sock = raw_unix_sock_re().is_match(ep);
                                        let is_exposed_tcp_2375 =
                                            exposed_tcp_2375_re().is_match(ep);
                                        if is_raw_unix_sock || is_exposed_tcp_2375 {
                                            let (s, e) = node_range(endpoint_val);
                                            push_finding(
                                                "PRX011",
                                                s,
                                                e,
                                                format!(
                                                    "Traefik Docker provider connects directly to '{ep}' instead of a read-only Docker socket proxy (:ro)."
                                                ),
                                                None,
                                            );
                                        }
                                    }
                            } else {
                                // providers.docker: empty/null -> exposedByDefault defaults to true
                                let (ks, ke) = node_range(docker_key);
                                push_finding(
                                    "PRX010",
                                    ks,
                                    ke,
                                    "Traefik 'providers.docker' omits 'exposedByDefault: false' (defaults to true)."
                                        .to_string(),
                                    None,
                                );
                            }
                        }

                // PRX012: serversTransport.insecureSkipVerify: true
                if let Some((_, st_val)) = get_map_pair_ci(root, "serversTransport")
                    && let Some(st_map) = yaml_as_mapping(st_val)
                        && let Some((s, e)) = get_map_pair_ci(st_map, "insecureSkipVerify").and_then(true_range) {
                                push_finding(
                                    "PRX012",
                                    s,
                                    e,
                                    "Traefik sets 'serversTransport.insecureSkipVerify: true', disabling upstream TLS verification."
                                        .to_string(),
                                    Some(QuickFixEdit {
                                        title: "Set insecureSkipVerify to false".to_string(),
                                        start_offset: s,
                                        end_offset: e,
                                        replacement: "false".to_string(),
                                    }),
                                );
                            }

                // PRX013: entryPoints.* listening on :80 without HTTPS redirection
                if let Some((_, eps_val)) = get_map_pair_ci(root, "entryPoints")
                    && let Some(eps_map) = yaml_as_mapping(eps_val) {
                        for (ep_key, ep_val) in eps_map.iter() {
                            let Some(ep_name) = yaml_scalar_as_key_string(ep_key) else {
                                continue;
                            };
                            let Some(ep_map) = yaml_as_mapping(ep_val) else {
                                continue;
                            };
                            let Some((addr_key, addr_val)) = get_map_pair_ci(ep_map, "address")
                            else {
                                continue;
                            };
                            let Some(addr_str) = yaml_scalar_to_string_or_empty(addr_val) else {
                                continue;
                            };
                            if !is_port_80_address(&addr_str) {
                                continue;
                            }

                            let mut has_https_redirect = false;
                            if let Some((_, http_val)) = get_map_pair_ci(ep_map, "http")
                                && let Some(http_map) = yaml_as_mapping(http_val)
                                    && let Some((_, redir_val)) =
                                        get_map_pair_ci(http_map, "redirections")
                                        && let Some(redir_map) = yaml_as_mapping(redir_val)
                                            && let Some((_, ep_redir_val)) =
                                                get_map_pair_ci(redir_map, "entryPoint")
                                                && let Some(ep_redir_map) =
                                                    yaml_as_mapping(ep_redir_val)
                                                {
                                                    let to_pair =
                                                        get_map_pair_ci(ep_redir_map, "to");
                                                    let scheme_is_https = get_map_pair_ci(
                                                        ep_redir_map,
                                                        "scheme",
                                                    )
                                                    .and_then(|(_, sv)| {
                                                        yaml_scalar_as_key_string(sv)
                                                    })
                                                    .map(|s| s.eq_ignore_ascii_case("https"))
                                                    .unwrap_or(false);
                                                    if to_pair.is_some() || scheme_is_https {
                                                        has_https_redirect = true;
                                                    }
                                                }

                            if !has_https_redirect {
                                let (as16, ae16) = node_range(addr_val);
                                let (ks16, _) = node_range(addr_key);
                                let indent = detect_indent(content, &line_index, ks16);
                                let insert_at = end_of_line_utf16(content, &line_index, ae16);
                                push_finding(
                                    "PRX013",
                                    as16,
                                    ae16,
                                    format!(
                                        "Traefik HTTP entrypoint '{ep_name}' ({addr_str}) does not redirect traffic to HTTPS."
                                    ),
                                    Some(QuickFixEdit {
                                        title: format!(
                                            "Add HTTPS redirection to entrypoint '{ep_name}'"
                                        ),
                                        start_offset: insert_at,
                                        end_offset: insert_at,
                                        replacement: format!(
                                            "\n{indent}http:\n{indent}  redirections:\n{indent}    entryPoint:\n{indent}      to: websecure\n{indent}      scheme: https\n{indent}      permanent: true"
                                        ),
                                    }),
                                );
                            }
                        }
                    }

                // PRX014: tls.options.*.minVersion < VersionTLS12
                if let Some((_, tls_val)) = get_map_pair_ci(root, "tls")
                    && let Some(tls_map) = yaml_as_mapping(tls_val)
                        && let Some((_, options_val)) = get_map_pair_ci(tls_map, "options")
                            && let Some(options_map) = yaml_as_mapping(options_val) {
                                for (opt_key, opt_val) in options_map.iter() {
                                    let Some(opt_name) = yaml_scalar_as_key_string(opt_key) else {
                                        continue;
                                    };
                                    let Some(opt_map) = yaml_as_mapping(opt_val) else {
                                        continue;
                                    };
                                    if let Some((_, min_ver_val)) =
                                        get_map_pair_ci(opt_map, "minVersion")
                                        && let Some(ver_raw) = yaml_scalar_str(min_ver_val) {
                                            let ver = ver_raw.trim();
                                            if weak_tls_version_re().is_match(ver) {
                                                let (s, e) = node_range(min_ver_val);
                                                let raw = slice_utf16(content, &line_index, s, e);
                                                let replacement = if raw.starts_with('"') {
                                                    "\"VersionTLS12\""
                                                } else if raw.starts_with('\'') {
                                                    "'VersionTLS12'"
                                                } else {
                                                    "VersionTLS12"
                                                };
                                                push_finding(
                                                    "PRX014",
                                                    s,
                                                    e,
                                                    format!(
                                                        "Traefik TLS option '{opt_name}' allows deprecated protocol '{ver}' (< VersionTLS12)."
                                                    ),
                                                    Some(QuickFixEdit {
                                                        title: "Upgrade minVersion to VersionTLS12"
                                                            .to_string(),
                                                        start_offset: s,
                                                        end_offset: e,
                                                        replacement: replacement.to_string(),
                                                    }),
                                                );
                                            }
                                        }
                                }
                            }

                // PRX012 (dynamic http.serversTransports), PRX015 (basicAuth), PRX016 (rateLimit)
                if let Some((_, http_root_val)) = get_map_pair_ci(root, "http")
                    && let Some(http_map) = yaml_as_mapping(http_root_val) {
                        // Dynamic http.serversTransports.*.insecureSkipVerify
                        if let Some((_, dyn_st_val)) =
                            get_map_pair_ci(http_map, "serversTransports")
                            && let Some(dyn_st_map) = yaml_as_mapping(dyn_st_val) {
                                for (st_key, st_val) in dyn_st_map.iter() {
                                    let Some(st_name) = yaml_scalar_as_key_string(st_key) else {
                                        continue;
                                    };
                                    let Some(st_map) = yaml_as_mapping(st_val) else {
                                        continue;
                                    };
                                    if let Some((s, e)) = get_map_pair_ci(st_map, "insecureSkipVerify").and_then(true_range) {
                                            push_finding(
                                                "PRX012",
                                                s,
                                                e,
                                                format!(
                                                    "Traefik serversTransport '{st_name}' disables upstream TLS validation (insecureSkipVerify: true)."
                                                ),
                                                Some(QuickFixEdit {
                                                    title: "Set insecureSkipVerify to false"
                                                        .to_string(),
                                                    start_offset: s,
                                                    end_offset: e,
                                                    replacement: "false".to_string(),
                                                }),
                                            );
                                        }
                                }
                            }

                        // Inspect http.middlewares for basicAuth (PRX015) and rateLimit names (PRX016)
                        let mut rate_limit_mw_names: HashSet<String> = HashSet::new();
                        if let Some((_, mws_val)) = get_map_pair_ci(http_map, "middlewares")
                            && let Some(mws_map) = yaml_as_mapping(mws_val) {
                                for (mw_key, mw_val) in mws_map.iter() {
                                    let Some(mw_name) = yaml_scalar_as_key_string(mw_key) else {
                                        continue;
                                    };
                                    let Some(mw_map) = yaml_as_mapping(mw_val) else {
                                        continue;
                                    };

                                    if get_map_pair_ci(mw_map, "rateLimit").is_some() {
                                        rate_limit_mw_names.insert(mw_name.to_lowercase());
                                    }

                                    if let Some((_, ba_val)) = get_map_pair_ci(mw_map, "basicAuth")
                                        && let Some(ba_map) = yaml_as_mapping(ba_val)
                                            && let Some((_, users_val)) =
                                                get_map_pair_ci(ba_map, "users")
                                                && let Some(users_seq) =
                                                    yaml_as_sequence(users_val)
                                                {
                                                    for u_node in users_seq {
                                                        if let Some(u_str) = yaml_scalar_str(u_node)
                                                            && !is_strong_basic_auth_entry(u_str) {
                                                                let (s, e) =
                                                                    node_range(u_node);
                                                                push_finding(
                                                                    "PRX015",
                                                                    s,
                                                                    e,
                                                                    format!(
                                                                        "Traefik basicAuth middleware '{mw_name}' uses a plaintext or weak password hash. Use bcrypt ($2y$/$2b$)."
                                                                    ),
                                                                    None,
                                                                );
                                                            }
                                                    }
                                                }
                                }
                            }

                        // PRX016: Check http.routers for missing rateLimit middleware
                        if let Some((routers_key, routers_val)) =
                            get_map_pair_ci(http_map, "routers")
                            && let Some(routers_map) = yaml_as_mapping(routers_val)
                                && !routers_map.is_empty() {
                                    let mut reported_on_router = false;
                                    for (r_key, r_val) in routers_map.iter() {
                                        let Some(r_name) = yaml_scalar_as_key_string(r_key) else {
                                            continue;
                                        };
                                        let Some(r_map) = yaml_as_mapping(r_val) else {
                                            continue;
                                        };
                                        let rule_str = get_map_pair_ci(r_map, "rule")
                                            .and_then(|(_, v)| yaml_scalar_to_string_or_empty(v))
                                            .unwrap_or_default();
                                        let svc_str = get_map_pair_ci(r_map, "service")
                                            .and_then(|(_, v)| yaml_scalar_to_string_or_empty(v))
                                            .unwrap_or_default();

                                        let is_sensitive = sensitive_router_re().is_match(&r_name)
                                            || sensitive_router_re().is_match(&rule_str)
                                            || sensitive_router_re().is_match(&svc_str);

                                        let mut attached: Vec<String> = Vec::new();
                                        if let Some((_, r_mw_val)) =
                                            get_map_pair_ci(r_map, "middlewares")
                                        {
                                            if let Some(seq) = yaml_as_sequence(r_mw_val) {
                                                for m in seq {
                                                    if let Some(ms) = yaml_scalar_str(m) {
                                                        attached.push(strip_provider_suffix(ms));
                                                    }
                                                }
                                            } else if let Some(ms) = yaml_scalar_str(r_mw_val) {
                                                attached.push(strip_provider_suffix(ms));
                                            }
                                        }

                                        let has_rate_limit = attached.iter().any(|m| {
                                            rate_limit_mw_names.contains(m)
                                                || rate_limit_name_re().is_match(m)
                                        });

                                        if is_sensitive && !has_rate_limit {
                                            let (s, e) = node_range(r_key);
                                            reported_on_router = true;
                                            push_finding(
                                                "PRX016",
                                                s,
                                                e,
                                                format!(
                                                    "Traefik sensitive router '{r_name}' has no rateLimit middleware attached."
                                                ),
                                                None,
                                            );
                                        }
                                    }

                                    if !reported_on_router && rate_limit_mw_names.is_empty() {
                                        let (s, e) = node_range(routers_key);
                                        push_finding(
                                            "PRX016",
                                            s,
                                            e,
                                            "Traefik defines HTTP routers without any rateLimit middleware configured."
                                                .to_string(),
                                            None,
                                        );
                                    }
                                }
                    }
            }

    audit_traefik_flags_and_mounts(
        file_path,
        content,
        &line_index,
        &mut findings,
        &mut seen_rule_lines,
    );
    findings
}

// ============================================================================
// TRAEFIK TOML AUDITOR (PRX009 - PRX016)
// ============================================================================

struct TomlEntry {
    key: String,
    value_raw: String,
    val_start_byte: usize,
    val_end_byte: usize,
    #[allow(dead_code)]
    line_start_byte: usize,
}

struct TomlSection {
    name: String,
    header_start_byte: usize,
    header_end_byte: usize,
    entries: Vec<TomlEntry>,
}

fn parse_toml_sections(lines: &[LineSpan<'_>]) -> Vec<TomlSection> {
    static SEC_RE: OnceLock<Regex> = OnceLock::new();
    static KV_RE: OnceLock<Regex> = OnceLock::new();

    let sec_re = SEC_RE.get_or_init(|| Regex::new(r"^\[\[?([^\]]+)\]\]?$").unwrap());
    let kv_re =
        KV_RE.get_or_init(|| Regex::new(r"^(\s*([A-Za-z0-9_.-]+)\s*=\s*)(.+?)\s*$").unwrap());

    let mut sections: Vec<TomlSection> = vec![TomlSection {
        name: String::new(),
        header_start_byte: 0,
        header_end_byte: 0,
        entries: Vec::new(),
    }];

    for ln in lines {
        let code = ln.code;
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(sec_cap) = sec_re.captures(trimmed) {
            let rel = code.find(trimmed).unwrap_or(0);
            let header_start_byte = ln.byte_start + rel;
            let header_end_byte = header_start_byte + trimmed.len();
            sections.push(TomlSection {
                name: sec_cap[1].trim().to_string(),
                header_start_byte,
                header_end_byte,
                entries: Vec::new(),
            });
            continue;
        }

        if let Some(kv_cap) = kv_re.captures(code) {
            let val_start_byte = ln.byte_start + kv_cap.get(1).unwrap().len();
            let val_raw = kv_cap[3].trim().to_string();
            let val_end_byte = val_start_byte + val_raw.len();
            if let Some(curr) = sections.last_mut() {
                curr.entries.push(TomlEntry {
                    key: kv_cap[2].trim().to_string(),
                    value_raw: val_raw,
                    val_start_byte,
                    val_end_byte,
                    line_start_byte: ln.byte_start,
                });
            }
        }
    }

    sections
}

struct TomlStringItem {
    value: String,
    rel_start_byte: usize,
    rel_end_byte: usize,
}

fn parse_toml_string_list(raw: &str) -> Vec<TomlStringItem> {
    static STR_RE: OnceLock<Regex> = OnceLock::new();
    let re = STR_RE.get_or_init(|| Regex::new(r#""([^"]*)"|'([^']*)'"#).unwrap());

    let mut items = Vec::new();
    for cap in re.captures_iter(raw) {
        let full = cap.get(0).unwrap();
        let val = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        items.push(TomlStringItem {
            value: val.to_string(),
            rel_start_byte: full.start(),
            rel_end_byte: full.end(),
        });
    }
    items
}

fn audit_traefik_toml(file_path: &str, content: &str) -> Vec<Finding> {
    static RL_SEC_RE: OnceLock<Regex> = OnceLock::new();
    static DYN_ST_SEC_RE: OnceLock<Regex> = OnceLock::new();
    static EP_SEC_RE: OnceLock<Regex> = OnceLock::new();
    static REDIR_KEY_RE: OnceLock<Regex> = OnceLock::new();
    static TLS_OPT_SEC_RE: OnceLock<Regex> = OnceLock::new();
    static BA_SEC_RE: OnceLock<Regex> = OnceLock::new();
    static ROUTER_SEC_RE: OnceLock<Regex> = OnceLock::new();

    let rl_sec_re = RL_SEC_RE
        .get_or_init(|| Regex::new(r"(?i)^http\.middlewares\.([^.]+)\.rateLimit$").unwrap());
    let dyn_st_sec_re = DYN_ST_SEC_RE
        .get_or_init(|| Regex::new(r"(?i)^http\.serverstransports\.[^.]+$").unwrap());
    let ep_sec_re = EP_SEC_RE.get_or_init(|| Regex::new(r"(?i)^entryPoints\.([^.]+)$").unwrap());
    let redir_key_re =
        REDIR_KEY_RE.get_or_init(|| Regex::new(r"(?i)redirections\.entrypoint").unwrap());
    let tls_opt_sec_re =
        TLS_OPT_SEC_RE.get_or_init(|| Regex::new(r"(?i)^tls\.options\.[^.]+$").unwrap());
    let ba_sec_re = BA_SEC_RE
        .get_or_init(|| Regex::new(r"(?i)^http\.middlewares\.([^.]+)\.basicAuth$").unwrap());
    let router_sec_re =
        ROUTER_SEC_RE.get_or_init(|| Regex::new(r"(?i)^http\.routers\.[^.]+$").unwrap());

    let mut findings: Vec<Finding> = Vec::new();
    let line_index = LineIndex::new(content);
    let lines = split_line_spans(content);
    let sections = parse_toml_sections(&lines);
    let mut seen_rule_lines: HashSet<String> = HashSet::new();

    let mut push_finding = |rule_id: &str,
                            start_offset: usize,
                            end_offset: usize,
                            message: String,
                            quick_fix: Option<QuickFixEdit>| {
        let (line_num, _) = line_index.position_at(start_offset);
        seen_rule_lines.insert(format!("{rule_id}:{line_num}"));
        findings.push(make_finding(FindingParams {
            rule_id,
            file_path,
            line_index: &line_index,
            start_offset,
            end_offset,
            message: Some(message),
            quick_fix,
        }));
    };

    let section_names_lower: HashSet<String> =
        sections.iter().map(|s| s.name.to_lowercase()).collect();
    let mut rate_limit_mw_names: HashSet<String> = HashSet::new();

    for sec in &sections {
        if let Some(rl_cap) = rl_sec_re.captures(&sec.name) {
            rate_limit_mw_names.insert(rl_cap[1].to_lowercase());
        }
    }

    let mut router_sections: Vec<&TomlSection> = Vec::new();

    for sec in &sections {
        let sec_lower = sec.name.to_lowercase();

        // PRX009: [api] insecure = true
        if sec_lower == "api"
            && let Some(ins) = sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("insecure"))
                && ins.value_raw.eq_ignore_ascii_case("true") {
                    let s = line_index.byte_to_utf16(ins.val_start_byte);
                    let e = line_index.byte_to_utf16(ins.val_end_byte);
                    push_finding(
                        "PRX009",
                        s,
                        e,
                        "Traefik TOML sets [api] insecure = true, exposing the unauthenticated dashboard publicly."
                            .to_string(),
                        Some(QuickFixEdit {
                            title: "Set insecure = false".to_string(),
                            start_offset: s,
                            end_offset: e,
                            replacement: "false".to_string(),
                        }),
                    );
                }

        // PRX010 & PRX011: [providers.docker]
        if sec_lower == "providers.docker" {
            match sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("exposedbydefault"))
            {
                Some(exp) if exp.value_raw.eq_ignore_ascii_case("true") => {
                    let s = line_index.byte_to_utf16(exp.val_start_byte);
                    let e = line_index.byte_to_utf16(exp.val_end_byte);
                    push_finding(
                        "PRX010",
                        s,
                        e,
                        "Traefik [providers.docker] sets exposedByDefault = true, auto-exposing all containers."
                            .to_string(),
                        Some(QuickFixEdit {
                            title: "Set exposedByDefault = false".to_string(),
                            start_offset: s,
                            end_offset: e,
                            replacement: "false".to_string(),
                        }),
                    );
                }
                None => {
                    let hs = line_index.byte_to_utf16(sec.header_start_byte);
                    let he = line_index.byte_to_utf16(sec.header_end_byte);
                    push_finding(
                        "PRX010",
                        hs,
                        he,
                        "Traefik [providers.docker] omits exposedByDefault = false (defaults to true)."
                            .to_string(),
                        Some(QuickFixEdit {
                            title: "Add exposedByDefault = false".to_string(),
                            start_offset: he,
                            end_offset: he,
                            replacement: "\n  exposedByDefault = false".to_string(),
                        }),
                    );
                }
                _ => {}
            }

            if let Some(ep) = sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("endpoint"))
            {
                let ep_val = strip_outer_quotes(&ep.value_raw);
                if raw_unix_sock_re().is_match(ep_val) || exposed_tcp_2375_re().is_match(ep_val) {
                    let s = line_index.byte_to_utf16(ep.val_start_byte);
                    let e = line_index.byte_to_utf16(ep.val_end_byte);
                    push_finding(
                        "PRX011",
                        s,
                        e,
                        format!(
                            "Traefik Docker provider connects directly to '{ep_val}' instead of a read-only socket proxy."
                        ),
                        None,
                    );
                }
            }
        }

        // PRX012: [serversTransport] or [http.serversTransports.*] insecureSkipVerify = true
        if (sec_lower == "serverstransport" || dyn_st_sec_re.is_match(&sec_lower))
            && let Some(skip) = sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("insecureskipverify"))
                && skip.value_raw.eq_ignore_ascii_case("true") {
                    let s = line_index.byte_to_utf16(skip.val_start_byte);
                    let e = line_index.byte_to_utf16(skip.val_end_byte);
                    push_finding(
                        "PRX012",
                        s,
                        e,
                        "Traefik disables upstream TLS verification (insecureSkipVerify = true)."
                            .to_string(),
                        Some(QuickFixEdit {
                            title: "Set insecureSkipVerify = false".to_string(),
                            start_offset: s,
                            end_offset: e,
                            replacement: "false".to_string(),
                        }),
                    );
                }

        // PRX013: [entryPoints.<name>] address = ":80" without redirections
        if let Some(ep_cap) = ep_sec_re.captures(&sec.name) {
            let ep_name = &ep_cap[1];
            if let Some(addr) = sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("address"))
                && is_port_80_address(&addr.value_raw) {
                    let expected_redir_sec = format!(
                        "entrypoints.{}.http.redirections.entrypoint",
                        ep_name.to_lowercase()
                    );
                    let has_redir = section_names_lower.contains(&expected_redir_sec)
                        || sec.entries.iter().any(|e| redir_key_re.is_match(&e.key));
                    if !has_redir {
                        let s = line_index.byte_to_utf16(addr.val_start_byte);
                        let e = line_index.byte_to_utf16(addr.val_end_byte);
                        push_finding(
                            "PRX013",
                            s,
                            e,
                            format!(
                                "Traefik HTTP entrypoint '{ep_name}' listens on {} without HTTPS redirection.",
                                addr.value_raw
                            ),
                            None,
                        );
                    }
                }
        }

        // PRX014: [tls.options.<name>] minVersion
        if tls_opt_sec_re.is_match(&sec_lower)
            && let Some(mv) = sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("minversion"))
            {
                let cleaned = strip_outer_quotes(&mv.value_raw);
                if weak_tls_version_re().is_match(cleaned) {
                    let s = line_index.byte_to_utf16(mv.val_start_byte);
                    let e = line_index.byte_to_utf16(mv.val_end_byte);
                    push_finding(
                        "PRX014",
                        s,
                        e,
                        format!(
                            "Traefik TLS option '{}' sets weak minVersion '{cleaned}' (< VersionTLS12).",
                            sec.name
                        ),
                        Some(QuickFixEdit {
                            title: "Upgrade minVersion to VersionTLS12".to_string(),
                            start_offset: s,
                            end_offset: e,
                            replacement: "\"VersionTLS12\"".to_string(),
                        }),
                    );
                }
            }

        // PRX015: [http.middlewares.<name>.basicAuth] users = [...]
        if let Some(ba_cap) = ba_sec_re.captures(&sec.name)
            && let Some(users_entry) = sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("users"))
            {
                let parsed_users = parse_toml_string_list(&users_entry.value_raw);
                for u in parsed_users {
                    if !is_strong_basic_auth_entry(&u.value) {
                        let s = line_index
                            .byte_to_utf16(users_entry.val_start_byte + u.rel_start_byte);
                        let e =
                            line_index.byte_to_utf16(users_entry.val_start_byte + u.rel_end_byte);
                        push_finding(
                            "PRX015",
                            s,
                            e,
                            format!(
                                "Traefik basicAuth middleware '{}' uses a plaintext or weak password hash.",
                                &ba_cap[1]
                            ),
                            None,
                        );
                    }
                }
            }

        // Collect [http.routers.<name>] for PRX016
        if router_sec_re.is_match(&sec_lower) {
            router_sections.push(sec);
        }
    }

    // PRX016 on TOML routers
    if !router_sections.is_empty() {
        let mut reported = false;
        for r_sec in &router_sections {
            let r_name = r_sec.name.split('.').nth(2).unwrap_or(&r_sec.name);
            let rule_entry = r_sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("rule"));
            let svc_entry = r_sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("service"));
            let mw_entry = r_sec
                .entries
                .iter()
                .find(|e| e.key.eq_ignore_ascii_case("middlewares"));
            let attached: Vec<String> = match mw_entry {
                Some(mw) => parse_toml_string_list(&mw.value_raw)
                    .into_iter()
                    .map(|x| strip_provider_suffix(&x.value))
                    .collect(),
                None => Vec::new(),
            };
            let has_rate_limit = attached
                .iter()
                .any(|m| rate_limit_mw_names.contains(m) || rate_limit_name_re().is_match(m));
            let is_sensitive = sensitive_router_re().is_match(r_name)
                || sensitive_router_re().is_match(rule_entry.map(|e| e.value_raw.as_str()).unwrap_or(""))
                || sensitive_router_re().is_match(svc_entry.map(|e| e.value_raw.as_str()).unwrap_or(""));
            if is_sensitive && !has_rate_limit {
                reported = true;
                let s = line_index.byte_to_utf16(r_sec.header_start_byte);
                let e = line_index.byte_to_utf16(r_sec.header_end_byte);
                push_finding(
                    "PRX016",
                    s,
                    e,
                    format!(
                        "Traefik sensitive router '{r_name}' has no rateLimit middleware attached."
                    ),
                    None,
                );
            }
        }
        if !reported && rate_limit_mw_names.is_empty() {
            let first = router_sections[0];
            let s = line_index.byte_to_utf16(first.header_start_byte);
            let e = line_index.byte_to_utf16(first.header_end_byte);
            push_finding(
                "PRX016",
                s,
                e,
                "Traefik defines HTTP routers without any rateLimit middleware configured."
                    .to_string(),
                None,
            );
        }
    }

    audit_traefik_flags_and_mounts(
        file_path,
        content,
        &line_index,
        &mut findings,
        &mut seen_rule_lines,
    );
    findings
}

// ============================================================================
// NGINX.CONF AUDITOR (reuses PRX001, PRX003-PRX008, PRX014, PRX016)
// ============================================================================

struct NginxServerBlock<'a> {
    header_start_byte: usize,
    header_end_byte: usize,
    #[allow(dead_code)]
    body_start_byte: usize,
    #[allow(dead_code)]
    body_end_byte: usize,
    body_text: &'a str,
}

struct PendingNginxBlock {
    header_start_byte: usize,
    header_end_byte: usize,
    body_start_byte: usize,
}

fn parse_nginx_server_blocks<'a>(
    content: &'a str,
    lines: &[LineSpan<'a>],
) -> Vec<NginxServerBlock<'a>> {
    static SERVER_OPEN_RE: OnceLock<Regex> = OnceLock::new();
    let server_open_re = SERVER_OPEN_RE.get_or_init(|| Regex::new(r"\bserver\s*\{").unwrap());

    let mut blocks: Vec<NginxServerBlock<'a>> = Vec::new();
    let mut in_server = false;
    let mut depth = 0usize;
    let mut current: Option<PendingNginxBlock> = None;

    for ln in lines {
        let code = ln.code;
        if code.trim().is_empty() {
            continue;
        }

        if !in_server {
            if let Some(m) = server_open_re.find(code) {
                let header_start_byte = ln.byte_start + m.start();
                let brace_byte = ln.byte_start + m.end() - 1;
                in_server = true;
                depth = 1;
                current = Some(PendingNginxBlock {
                    header_start_byte,
                    header_end_byte: brace_byte + 1,
                    body_start_byte: brace_byte + 1,
                });
                // Scan remainder of line for nested/closing braces
                for (rel_i, ch) in code[m.end()..].char_indices() {
                    if ch == '{' {
                        depth += 1;
                    } else if ch == '}' {
                        depth -= 1;
                        if depth == 0 {
                            if let Some(curr) = current.take() {
                                let body_end_byte = ln.byte_start + m.end() + rel_i;
                                blocks.push(NginxServerBlock {
                                    header_start_byte: curr.header_start_byte,
                                    header_end_byte: curr.header_end_byte,
                                    body_start_byte: curr.body_start_byte,
                                    body_end_byte,
                                    body_text: &content[curr.body_start_byte..body_end_byte],
                                });
                            }
                            in_server = false;
                            break;
                        }
                    }
                }
                continue;
            }
        } else {
            for (rel_i, ch) in code.char_indices() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(curr) = current.take() {
                            let body_end_byte = ln.byte_start + rel_i;
                            blocks.push(NginxServerBlock {
                                header_start_byte: curr.header_start_byte,
                                header_end_byte: curr.header_end_byte,
                                body_start_byte: curr.body_start_byte,
                                body_end_byte,
                                body_text: &content[curr.body_start_byte..body_end_byte],
                            });
                        }
                        in_server = false;
                        break;
                    }
                }
            }
        }
    }

    blocks
}

pub fn looks_like_nginx_conf(content: &str) -> bool {
    static BLOCK_RE: OnceLock<Regex> = OnceLock::new();
    static DIR_RE: OnceLock<Regex> = OnceLock::new();
    static SEMI_RE: OnceLock<Regex> = OnceLock::new();

    let has_server_or_location = BLOCK_RE
        .get_or_init(|| Regex::new(r"\b(?:server|location|upstream|http)\s*(?:[^{;\n]+)?\{").unwrap())
        .is_match(content);
    let has_nginx_directive = DIR_RE
        .get_or_init(|| {
            Regex::new(r"(?i)\b(?:proxy_pass|server_name|ssl_protocols|autoindex|server_tokens|proxy_ssl_verify|stub_status|limit_req_zone|limit_req|add_header|listen\s+(?:0\.0\.0\.0:|127\.0\.0\.1:|\[::\]:)?\d+)").unwrap()
        })
        .is_match(content);
    let has_semicolons = SEMI_RE
        .get_or_init(|| Regex::new(r"(?m);\s*(?:#.*)?$").unwrap())
        .is_match(content);
    has_nginx_directive && (has_server_or_location || has_semicolons)
}

fn audit_nginx_conf(file_path: &str, content: &str) -> Vec<Finding> {
    static BIND_ALL_RE: OnceLock<Regex> = OnceLock::new();
    static SSL_VERIFY_OFF_RE: OnceLock<Regex> = OnceLock::new();
    static AUTOINDEX_ON_RE: OnceLock<Regex> = OnceLock::new();
    static TOKENS_ON_RE: OnceLock<Regex> = OnceLock::new();
    static TOKENS_OFF_RE: OnceLock<Regex> = OnceLock::new();
    static DEBUG_LOG_RE: OnceLock<Regex> = OnceLock::new();
    static SSL_PROTO_RE: OnceLock<Regex> = OnceLock::new();
    static WEAK_NGINX_PROTO_RE: OnceLock<FancyRegex> = OnceLock::new();
    static LIMIT_REQ_RE: OnceLock<Regex> = OnceLock::new();
    static LISTEN_80_RE: OnceLock<FancyRegex> = OnceLock::new();
    static LISTEN_TLS_RE: OnceLock<Regex> = OnceLock::new();
    static HTTPS_REDIR_RE: OnceLock<Regex> = OnceLock::new();
    static PROXY_PASS_RE: OnceLock<Regex> = OnceLock::new();
    static STUB_STATUS_RE: OnceLock<Regex> = OnceLock::new();
    static ADMIN_LOC_RE: OnceLock<Regex> = OnceLock::new();
    static ALLOW_LOOPBACK_RE: OnceLock<Regex> = OnceLock::new();
    static DENY_ALL_RE: OnceLock<Regex> = OnceLock::new();
    static HSTS_RE: OnceLock<Regex> = OnceLock::new();
    static NOSNIFF_RE: OnceLock<Regex> = OnceLock::new();
    static FRAME_OPTS_RE: OnceLock<Regex> = OnceLock::new();
    static SSL_PROTO_PRESENT_RE: OnceLock<Regex> = OnceLock::new();

    let bind_all_re = BIND_ALL_RE.get_or_init(|| {
        Regex::new(r"\blisten\s+(0\.0\.0\.0:(?:8080|8081|8443|9000|9090|2019|5678|3000))\b").unwrap()
    });
    let ssl_verify_off_re =
        SSL_VERIFY_OFF_RE.get_or_init(|| Regex::new(r"(?i)\bproxy_ssl_verify\s+off\s*;").unwrap());
    let autoindex_on_re =
        AUTOINDEX_ON_RE.get_or_init(|| Regex::new(r"(?i)\bautoindex\s+on\s*;").unwrap());
    let tokens_on_re =
        TOKENS_ON_RE.get_or_init(|| Regex::new(r"(?i)\bserver_tokens\s+on\s*;").unwrap());
    let tokens_off_re =
        TOKENS_OFF_RE.get_or_init(|| Regex::new(r"(?i)\bserver_tokens\s+off\s*;").unwrap());
    let debug_log_re =
        DEBUG_LOG_RE.get_or_init(|| Regex::new(r"(?i)\berror_log\s+\S+\s+debug\s*;").unwrap());
    let ssl_proto_re =
        SSL_PROTO_RE.get_or_init(|| Regex::new(r"(?i)\bssl_protocols\s+([^;]+);").unwrap());
    let weak_nginx_proto_re = WEAK_NGINX_PROTO_RE.get_or_init(|| {
        FancyRegex::new(r"(?i)\b(?:SSLv2|SSLv3|TLSv1(?!\.[23])|TLSv1\.0|TLSv1\.1)\b").unwrap()
    });
    let limit_req_re = LIMIT_REQ_RE.get_or_init(|| Regex::new(r"(?i)\blimit_req\s+").unwrap());
    let listen_80_re = LISTEN_80_RE.get_or_init(|| {
        FancyRegex::new(r"(?i)\blisten\s+(?:0\.0\.0\.0:|\[::\]:)?80\b(?![0-9])").unwrap()
    });
    let listen_tls_re =
        LISTEN_TLS_RE.get_or_init(|| Regex::new(r"(?i)\blisten\s+[^;]*\b(?:443|ssl)\b").unwrap());
    let https_redir_re =
        HTTPS_REDIR_RE.get_or_init(|| Regex::new(r"(?i)\breturn\s+30[18]\s+https://").unwrap());
    let proxy_pass_re = PROXY_PASS_RE.get_or_init(|| Regex::new(r"(?i)\bproxy_pass\b").unwrap());
    let stub_status_re =
        STUB_STATUS_RE.get_or_init(|| Regex::new(r"(?i)\bstub_status\s+on\s*;").unwrap());
    let admin_loc_re = ADMIN_LOC_RE.get_or_init(|| {
        Regex::new(r"(?i)location\s+[^\n{]*/(?:admin|metrics|status|internal)\b").unwrap()
    });
    let allow_loopback_re = ALLOW_LOOPBACK_RE
        .get_or_init(|| Regex::new(r"(?i)\ballow\s+(?:127\.0\.0\.1|::1)\s*;").unwrap());
    let deny_all_re = DENY_ALL_RE.get_or_init(|| Regex::new(r"(?i)\bdeny\s+all\s*;").unwrap());
    let hsts_re =
        HSTS_RE.get_or_init(|| Regex::new(r"(?i)\bStrict-Transport-Security\b").unwrap());
    let nosniff_re =
        NOSNIFF_RE.get_or_init(|| Regex::new(r"(?i)\bX-Content-Type-Options\b").unwrap());
    let frame_opts_re =
        FRAME_OPTS_RE.get_or_init(|| Regex::new(r"(?i)\bX-Frame-Options\b").unwrap());
    let ssl_proto_present_re =
        SSL_PROTO_PRESENT_RE.get_or_init(|| Regex::new(r"(?i)\bssl_protocols\b").unwrap());

    let mut findings: Vec<Finding> = Vec::new();
    let line_index = LineIndex::new(content);
    let lines = split_line_spans(content);
    let server_blocks = parse_nginx_server_blocks(content, &lines);

    // Line-level checks across whole file
    for ln in &lines {
        let code = ln.code;
        if code.trim().is_empty() {
            continue;
        }

        // PRX001: Exposed 0.0.0.0 admin/status/internal port
        if let Some(cap) = bind_all_re.captures(code) {
            let full = cap.get(0).unwrap();
            let s = line_index.byte_to_utf16(ln.byte_start + full.start());
            let e = line_index.byte_to_utf16(ln.byte_start + full.end());
            findings.push(make_finding(FindingParams {
                rule_id: "PRX001",
                file_path,
                line_index: &line_index,
                start_offset: s,
                end_offset: e,
                message: Some(format!(
                    "Nginx admin/internal listener '{}' is bound to 0.0.0.0. Restrict to 127.0.0.1.",
                    &cap[1]
                )),
                quick_fix: None,
            }));
        }

        // PRX004: Upstream TLS verification disabled
        if let Some(m) = ssl_verify_off_re.find(code) {
            let s = line_index.byte_to_utf16(ln.byte_start + m.start());
            let e = line_index.byte_to_utf16(ln.byte_start + m.end());
            findings.push(make_finding(FindingParams {
                rule_id: "PRX004",
                file_path,
                line_index: &line_index,
                start_offset: s,
                end_offset: e,
                message: Some(
                    "Nginx disables upstream TLS certificate verification (proxy_ssl_verify off;)."
                        .to_string(),
                ),
                quick_fix: Some(QuickFixEdit {
                    title: "Enable proxy_ssl_verify on;".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "proxy_ssl_verify on;".to_string(),
                }),
            }));
        }

        // PRX007: Directory listing enabled
        if let Some(m) = autoindex_on_re.find(code) {
            let s = line_index.byte_to_utf16(ln.byte_start + m.start());
            let e = line_index.byte_to_utf16(ln.byte_start + m.end());
            findings.push(make_finding(FindingParams {
                rule_id: "PRX007",
                file_path,
                line_index: &line_index,
                start_offset: s,
                end_offset: e,
                message: Some(
                    "Nginx directory browsing is enabled (autoindex on;), exposing server files."
                        .to_string(),
                ),
                quick_fix: Some(QuickFixEdit {
                    title: "Disable directory browsing (autoindex off;)".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "autoindex off;".to_string(),
                }),
            }));
        }

        // PRX008: server_tokens on or debug error_log
        if let Some(m) = tokens_on_re.find(code) {
            let s = line_index.byte_to_utf16(ln.byte_start + m.start());
            let e = line_index.byte_to_utf16(ln.byte_start + m.end());
            findings.push(make_finding(FindingParams {
                rule_id: "PRX008",
                file_path,
                line_index: &line_index,
                start_offset: s,
                end_offset: e,
                message: Some(
                    "Nginx exposes exact version banner via server_tokens on;. Set server_tokens off;."
                        .to_string(),
                ),
                quick_fix: Some(QuickFixEdit {
                    title: "Set server_tokens off;".to_string(),
                    start_offset: s,
                    end_offset: e,
                    replacement: "server_tokens off;".to_string(),
                }),
            }));
        }

        if let Some(m) = debug_log_re.find(code) {
            let s = line_index.byte_to_utf16(ln.byte_start + m.start());
            let e = line_index.byte_to_utf16(ln.byte_start + m.end());
            findings.push(make_finding(FindingParams {
                rule_id: "PRX008",
                file_path,
                line_index: &line_index,
                start_offset: s,
                end_offset: e,
                message: Some(
                    "Nginx debug logging is enabled in production (error_log ... debug;)."
                        .to_string(),
                ),
                quick_fix: None,
            }));
        }

        // PRX014: Weak SSL/TLS protocol versions
        if let Some(cap) = ssl_proto_re.captures(code) {
            let protos = &cap[1];
            if weak_nginx_proto_re.is_match(protos).unwrap_or(false) {
                let full = cap.get(0).unwrap();
                let s = line_index.byte_to_utf16(ln.byte_start + full.start());
                let e = line_index.byte_to_utf16(ln.byte_start + full.end());
                findings.push(make_finding(FindingParams {
                    rule_id: "PRX014",
                    file_path,
                    line_index: &line_index,
                    start_offset: s,
                    end_offset: e,
                    message: Some(format!(
                        "Nginx allows deprecated TLS/SSL protocols ({}). Restrict to TLSv1.2 TLSv1.3.",
                        protos.trim()
                    )),
                    quick_fix: Some(QuickFixEdit {
                        title: "Enforce ssl_protocols TLSv1.2 TLSv1.3;".to_string(),
                        start_offset: s,
                        end_offset: e,
                        replacement: "ssl_protocols TLSv1.2 TLSv1.3;".to_string(),
                    }),
                }));
            }
        }
    }

    // Server-block level checks
    let has_global_tokens_off = tokens_off_re.is_match(content);
    let has_global_tokens_on = tokens_on_re.is_match(content);
    let has_global_limit_req = limit_req_re.is_match(content);

    for blk in &server_blocks {
        let body = blk.body_text;
        let listens_port_80 = listen_80_re.is_match(body).unwrap_or(false);
        let listens_tls = listen_tls_re.is_match(body);
        let has_https_redirect = https_redir_re.is_match(body);
        let has_proxy_pass = proxy_pass_re.is_match(body);

        // Pure HTTP->HTTPS redirect block is clean on its own
        let is_redirect_only_block =
            listens_port_80 && !listens_tls && has_https_redirect && !has_proxy_pass;

        let hs = line_index.byte_to_utf16(blk.header_start_byte);
        let he = line_index.byte_to_utf16(blk.header_end_byte);

        // PRX003: Cleartext HTTP port 80 serving traffic without HTTPS redirect
        if listens_port_80 && !has_https_redirect {
            findings.push(make_finding(FindingParams {
                rule_id: "PRX003",
                file_path,
                line_index: &line_index,
                start_offset: hs,
                end_offset: he,
                message: Some(
                    "Nginx server block listens on cleartext port 80 without redirecting to HTTPS (return 301 https://...)."
                        .to_string(),
                ),
                quick_fix: None,
            }));
        }

        // PRX001: Exposed stub_status or /admin location without allow 127.0.0.1 + deny all
        if stub_status_re.is_match(body) || admin_loc_re.is_match(body) {
            let has_loopback_allow = allow_loopback_re.is_match(body);
            let has_deny_all = deny_all_re.is_match(body);
            if !has_loopback_allow || !has_deny_all {
                findings.push(make_finding(FindingParams {
                    rule_id: "PRX001",
                    file_path,
                    line_index: &line_index,
                    start_offset: hs,
                    end_offset: he,
                    message: Some(
                        "Nginx exposes an admin/status endpoint without 'allow 127.0.0.1; deny all;' access controls."
                            .to_string(),
                    ),
                    quick_fix: None,
                }));
            }
        }

        if is_redirect_only_block {
            continue;
        }

        // PRX005: Missing HSTS header
        if !hsts_re.is_match(body) && !hsts_re.is_match(content) {
            findings.push(make_finding(FindingParams {
                rule_id: "PRX005",
                file_path,
                line_index: &line_index,
                start_offset: hs,
                end_offset: he,
                message: Some(
                    "Nginx server block is missing the Strict-Transport-Security (HSTS) response header."
                        .to_string(),
                ),
                quick_fix: None,
            }));
        }

        // PRX006: Missing X-Content-Type-Options or X-Frame-Options
        let has_no_sniff = nosniff_re.is_match(body) || nosniff_re.is_match(content);
        let has_frame_opts = frame_opts_re.is_match(body) || frame_opts_re.is_match(content);
        if !has_no_sniff || !has_frame_opts {
            findings.push(make_finding(FindingParams {
                rule_id: "PRX006",
                file_path,
                line_index: &line_index,
                start_offset: hs,
                end_offset: he,
                message: Some(
                    "Nginx server block is missing X-Content-Type-Options ('nosniff') and/or X-Frame-Options ('DENY') headers."
                        .to_string(),
                ),
                quick_fix: None,
            }));
        }

        // PRX008: Missing server_tokens off (if not already flagged via server_tokens on)
        if !has_global_tokens_off && !has_global_tokens_on {
            findings.push(make_finding(FindingParams {
                rule_id: "PRX008",
                file_path,
                line_index: &line_index,
                start_offset: hs,
                end_offset: he,
                message: Some(
                    "Nginx does not disable version disclosure (add 'server_tokens off;')."
                        .to_string(),
                ),
                quick_fix: None,
            }));
        }

        // PRX014: TLS block missing explicit ssl_protocols
        if listens_tls
            && !ssl_proto_present_re.is_match(body)
            && !ssl_proto_present_re.is_match(content)
        {
            findings.push(make_finding(FindingParams {
                rule_id: "PRX014",
                file_path,
                line_index: &line_index,
                start_offset: hs,
                end_offset: he,
                message: Some(
                    "Nginx HTTPS server block does not explicitly restrict ssl_protocols to TLSv1.2 TLSv1.3."
                        .to_string(),
                ),
                quick_fix: None,
            }));
        }

        // PRX016: Reverse proxy without limit_req rate limiting
        if has_proxy_pass && !limit_req_re.is_match(body) && !has_global_limit_req {
            findings.push(make_finding(FindingParams {
                rule_id: "PRX016",
                file_path,
                line_index: &line_index,
                start_offset: hs,
                end_offset: he,
                message: Some(
                    "Nginx reverse proxy server block does not configure rate limiting (limit_req)."
                        .to_string(),
                ),
                quick_fix: None,
            }));
        }
    }

    findings
}

// ============================================================================
// PUBLIC DISPATCHER
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyFlavor {
    Caddy,
    TraefikYaml,
    TraefikToml,
    Nginx,
}

pub fn detect_proxy_flavor(file_path: &str, content: &str) -> ProxyFlavor {
    static CADDY_PATH_RE: OnceLock<Regex> = OnceLock::new();
    static NGINX_PATH_RE: OnceLock<Regex> = OnceLock::new();
    static TOML_PATH_RE: OnceLock<Regex> = OnceLock::new();
    static YAML_PATH_RE: OnceLock<Regex> = OnceLock::new();
    static TOML_CONTENT_RE: OnceLock<Regex> = OnceLock::new();
    static YAML_CONTENT1_RE: OnceLock<Regex> = OnceLock::new();
    static YAML_CONTENT2_RE: OnceLock<Regex> = OnceLock::new();
    static YAML_CONTENT3_RE: OnceLock<Regex> = OnceLock::new();
    static TRAEFIK_FLAGS_RE: OnceLock<Regex> = OnceLock::new();

    let lower = file_path.to_lowercase();
    if CADDY_PATH_RE
        .get_or_init(|| Regex::new(r"(?i)caddyfile|\.caddy(?:file)?$").unwrap())
        .is_match(&lower)
    {
        return ProxyFlavor::Caddy;
    }
    if NGINX_PATH_RE
        .get_or_init(|| Regex::new(r"(?i)nginx|default\.conf$|\.nginx\.conf$").unwrap())
        .is_match(&lower)
    {
        return ProxyFlavor::Nginx;
    }
    if TOML_PATH_RE
        .get_or_init(|| Regex::new(r"(?i)\.toml$").unwrap())
        .is_match(&lower)
    {
        return ProxyFlavor::TraefikToml;
    }
    if YAML_PATH_RE
        .get_or_init(|| Regex::new(r"(?i)\.ya?ml$").unwrap())
        .is_match(&lower)
    {
        return ProxyFlavor::TraefikYaml;
    }

    // Content heuristics
    if TOML_CONTENT_RE
        .get_or_init(|| {
            Regex::new(r"(?im)^\s*\[(?:api|entryPoints|providers|serversTransport|tls|http)(?:\.[^\]]+)?\]").unwrap()
        })
        .is_match(content)
    {
        return ProxyFlavor::TraefikToml;
    }
    if YAML_CONTENT1_RE
        .get_or_init(|| Regex::new(r"(?im)^\s*(?:entryPoints|providers|serversTransport)\s*:").unwrap())
        .is_match(content)
        || (YAML_CONTENT2_RE
            .get_or_init(|| Regex::new(r"(?im)^\s*(?:api|http|tls)\s*:").unwrap())
            .is_match(content)
            && YAML_CONTENT3_RE
                .get_or_init(|| {
                    Regex::new(r"(?i)\b(?:exposedByDefault|insecureSkipVerify|redirections|minVersion|basicAuth|rateLimit|routers|middlewares|insecure)\b").unwrap()
                })
                .is_match(content))
        || TRAEFIK_FLAGS_RE
            .get_or_init(|| {
                Regex::new(r"(?i)--(?:api\.insecure|providers\.docker\.|serversTransport\.|entrypoints\.)").unwrap()
            })
            .is_match(content)
    {
        return ProxyFlavor::TraefikYaml;
    }
    if looks_like_nginx_conf(content) {
        return ProxyFlavor::Nginx;
    }
    ProxyFlavor::Caddy
}

pub fn audit_proxy_config(file_path: &str, content: &str) -> Vec<Finding> {
    match detect_proxy_flavor(file_path, content) {
        ProxyFlavor::Caddy => audit_caddyfile(file_path, content),
        ProxyFlavor::Nginx => audit_nginx_conf(file_path, content),
        ProxyFlavor::TraefikToml => audit_traefik_toml(file_path, content),
        ProxyFlavor::TraefikYaml => audit_traefik_yaml(file_path, content),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_quick_fix(content: &str, f: &Finding) -> String {
        let qf = f.quick_fix.as_ref().expect("expected quick_fix");
        let li = LineIndex::new(content);
        let s = li.utf16_to_byte(qf.start_offset);
        let e = li.utf16_to_byte(qf.end_offset);
        format!("{}{}{}", &content[..s], qf.replacement, &content[e..])
    }

    #[test]
    fn caddyfile_all_rules_and_env_placeholders() {
        let content = r#"{
	admin 0.0.0.0:2019
	auto_https off
	debug
}

(sec_headers) {
	header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
	header X-Content-Type-Options "nosniff"
	header X-Frame-Options "DENY"
}

{$DOMAIN_PRIMARY} {
	import sec_headers
	redir /old https://{host}{uri}
	reverse_proxy backend:8080
}

http://public.example.com {
	reverse_proxy https://internal:8443 {
		transport http {
			tls_insecure_skip_verify
		}
	}
	file_server browse
	log {
		level DEBUG
		log_credentials
	}
}
"#;
        let findings = audit_proxy_config("Caddyfile", content);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"PRX001"), "missing PRX001: {ids:?}");
        assert!(ids.contains(&"PRX002"), "missing PRX002: {ids:?}");
        assert!(ids.contains(&"PRX003"), "missing PRX003: {ids:?}");
        assert!(ids.contains(&"PRX004"), "missing PRX004: {ids:?}");
        assert!(ids.contains(&"PRX005"), "missing PRX005: {ids:?}");
        assert!(ids.contains(&"PRX006"), "missing PRX006: {ids:?}");
        assert!(ids.contains(&"PRX007"), "missing PRX007: {ids:?}");
        assert_eq!(
            ids.iter().filter(|&&id| id == "PRX008").count(),
            3,
            "expected 3 PRX008 findings (debug, level DEBUG, log_credentials)"
        );

        // {$DOMAIN_PRIMARY} imported sec_headers and should NOT trigger PRX005 or PRX006!
        assert!(
            !findings
                .iter()
                .any(|f| f.message.contains("{$DOMAIN_PRIMARY}")),
            "placeholder site block should not be broken or flagged: {findings:#?}"
        );

        // Verify quick fixes apply cleanly
        let prx001 = findings.iter().find(|f| f.rule_id == "PRX001").unwrap();
        assert!(apply_quick_fix(content, prx001).contains("admin localhost:2019"));
        let prx003 = findings.iter().find(|f| f.rule_id == "PRX003").unwrap();
        assert!(apply_quick_fix(content, prx003).contains("https://public.example.com"));
        let prx007 = findings.iter().find(|f| f.rule_id == "PRX007").unwrap();
        assert!(apply_quick_fix(content, prx007).contains("\tfile_server\n"));
    }

    #[test]
    fn caddyfile_clean_redirect_and_loopback() {
        let content = r#"{
	admin localhost:2019
}

http://example.com {
	redir https://{host}{uri} permanent
}

http://localhost:8080 {
	reverse_proxy 127.0.0.1:3000
}

example.com {
	header Strict-Transport-Security "max-age=31536000"
	header X-Content-Type-Options "nosniff"
	header Content-Security-Policy "frame-ancestors 'none'"
	reverse_proxy app:8080
}
"#;
        let findings = audit_proxy_config("Caddyfile", content);
        assert!(findings.is_empty(), "expected clean Caddyfile, got: {findings:#?}");
    }

    #[test]
    fn traefik_yaml_all_rules_and_unicode_offsets() {
        let content = r#"# 🔒 Sécurité Traefik — café
api:
  insecure: true

providers:
  docker:
    endpoint: "unix:///var/run/docker.sock"

serversTransport:
  insecureSkipVerify: true

entryPoints:
  web:
    address: ":80"

tls:
  options:
    default:
      minVersion: "VersionTLS10"

http:
  middlewares:
    auth-mw:
      basicAuth:
        users:
          - "admin:plaintextpass"
          - "good:$2y$10$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMN"
  routers:
    admin-panel:
      rule: "Host(`admin.example.com`)"
      service: admin-svc
"#;
        let findings = audit_proxy_config("traefik.yml", content);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        for expected in [
            "PRX009", "PRX010", "PRX011", "PRX012", "PRX013", "PRX014", "PRX015", "PRX016",
        ] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }
        // Only the weak user should trigger PRX015, not the bcrypt user
        assert_eq!(ids.iter().filter(|&&id| id == "PRX015").count(), 1);

        // Verify UTF-16 offset accuracy after emoji/accent comment on line 1
        let prx009 = findings.iter().find(|f| f.rule_id == "PRX009").unwrap();
        assert_eq!(prx009.line, 3);
        let fixed_009 = apply_quick_fix(content, prx009);
        assert!(fixed_009.contains("  insecure: false\n"), "got: {fixed_009}");

        let prx014 = findings.iter().find(|f| f.rule_id == "PRX014").unwrap();
        let fixed_014 = apply_quick_fix(content, prx014);
        assert!(
            fixed_014.contains(r#"minVersion: "VersionTLS12""#),
            "PRX014 quickfix should preserve double quotes, got: {fixed_014}"
        );

        let prx010 = findings.iter().find(|f| f.rule_id == "PRX010").unwrap();
        let fixed_010 = apply_quick_fix(content, prx010);
        assert!(
            fixed_010.contains("  docker:\n    exposedByDefault: false\n"),
            "PRX010 quickfix indent mismatch: {fixed_010}"
        );

        let prx013 = findings.iter().find(|f| f.rule_id == "PRX013").unwrap();
        let fixed_013 = apply_quick_fix(content, prx013);
        assert!(
            fixed_013.contains("    address: \":80\"\n    http:\n      redirections:"),
            "PRX013 quickfix indent mismatch: {fixed_013}"
        );
    }

    #[test]
    fn yaml_boolean_spelling_and_first_duplicate_keep_source_offsets() {
        for token in ["True", "TRUE", "true", "!!bool 'True'"] {
            let input = format!("# 🔒 été\r\napi:\r\n  insecure: {token} # web\r\n");
            let found = audit_proxy_config("traefik.yaml", &input);
            assert_eq!(found.len(), 1, "{token}");
            assert_eq!(found[0].rule_id, "PRX009");
            assert_eq!(
                apply_quick_fix(&input, &found[0]),
                input.replace(token.trim_start_matches("!!bool "), "false")
            );
        }
        for token in ["'TRUE'", "!!str True", "tRue", "false"] {
            let input = format!("api: {{ insecure: {token} }}");
            assert!(
                audit_proxy_config("traefik.yaml", &input).is_empty(),
                "{token}"
            );
        }
        let input = "api:\n  insecure: true # first\n  insecure: false\n";
        let found = audit_proxy_config("traefik.yml", input);
        assert_eq!(found.len(), 1);
        assert_eq!(
            apply_quick_fix(input, &found[0]),
            input.replace("true", "false")
        );
        let reversed = "api: { insecure: false, insecure: true }";
        assert!(audit_proxy_config("traefik.yml", reversed).is_empty());
    }

    #[test]
    fn yaml_aliases_are_not_independent_scalar_or_mapping_findings() {
        let input = "# 🔒\napi: &opts { insecure: &flag true }\nserversTransport: { insecureSkipVerify: *flag }\n";
        let found = audit_proxy_config("traefik.yaml", input);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "PRX009");
        assert_eq!(found[0].snippet, "true");
        let alias = "defaults: &opts { insecure: true }\napi: *opts\n";
        assert!(audit_proxy_config("traefik.yaml", alias).is_empty());
    }

    #[test]
    fn yaml_block_scalar_span_includes_header_and_line_break() {
        let prefix = "# café 🔒\r\ntls:\r\n  options:\r\n    default:\r\n      minVersion: ";
        let scalar = ">- # old\r\n        TLSv1.0\r\n";
        let input = format!("{prefix}{scalar}\r\nnext: 1");
        let found = audit_proxy_config("traefik.yaml", &input);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "PRX014");
        assert_eq!(found[0].start_offset, prefix.encode_utf16().count());
        assert_eq!(
            found[0].end_offset,
            (prefix.to_owned() + scalar).encode_utf16().count()
        );
        let empty = "providers:\n  test: |\n  docker: {}\n";
        assert_eq!(
            audit_proxy_config("traefik.yaml", empty)[0].snippet,
            "docker"
        );
    }

    #[test]
    fn traefik_toml_all_rules_and_flags() {
        let content = r#"[api]
  insecure = true

[providers.docker]
  exposedByDefault = true
  endpoint = "tcp://127.0.0.1:2375"

[serversTransport]
  insecureSkipVerify = true

[entryPoints.web]
  address = ":80"

[tls.options.default]
  minVersion = "TLSv1.1"

[http.middlewares.myauth.basicAuth]
  users = ["admin:123456"]

[http.routers.api]
  rule = "Host(`api.example.com`)"
  service = "api-svc"
"#;
        let findings = audit_proxy_config("traefik.toml", content);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        for expected in [
            "PRX009", "PRX010", "PRX011", "PRX012", "PRX013", "PRX014", "PRX015", "PRX016",
        ] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }

        let prx009 = findings.iter().find(|f| f.rule_id == "PRX009").unwrap();
        assert!(apply_quick_fix(content, prx009).contains("insecure = false"));

        // CLI flags & socket mount without :ro
        let flags_content = r#"command:
  - "--api.insecure=true"
  - "--providers.docker.exposedbydefault=true"
  - "--serversTransport.insecureSkipVerify=true"
  - "--entrypoints.web.address=:80"
volumes:
  - "/var/run/docker.sock:/var/run/docker.sock"
  - "/var/run/docker.sock:/var/run/docker.sock:ro"
"#;
        let flag_findings = audit_proxy_config("traefik-flags.yml", flags_content);
        let flag_ids: Vec<&str> = flag_findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(flag_ids, vec!["PRX009", "PRX010", "PRX012", "PRX013", "PRX011"]);
        let sock_f = flag_findings.iter().find(|f| f.rule_id == "PRX011").unwrap();
        assert!(apply_quick_fix(flags_content, sock_f)
            .contains("\"/var/run/docker.sock:/var/run/docker.sock:ro\""));
    }

    #[test]
    fn nginx_conf_rules_and_clean_block() {
        let bad = r#"server {
    listen 80;
    listen 0.0.0.0:8080;
    server_tokens on;
    error_log /var/log/nginx/error.log debug;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    autoindex on;
    location /admin {
        stub_status on;
    }
    location / {
        proxy_pass http://app:3000;
        proxy_ssl_verify off;
    }
}
"#;
        let findings = audit_proxy_config("nginx.conf", bad);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        for expected in [
            "PRX001", "PRX003", "PRX004", "PRX005", "PRX006", "PRX007", "PRX008", "PRX014",
            "PRX016",
        ] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }
        let prx014 = findings.iter().find(|f| f.rule_id == "PRX014").unwrap();
        assert!(apply_quick_fix(bad, prx014).contains("ssl_protocols TLSv1.2 TLSv1.3;"));

        let clean = r#"server_tokens off;
server {
    listen 80;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    location /admin {
        allow 127.0.0.1;
        deny all;
        stub_status on;
    }
    location / {
        limit_req zone=one burst=10;
        proxy_pass http://app:3000;
    }
}
"#;
        let clean_findings = audit_proxy_config("nginx.conf", clean);
        assert!(
            clean_findings.is_empty(),
            "expected clean nginx.conf, got: {clean_findings:#?}"
        );
    }

    #[test]
    fn flavor_detection_matches_ts() {
        assert_eq!(detect_proxy_flavor("Caddyfile", ""), ProxyFlavor::Caddy);
        assert_eq!(detect_proxy_flavor("site.caddy", ""), ProxyFlavor::Caddy);
        assert_eq!(detect_proxy_flavor("default.conf", ""), ProxyFlavor::Nginx);
        assert_eq!(detect_proxy_flavor("traefik.toml", ""), ProxyFlavor::TraefikToml);
        assert_eq!(detect_proxy_flavor("traefik.yaml", ""), ProxyFlavor::TraefikYaml);
        assert_eq!(
            detect_proxy_flavor("unknown.txt", "server { listen 80; proxy_pass http://a; }"),
            ProxyFlavor::Nginx
        );
        assert_eq!(
            detect_proxy_flavor("unknown.txt", "[entryPoints.web]\naddress = \":80\""),
            ProxyFlavor::TraefikToml
        );
        assert_eq!(
            detect_proxy_flavor("unknown.txt", "entryPoints:\n  web:\n    address: :80"),
            ProxyFlavor::TraefikYaml
        );
    }

    #[test]
    fn edge_cases_caddy_traefik_nginx() {
        // Caddyfile: file_server block browse + safe unix/off admin + {$ENV} & {env.FOO}
        let caddy_block_fs = r#"{
	admin unix//run/caddy/admin.sock
}
{$SITE_HOST:example.com} {
	header Strict-Transport-Security "max-age=31536000"
	header X-Content-Type-Options "nosniff"
	header X-Frame-Options "DENY"
	header X-Env "{env.APP_ENV}"
	file_server {
		root /srv/public
		browse
	}
}
"#;
        let cf = audit_proxy_config("Caddyfile", caddy_block_fs);
        assert_eq!(cf.len(), 1, "expected only PRX007 block browse: {cf:#?}");
        assert_eq!(cf[0].rule_id, "PRX007");
        assert!(apply_quick_fix(caddy_block_fs, &cf[0]).contains("# browse disabled"));

        // Caddyfile: braceless single-site
        let caddy_braceless = "http://braceless.example.com\nreverse_proxy 127.0.0.1:3000\n";
        let cbf = audit_proxy_config("Caddyfile", caddy_braceless);
        let cbf_ids: Vec<&str> = cbf.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(cbf_ids, vec!["PRX003", "PRX005", "PRX006"]);
        assert!(cbf[1].quick_fix.is_none());

        // Traefik YAML: inline comments, single-quoted/unquoted minVersion, null docker, dynamic transport, fallback PRX016
        let yaml_edge = r#"api:
  insecure: true # exposed!
providers:
  docker:
tls:
  options:
    single:
      minVersion: 'VersionTLS11' # old
    plain:
      minVersion: TLSv1.0 # legacy
http:
  serversTransports:
    my-backend:
      insecureSkipVerify: true
  routers:
    blog:
      rule: "Host(`blog.example.com`)"
      service: blog-svc
"#;
        let yf = audit_proxy_config("traefik.yaml", yaml_edge);
        let yf_ids: Vec<&str> = yf.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            yf_ids,
            vec!["PRX009", "PRX010", "PRX014", "PRX014", "PRX012", "PRX016"]
        );
        // Check inline comments are preserved when applying quick fixes
        let y9 = apply_quick_fix(yaml_edge, &yf[0]);
        assert!(y9.contains("insecure: false # exposed!"), "got: {y9}");
        let y14_single = apply_quick_fix(yaml_edge, &yf[2]);
        assert!(
            y14_single.contains("minVersion: 'VersionTLS12' # old"),
            "got: {y14_single}"
        );
        let y14_plain = apply_quick_fix(yaml_edge, &yf[3]);
        assert!(
            y14_plain.contains("minVersion: VersionTLS12 # legacy"),
            "got: {y14_plain}"
        );
        // Fallback PRX016 message on non-sensitive router
        assert_eq!(
            yf[5].message,
            "Traefik defines HTTP routers without any rateLimit middleware configured."
        );

        // Traefik YAML: router protected by scalar middleware ref -> clean when rateLimit middleware exists
        let yaml_clean_rl = r#"http:
  middlewares:
    global-rate-limit:
      rateLimit:
        average: 100
  routers:
    admin-api:
      rule: "Host(`admin.example.com`)"
      service: admin-svc
      middlewares: "global-rate-limit@file"
"#;
        assert!(audit_proxy_config("traefik.yml", yaml_clean_rl).is_empty());

        // Traefik TOML: omitted exposedByDefault + clean redirected entrypoint + fallback PRX016
        let toml_edge = r#"[providers.docker]
  watch = true

[entryPoints.web]
  address = ":80"

[entryPoints.web.http.redirections.entryPoint]
  to = "websecure"
  scheme = "https"

[http.serversTransports.internal]
  insecureSkipVerify = true

[http.routers.home]
  rule = "Host(`home.example.com`)"
  service = "home-svc"
"#;
        let tf = audit_proxy_config("traefik.toml", toml_edge);
        let tf_ids: Vec<&str> = tf.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(tf_ids, vec!["PRX010", "PRX012", "PRX016"]);
        assert!(apply_quick_fix(toml_edge, &tf[0])
            .contains("[providers.docker]\n  exposedByDefault = false"));

        // Nginx: listen 8080 must NOT trigger PRX003; listen [::]:80 MUST; TLS missing ssl_protocols -> PRX014
        let nginx_edge = r#"server_tokens off;
server {
    listen 8080;
    add_header Strict-Transport-Security "max-age=31536000";
    add_header X-Content-Type-Options "nosniff";
    add_header X-Frame-Options "DENY";
}
server {
    listen [::]:80;
    listen 443 ssl;
    add_header Strict-Transport-Security "max-age=31536000";
    add_header X-Content-Type-Options "nosniff";
    add_header X-Frame-Options "DENY";
}
"#;
        let nf = audit_proxy_config("nginx.conf", nginx_edge);
        let nf_ids: Vec<&str> = nf.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(nf_ids, vec!["PRX003", "PRX014"]);
    }
}
