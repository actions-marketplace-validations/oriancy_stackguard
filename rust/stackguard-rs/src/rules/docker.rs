//! Rust port of `src/rules/dockerRules.ts` (DKR001–DKR018, plus the `.env` auditor).
//!
//! YAML is loaded with `saphyr` (`MarkedYaml`). To stay faithful to the JS `yaml` document model
//! used by the TypeScript rules:
//! - aliases (`*anchor`) are **not** treated as maps/sequences/scalars (`isMap(alias) === false`
//!   in TS); they are only followed through `<<` merge keys, exactly like `getMergedMapSources`.
//!   saphyr expands aliases eagerly, so alias nodes are recognised by their span starting on `*`.
//! - saphyr markers are **char** indices; they are converted to UTF-8 bytes (for slicing) and to
//!   UTF-16 code units (for findings) through [`Src`].
//! - block-collection ranges are recomputed like `yaml` (`range[1]` = end of the last value line,
//!   newline included).

use crate::engine::text_utils::{LineIndex, detect_hardcoded_secret};
use crate::rules::finding_builder::{FindingParams, make_finding};
use crate::rules::mcp::js;
use crate::types::{Finding, QuickFixEdit};
use regex::Regex;
use saphyr::{AnnotatedMapping, LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use std::cell::Cell;
use std::sync::OnceLock;

const SENSITIVE_PORTS: &[u32] = &[
    5432,  // PostgreSQL
    3306,  // MySQL / MariaDB
    27017, // MongoDB
    6379,  // Redis
    6380,  // Redis TLS
    9200,  // Elasticsearch
    9300,  // Elasticsearch transport
    5678,  // n8n
    5672,  // RabbitMQ AMQP
    15672, // RabbitMQ Admin
    2375,  // Docker daemon HTTP
    2376,  // Docker daemon TLS
    8080,  // Admin / internal HTTP
    9000,  // Portainer / MinIO / Sonar
    9090,  // Prometheus
    5984,  // CouchDB
    11211, // Memcached
    9042,  // Cassandra
];

const DANGEROUS_CAPS: &[&str] = &[
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "DAC_OVERRIDE",
    "SYS_MODULE",
    "SYS_RAWIO",
    "NET_RAW",
];

const SENSITIVE_HOST_MOUNTS: &[&str] = &["/", "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/var/run"];

macro_rules! lazy_re {
    ($name:ident, $pat:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| Regex::new($pat).expect("valid regex"))
        }
    };
}

lazy_re!(port_proto_suffix_re, r"(?i)/(?:tcp|udp)$");
lazy_re!(sensitive_dotdir_re, r"(?i)(?:^|/)(?:\.ssh|\.aws|\.gnupg|\.kube)(?:$|/)");
lazy_re!(n8n_image_re, r"(?i)(?:^|/)n8n(?::|$|@)");
lazy_re!(env_placeholder_image_re, r"^\$\{[^}]+\}$");
lazy_re!(latest_tag_re, r"(?i):latest$");
lazy_re!(docker_sock_re, r"(?i)docker\.sock");
lazy_re!(cap_prefix_re, r"^CAP_");
lazy_re!(bind0_prefix_re, r"^0\.0\.0\.0:");
// JS `.` excludes \n, \r, \u2028 and \u2029; `$` without the `m` flag is end of input.
lazy_re!(
    dotenv_line_re,
    r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*([^\n\r\u{2028}\u{2029}]*)$"
);
lazy_re!(dotenv_bind_key_re, r"(?i)^(?:HOST|BIND_ADDR|LISTEN_ADDR|SERVER_HOST|APP_HOST)$");

fn n8n_service_name_re() -> &'static fancy_regex::Regex {
    static RE: OnceLock<fancy_regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        fancy_regex::Regex::new(
            r"(?i)^n8n(?:[-_](?!mcp$|db$|postgres$|redis$|valkey$|runner|proxy$|caddy$|nginx$).*)?$",
        )
        .expect("valid regex")
    })
}

// ---------------------------------------------------------------------------------------------
// Source positions
// ---------------------------------------------------------------------------------------------

/// Source text with char-index → byte / UTF-16 conversions.
struct Src<'a> {
    content: &'a str,
    line_index: LineIndex<'a>,
    /// Byte offset of each char index (plus a final entry = `content.len()`); `None` when ASCII.
    char_bytes: Option<Vec<usize>>,
}

impl<'a> Src<'a> {
    fn new(content: &'a str) -> Self {
        let char_bytes = if content.is_ascii() {
            None
        } else {
            let mut v: Vec<usize> = content.char_indices().map(|(b, _)| b).collect();
            v.push(content.len());
            Some(v)
        };
        Self {
            content,
            line_index: LineIndex::new(content),
            char_bytes,
        }
    }

    /// saphyr marker (char index) → byte offset.
    fn byte_of_char(&self, char_index: usize) -> usize {
        match &self.char_bytes {
            None => char_index.min(self.content.len()),
            Some(v) => v.get(char_index).copied().unwrap_or(self.content.len()),
        }
    }

    /// Byte offset → UTF-16 offset (JS string index).
    fn u16(&self, byte: usize) -> usize {
        self.line_index.byte_to_utf16(byte)
    }

    fn byte_at(&self, byte: usize) -> Option<u8> {
        self.content.as_bytes().get(byte).copied()
    }
}

// ---------------------------------------------------------------------------------------------
// YAML document-model helpers (mirroring the `yaml` package semantics used in TS)
// ---------------------------------------------------------------------------------------------

type YMap<'y> = AnnotatedMapping<'y, MarkedYaml<'y>>;

fn unwrap_tagged<'n, 'y>(node: &'n MarkedYaml<'y>) -> &'n MarkedYaml<'y> {
    let mut cur = node;
    while let YamlData::Tagged(_, inner) = &cur.data {
        cur = inner;
    }
    cur
}

/// `isAlias(node)`: saphyr replaces aliases by a clone of the anchored node carrying the alias
/// token span, so an alias is a node whose span starts on `*`.
fn is_alias(src: &Src<'_>, node: &MarkedYaml<'_>) -> bool {
    src.byte_at(src.byte_of_char(node.span.start.index())) == Some(b'*')
}

/// `isMap(node)` (aliases excluded).
fn as_map<'n, 'y>(src: &Src<'_>, node: &'n MarkedYaml<'y>) -> Option<&'n YMap<'y>> {
    if is_alias(src, node) {
        return None;
    }
    resolved_map(node)
}

/// Map after alias resolution (`alias.resolve(doc)` then `isMap`).
fn resolved_map<'n, 'y>(node: &'n MarkedYaml<'y>) -> Option<&'n YMap<'y>> {
    match &unwrap_tagged(node).data {
        YamlData::Mapping(m) => Some(m),
        _ => None,
    }
}

/// `isSeq(node)` (aliases excluded).
fn as_seq<'n, 'y>(src: &Src<'_>, node: &'n MarkedYaml<'y>) -> Option<&'n Vec<MarkedYaml<'y>>> {
    if is_alias(src, node) {
        return None;
    }
    match &unwrap_tagged(node).data {
        YamlData::Sequence(s) => Some(s),
        _ => None,
    }
}

/// `isScalar(node)` (aliases excluded) → its resolved value.
fn as_scalar<'n, 'y>(src: &Src<'_>, node: &'n MarkedYaml<'y>) -> Option<&'n Scalar<'y>> {
    if is_alias(src, node) {
        return None;
    }
    match &unwrap_tagged(node).data {
        YamlData::Value(s) => Some(s),
        _ => None,
    }
}

/// `String(scalar.value)`.
fn scalar_string(s: &Scalar<'_>) -> String {
    match s {
        Scalar::Null => "null".to_string(),
        Scalar::Boolean(b) => b.to_string(),
        Scalar::Integer(i) => i.to_string(),
        Scalar::FloatingPoint(f) => js::number_to_string(f.0),
        Scalar::String(s) => s.to_string(),
    }
}

/// `String(scalar.value ?? "")`.
fn scalar_string_or_empty(s: &Scalar<'_>) -> String {
    match s {
        Scalar::Null => String::new(),
        other => scalar_string(other),
    }
}

/// `typeof scalar.value === "string" ? scalar.value : undefined`.
fn scalar_str<'s>(s: &'s Scalar<'_>) -> Option<&'s str> {
    match s {
        Scalar::String(v) => Some(v.as_ref()),
        _ => None,
    }
}

/// `Number(scalar.value)`.
fn scalar_number(s: &Scalar<'_>) -> f64 {
    match s {
        Scalar::Null => 0.0,
        Scalar::Boolean(b) => f64::from(u8::from(*b)),
        Scalar::Integer(i) => *i as f64,
        Scalar::FloatingPoint(f) => f.0,
        Scalar::String(v) => js::to_number(v),
    }
}

/// `String(key.value)` when the key is a scalar.
fn key_string(src: &Src<'_>, key: &MarkedYaml<'_>) -> Option<String> {
    as_scalar(src, key).map(scalar_string)
}

type Pair<'n, 'y> = (&'n MarkedYaml<'y>, &'n MarkedYaml<'y>);

/// `getMapPair(map, key)`.
fn get_map_pair<'n, 'y>(src: &Src<'_>, map: &'n YMap<'y>, key: &str) -> Option<Pair<'n, 'y>> {
    map.iter()
        .find(|(k, _)| key_string(src, k).as_deref() == Some(key))
}

/// `getMergedMapSources(doc, map)`.
fn merged_map_sources<'n, 'y>(src: &Src<'_>, map: &'n YMap<'y>) -> Vec<&'n YMap<'y>> {
    let mut sources = vec![map];
    for (k, v) in map.iter() {
        if key_string(src, k).as_deref() != Some("<<") {
            continue;
        }
        let targets: Vec<&MarkedYaml<'y>> = match as_seq(src, v) {
            Some(items) => items.iter().collect(),
            None => vec![v],
        };
        for target in targets {
            if let Some(resolved) = resolved_map(target) {
                sources.extend(merged_map_sources(src, resolved));
            }
        }
    }
    sources
}

/// `getResolvedMapPair(doc, map, key)`.
fn get_resolved_map_pair<'n, 'y>(src: &Src<'_>, map: &'n YMap<'y>, key: &str) -> Option<Pair<'n, 'y>> {
    merged_map_sources(src, map)
        .into_iter()
        .find_map(|m| get_map_pair(src, m, key))
}

/// `mapHasEnvKey(doc, envValue, targetKey)`.
fn map_has_env_key(src: &Src<'_>, env_value: &MarkedYaml<'_>, target_key: &str) -> bool {
    if let Some(map) = as_map(src, env_value) {
        for source in merged_map_sources(src, map) {
            for (k, v) in source.iter() {
                if key_string(src, k).as_deref() != Some(target_key) {
                    continue;
                }
                return match as_scalar(src, v) {
                    Some(Scalar::Null) => true,
                    Some(s) => !js::trim(&scalar_string(s)).is_empty(),
                    None => true,
                };
            }
        }
    } else if let Some(items) = as_seq(src, env_value) {
        let prefix = format!("{target_key}=");
        for item in items {
            let Some(raw) = as_scalar(src, item).and_then(scalar_str) else {
                continue;
            };
            let raw = js::trim(raw);
            if raw == target_key || raw.starts_with(&prefix) {
                match raw.find('=') {
                    None => return true,
                    Some(eq) if !js::trim(&raw[eq + 1..]).is_empty() => return true,
                    Some(_) => {}
                }
            }
        }
    }
    false
}

/// After a value end, extend over trailing blanks / comment and one line break (`yaml` nodeEnd).
fn extend_to_line_end(src: &Src<'_>, end: usize) -> usize {
    let bytes = src.content.as_bytes();
    if end > 0 && bytes.get(end - 1) == Some(&b'\n') {
        return end;
    }
    let mut i = end;
    while matches!(bytes.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    if bytes.get(i) == Some(&b'#') {
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
    }
    if bytes.get(i) == Some(&b'\r') && bytes.get(i + 1) == Some(&b'\n') {
        return i + 2;
    }
    if bytes.get(i) == Some(&b'\n') {
        return i + 1;
    }
    end
}

/// `getRange(node)` → `[range[0], range[1]]` as **byte** offsets.
fn node_byte_range(src: &Src<'_>, node: &MarkedYaml<'_>) -> (usize, usize) {
    let start = src.byte_of_char(node.span.start.index());
    let end = src.byte_of_char(node.span.end.index()).max(start);
    if is_alias(src, node) {
        return (start, end);
    }
    let is_flow = matches!(src.byte_at(start), Some(b'{' | b'['));
    match &unwrap_tagged(node).data {
        YamlData::Mapping(m) if !is_flow => {
            let first = m.iter().next().map(|(k, _)| node_byte_range(src, k).0);
            let last = m.iter().next_back().map(|(_, v)| node_byte_range(src, v).1);
            match (first, last) {
                (Some(s), Some(e)) => (s, extend_to_line_end(src, e)),
                _ => (start, end),
            }
        }
        YamlData::Sequence(items) if !is_flow => match items.last() {
            Some(last) => (start, extend_to_line_end(src, node_byte_range(src, last).1)),
            None => (start, end),
        },
        _ => (start, end),
    }
}

// ---------------------------------------------------------------------------------------------
// TS helpers
// ---------------------------------------------------------------------------------------------

struct PortMapping {
    host_ip: Option<String>,
    host_port: Option<f64>,
    container_port: Option<f64>,
}

fn finite(n: f64) -> Option<f64> {
    n.is_finite().then_some(n)
}

/// `parsePortMapping(raw)`.
fn parse_port_mapping(raw: &str) -> PortMapping {
    let stripped = port_proto_suffix_re().replace(raw, "");
    let cleaned = js::trim(&stripped);
    let parts: Vec<&str> = cleaned.split(':').collect();
    match parts.len() {
        1 => {
            let p = finite(js::to_number(parts[0]));
            PortMapping {
                host_ip: None,
                host_port: p,
                container_port: p,
            }
        }
        2 => PortMapping {
            host_ip: None,
            host_port: finite(js::to_number(parts[0])),
            container_port: finite(js::to_number(parts[1])),
        },
        n => PortMapping {
            host_ip: Some(parts[..n - 2].join(":")),
            host_port: finite(js::to_number(parts[n - 2])),
            container_port: finite(js::to_number(parts[n - 1])),
        },
    }
}

fn is_sensitive_port(port: f64) -> bool {
    port.fract() == 0.0 && SENSITIVE_PORTS.iter().any(|p| f64::from(*p) == port)
}

/// `isSensitiveHostPath(hostPath)`.
fn is_sensitive_host_path(host_path: &str) -> bool {
    let trimmed = js::trim(host_path).trim_end_matches('/');
    let p = if trimmed.is_empty() { "/" } else { trimmed };
    SENSITIVE_HOST_MOUNTS.contains(&p) || sensitive_dotdir_re().is_match(p)
}

/// `content.lastIndexOf("\n", pos) + 1` (byte offsets).
fn line_start_of(content: &str, pos: usize) -> usize {
    let upto = (pos + 1).min(content.len());
    content.as_bytes()[..upto]
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |i| i + 1)
}

/// `detectServiceIndent(content, serviceKeyStart)` (byte offsets).
fn detect_service_indent(content: &str, service_key_start: usize) -> String {
    let line_start = line_start_of(content, service_key_start);
    let prefix = &content[line_start..service_key_start.max(line_start)];
    let base_len = prefix.len() - prefix.trim_start_matches(js::is_space).len();
    format!("{}  ", &prefix[..base_len])
}

/// `lineInsertPointAfter(content, offset)` (byte offsets).
fn line_insert_point_after(content: &str, offset: usize) -> usize {
    let from = offset.min(content.len());
    content.as_bytes()[from..]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(content.len(), |i| from + i)
}

/// `fullLineSpan(content, offset)` (byte offsets).
fn full_line_span(content: &str, offset: usize) -> (usize, usize) {
    let start = line_start_of(content, offset);
    let from = offset.min(content.len());
    let end = content.as_bytes()[from..]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(content.len(), |i| from + i + 1);
    (start, end)
}

struct Emitter<'a> {
    file_path: &'a str,
    src: &'a Src<'a>,
    findings: Vec<Finding>,
}

impl Emitter<'_> {
    /// Push a finding; offsets are **bytes** and converted to UTF-16 here.
    fn push(&mut self, rule_id: &str, (start, end): (usize, usize), message: String, quick_fix: Option<Qf>) {
        let src = self.src;
        self.findings.push(make_finding(FindingParams {
            rule_id,
            file_path: self.file_path,
            line_index: &src.line_index,
            start_offset: src.u16(start),
            end_offset: src.u16(end),
            message: Some(message),
            quick_fix: quick_fix.map(|q| QuickFixEdit {
                title: q.title,
                start_offset: src.u16(q.start),
                end_offset: src.u16(q.end),
                replacement: q.replacement,
            }),
        }));
    }
}

/// Quick fix with **byte** offsets (converted in [`Emitter::push`]).
struct Qf {
    title: String,
    start: usize,
    end: usize,
    replacement: String,
}

fn qf(title: impl Into<String>, (start, end): (usize, usize), replacement: impl Into<String>) -> Option<Qf> {
    Some(Qf {
        title: title.into(),
        start,
        end,
        replacement: replacement.into(),
    })
}

// ---------------------------------------------------------------------------------------------
// docker-compose auditor
// ---------------------------------------------------------------------------------------------

pub fn audit_docker_compose(file_path: &str, content: &str) -> Vec<Finding> {
    let src = Src::new(content);
    let mut out = Emitter {
        file_path,
        src: &src,
        findings: Vec::new(),
    };

    if !crate::engine::text_utils::is_safe_yaml_input(content) {
        return out.findings;
    }
    let Ok(docs) = MarkedYaml::load_from_str(content) else {
        return out.findings;
    };
    let Some(doc) = docs.first() else {
        return out.findings;
    };
    let Some(root) = as_map(&src, doc) else {
        return out.findings;
    };
    let Some((_, services_value)) = get_map_pair(&src, root, "services") else {
        return out.findings;
    };
    let Some(services) = as_map(&src, services_value) else {
        return out.findings;
    };

    for (svc_key, svc_value) in services.iter() {
        let (Some(svc_key_scalar), Some(svc_map)) = (as_scalar(&src, svc_key), as_map(&src, svc_value)) else {
            continue;
        };
        audit_service(&mut out, &scalar_string(svc_key_scalar), svc_key, svc_map);
    }

    out.findings
}

fn audit_service<'y>(out: &mut Emitter<'_>, svc_name: &str, svc_key: &MarkedYaml<'y>, svc_map: &YMap<'y>) {
    let src = out.src;
    let content = src.content;
    let svc_range = node_byte_range(src, svc_key);
    let (svc_start, svc_end) = svc_range;
    let svc_indent = detect_service_indent(content, svc_start);
    let svc_insert_at = line_insert_point_after(content, svc_end);
    let svc_insert = (svc_insert_at, svc_insert_at);
    let pair = |key: &str| get_map_pair(src, svc_map, key);
    let scalar_of = |node: &MarkedYaml<'y>| as_scalar(src, node).cloned();
    let range = |node: &MarkedYaml<'_>| node_byte_range(src, node);

    // DKR004: image tag check + detect n8n service (resolving YAML <<: *anchor merges)
    let image_pair = pair("image");
    let resolved_image_pair = image_pair.or_else(|| get_resolved_map_pair(src, svc_map, "image"));
    let image_str = image_pair
        .and_then(|(_, v)| scalar_of(v))
        .map(|s| js::trim(&scalar_string_or_empty(&s)).to_string())
        .unwrap_or_default();
    let resolved_image_str = resolved_image_pair
        .and_then(|(_, v)| scalar_of(v))
        .map(|s| js::trim(&scalar_string_or_empty(&s)).to_string())
        .unwrap_or_default();
    let is_n8n_service = if resolved_image_str.is_empty() {
        n8n_service_name_re().is_match(svc_name).unwrap_or(false)
    } else {
        n8n_image_re().is_match(&resolved_image_str)
    };

    if let Some((_, image_value)) = image_pair
        && as_scalar(src, image_value).is_some()
            && !image_str.is_empty()
            && !env_placeholder_image_re().is_match(&image_str)
        {
            let has_digest = image_str.contains("@sha256:");
            // Strip registry port (e.g., localhost:5000/myimg) before checking tag colon
            let tag_part = match image_str.rfind('/') {
                Some(i) => &image_str[i + 1..],
                None => image_str.as_str(),
            };
            let has_tag = tag_part.contains(':');
            let is_latest = latest_tag_re().is_match(tag_part);
            if !has_digest && (!has_tag || is_latest) {
                out.push(
                    "DKR004",
                    range(image_value),
                    format!(
                        "Service '{svc_name}' uses unpinned image '{image_str}'. Pin an explicit version tag or @sha256 digest."
                    ),
                    None,
                );
            }
        }

    // DKR001: exposed DB / Redis / admin ports on 0.0.0.0
    if let Some(port_items) = pair("ports").and_then(|(_, v)| as_seq(src, v)) {
        for port_item in port_items {
            if let Some(scalar) = as_scalar(src, port_item) {
                if !matches!(scalar, Scalar::String(_) | Scalar::Integer(_) | Scalar::FloatingPoint(_)) {
                    continue;
                }
                let raw_port_owned = scalar_string(scalar);
                let raw_port = js::trim(&raw_port_owned);
                let r = range(port_item);
                let parsed = parse_port_mapping(raw_port);
                let exposed_all = matches!(parsed.host_ip.as_deref(), None | Some("0.0.0.0") | Some("::"));
                let is_sens = parsed.container_port.is_some_and(is_sensitive_port)
                    || parsed.host_port.is_some_and(is_sensitive_port);
                if exposed_all && is_sens {
                    let fixed_port = if parsed.host_ip.as_deref() == Some("0.0.0.0") {
                        bind0_prefix_re().replace(raw_port, "127.0.0.1:").into_owned()
                    } else if raw_port.contains(':') {
                        format!("127.0.0.1:{raw_port}")
                    } else {
                        format!("127.0.0.1:{raw_port}:{raw_port}")
                    };
                    out.push(
                        "DKR001",
                        r,
                        format!("Service '{svc_name}' exposes sensitive port '{raw_port}' on 0.0.0.0. Bind to 127.0.0.1."),
                        qf(format!("Bind port to 127.0.0.1 ({fixed_port})"), r, format!("\"{fixed_port}\"")),
                    );
                }
            } else if let Some(port_map) = as_map(src, port_item) {
                // Long-form port syntax: { target: 5432, published: 5432, host_ip: 0.0.0.0 }
                let target_num = get_map_pair(src, port_map, "target")
                    .and_then(|(_, v)| as_scalar(src, v))
                    .map(scalar_number);
                let host_ip_val = get_map_pair(src, port_map, "host_ip")
                    .and_then(|(_, v)| as_scalar(src, v))
                    .map(scalar_string);
                if let Some(target_num) = target_num {
                    let host_ip_open = match host_ip_val.as_deref() {
                        None | Some("") | Some("0.0.0.0") => true,
                        Some(_) => false,
                    };
                    if is_sensitive_port(target_num) && host_ip_open {
                        out.push(
                            "DKR001",
                            range(port_item),
                            format!(
                                "Service '{svc_name}' publishes sensitive port {} without host_ip: 127.0.0.1.",
                                js::number_to_string(target_num)
                            ),
                            None,
                        );
                    }
                }
            }
        }
    }

    // DKR002: privileged: true
    if let Some((_, priv_value)) = pair("privileged")
        && matches!(as_scalar(src, priv_value), Some(Scalar::Boolean(true))) {
            let r = range(priv_value);
            out.push(
                "DKR002",
                r,
                format!("Service '{svc_name}' runs with privileged: true (host root breakout risk)."),
                qf("Set privileged: false", r, "false"),
            );
        }

    // DKR003 (docker.sock) & DKR012 (sensitive host bind mounts)
    if let Some(vol_items) = pair("volumes").and_then(|(_, v)| as_seq(src, v)) {
        for vol_item in vol_items {
            let mut source_path = String::new();
            let mut r = svc_range;
            if let Some(raw) = as_scalar(src, vol_item).and_then(scalar_str) {
                source_path = js::trim(raw.split(':').next().unwrap_or("")).to_string();
                r = range(vol_item);
            } else if let Some(vol_map) = as_map(src, vol_item)
                && let Some((_, src_value)) = get_map_pair(src, vol_map, "source")
                    && let Some(raw) = as_scalar(src, src_value).and_then(scalar_str) {
                        source_path = js::trim(raw).to_string();
                        r = range(src_value);
                    }
            if source_path.is_empty() {
                continue;
            }

            if docker_sock_re().is_match(&source_path) {
                out.push(
                    "DKR003",
                    r,
                    format!("Service '{svc_name}' mounts the Docker socket ({source_path}), granting host root control."),
                    None,
                );
            } else if is_sensitive_host_path(&source_path) {
                out.push(
                    "DKR012",
                    r,
                    format!("Service '{svc_name}' bind-mounts sensitive host path '{source_path}'."),
                    None,
                );
            }
        }
    }

    // DKR005: network_mode: host
    if let Some((_, net_value)) = pair("network_mode")
        && as_scalar(src, net_value).is_some_and(|s| js::trim(&scalar_string(s)) == "host") {
            let r = range(net_value);
            out.push(
                "DKR005",
                r,
                format!("Service '{svc_name}' uses network_mode: host, bypassing container network isolation."),
                qf("Switch network_mode from host to bridge", r, "bridge"),
            );
        }

    // DKR006: dangerous cap_add
    if let Some(cap_items) = pair("cap_add").and_then(|(_, v)| as_seq(src, v)) {
        for cap_item in cap_items {
            let Some(raw_cap) = as_scalar(src, cap_item).and_then(scalar_str) else {
                continue;
            };
            let upper = js::trim(raw_cap).to_uppercase();
            let cap = cap_prefix_re().replace(&upper, "");
            if DANGEROUS_CAPS.contains(&cap.as_ref()) {
                out.push(
                    "DKR006",
                    range(cap_item),
                    format!("Service '{svc_name}' adds dangerous Linux capability '{raw_cap}'."),
                    None,
                );
            }
        }
    }

    // DKR007: missing healthcheck
    if pair("healthcheck").is_none() {
        out.push(
            "DKR007",
            svc_range,
            format!("Service '{svc_name}' is missing a healthcheck definition."),
            None,
        );
    }

    // DKR008: missing restart policy
    let restart_pair = pair("restart");
    let deploy_pair = pair("deploy");
    let deploy_map = deploy_pair.and_then(|(_, v)| as_map(src, v));
    let deploy_restart = deploy_map.and_then(|m| get_map_pair(src, m, "restart_policy"));
    let restart_scalar = restart_pair.and_then(|(_, v)| scalar_of(v));
    let restart_val = restart_scalar.as_ref().map(scalar_string);
    if (restart_pair.is_none() && deploy_restart.is_none()) || restart_val.as_deref() == Some("no") {
        let quick_fix = match restart_pair {
            Some((_, rv)) if restart_scalar.is_some() => qf("Set restart: unless-stopped", range(rv), "unless-stopped"),
            _ => qf(
                "Add restart: unless-stopped",
                svc_insert,
                format!("\n{svc_indent}restart: unless-stopped"),
            ),
        };
        let r = match restart_pair {
            Some((rk, rv)) => (range(rk).0, range(rv).1),
            None => svc_range,
        };
        out.push(
            "DKR008",
            r,
            format!("Service '{svc_name}' has no production restart policy."),
            quick_fix,
        );
    }

    // DKR009 (plaintext secrets), DKR015 (n8n N8N_ENCRYPTION_KEY), DKR016 (insecure cookie/TLS)
    let env_pair = pair("environment");
    let effective_env_pair = env_pair.or_else(|| get_resolved_map_pair(src, svc_map, "environment"));
    let has_n8n_encryption_key = Cell::new(
        effective_env_pair.is_some_and(|(_, v)| map_has_env_key(src, v, "N8N_ENCRYPTION_KEY")),
    );

    let check_env_entry = |out: &mut Emitter<'_>, k: &str, v: &str, val_range: (usize, usize)| {
        if k == "N8N_ENCRYPTION_KEY" && !js::trim(v).is_empty() {
            has_n8n_encryption_key.set(true);
        }

        let is_cookie = k == "N8N_SECURE_COOKIE";
        if (is_cookie && js::trim(v).to_lowercase() == "false")
            || (k == "NODE_TLS_REJECT_UNAUTHORIZED" && js::trim(v) == "0")
        {
            let raw_slice = &content[val_range.0..val_range.1];
            let replacement = if raw_slice.contains('=') {
                format!("{k}={}", if is_cookie { "true" } else { "1" })
            } else if is_cookie {
                "true".to_string()
            } else {
                "\"1\"".to_string()
            };
            out.push(
                "DKR016",
                val_range,
                format!("Service '{svc_name}' weakens transport/session security with {k}={v}."),
                qf(
                    if is_cookie { "Set N8N_SECURE_COOKIE=true" } else { "Set NODE_TLS_REJECT_UNAUTHORIZED=1" },
                    val_range,
                    replacement,
                ),
            );
            return;
        }

        if let Some(secret_kind) = detect_hardcoded_secret(v, Some(k)) {
            let safe_var = js::safe_env_name(k, "SECRET");
            let raw_slice = &content[val_range.0..val_range.1];
            let replacement = if raw_slice.contains('=') {
                format!("{k}=${{{safe_var}:?required}}")
            } else {
                format!("\"${{{safe_var}:?required}}\"")
            };
            out.push(
                "DKR009",
                val_range,
                format!("Service '{svc_name}' hardcodes {secret_kind} in environment variable '{k}'."),
                qf(format!("Replace plaintext secret with ${{{safe_var}:?required}}"), val_range, replacement),
            );
        }
    };

    let env_map = env_pair.and_then(|(_, v)| as_map(src, v));
    let env_seq = env_pair.and_then(|(_, v)| as_seq(src, v));
    if let Some(env_map) = env_map {
        for (ek, ev) in env_map.iter() {
            let Some(k) = key_string(src, ek) else {
                continue;
            };
            let v = match as_scalar(src, ev) {
                Some(Scalar::Null) | None => String::new(),
                Some(s) => scalar_string(s),
            };
            if !v.is_empty() {
                check_env_entry(out, &k, &v, range(ev));
            }
        }
    } else if let Some(env_items) = env_seq {
        for item in env_items {
            let Some(raw) = as_scalar(src, item).and_then(scalar_str) else {
                continue;
            };
            let Some(eq) = raw.find('=') else {
                if js::trim(raw) == "N8N_ENCRYPTION_KEY" {
                    has_n8n_encryption_key.set(true);
                }
                continue;
            };
            let k = js::trim(&raw[..eq]);
            let v = js::trim(&raw[eq + 1..]);
            check_env_entry(out, k, v, range(item));
        }
    }

    // DKR015: n8n container missing N8N_ENCRYPTION_KEY
    if is_n8n_service && !has_n8n_encryption_key.get() {
        let quick_fix = match env_pair {
            Some((ek, _)) if env_map.is_some() => {
                let at = line_insert_point_after(content, range(ek).1);
                qf(
                    "Add N8N_ENCRYPTION_KEY: \"${N8N_ENCRYPTION_KEY:?required}\"",
                    (at, at),
                    format!("\n{svc_indent}  N8N_ENCRYPTION_KEY: \"${{N8N_ENCRYPTION_KEY:?required}}\""),
                )
            }
            Some((ek, _)) if env_seq.is_some() => {
                let at = line_insert_point_after(content, range(ek).1);
                qf(
                    "Add - N8N_ENCRYPTION_KEY=${N8N_ENCRYPTION_KEY:?required}",
                    (at, at),
                    format!("\n{svc_indent}  - N8N_ENCRYPTION_KEY=${{N8N_ENCRYPTION_KEY:?required}}"),
                )
            }
            _ => qf(
                "Add environment block with N8N_ENCRYPTION_KEY",
                svc_insert,
                format!(
                    "\n{svc_indent}environment:\n{svc_indent}  N8N_ENCRYPTION_KEY: \"${{N8N_ENCRYPTION_KEY:?required}}\""
                ),
            ),
        };
        out.push(
            "DKR015",
            svc_range,
            format!("n8n service '{svc_name}' does not define N8N_ENCRYPTION_KEY in environment."),
            quick_fix,
        );
    }

    // DKR010: root user or missing non-root user
    let user_pair = pair("user");
    let user_val = user_pair
        .and_then(|(_, v)| scalar_of(v))
        .map(|s| js::trim(&scalar_string(&s)).to_string());
    if user_pair.is_none() || matches!(user_val.as_deref(), Some("root" | "0" | "0:0")) {
        let r = match user_pair {
            Some((_, uv)) => range(uv),
            None => svc_range,
        };
        let quick_fix = if user_val.is_some() {
            qf("Set non-root user: \"1000:1000\"", r, "\"1000:1000\"")
        } else {
            qf(
                "Add non-root user: \"1000:1000\"",
                svc_insert,
                format!("\n{svc_indent}user: \"1000:1000\""),
            )
        };
        let message = match user_val.as_deref() {
            Some(uv) if user_pair.is_some() => format!("Service '{svc_name}' explicitly runs as root (user: {uv})."),
            _ => format!("Service '{svc_name}' does not specify a non-root 'user:' directive."),
        };
        out.push("DKR010", r, message, quick_fix);
    }

    // DKR011: missing memory limit
    let has_deploy_mem_limit = deploy_map
        .and_then(|m| get_map_pair(src, m, "resources"))
        .and_then(|(_, v)| as_map(src, v))
        .and_then(|m| get_map_pair(src, m, "limits"))
        .and_then(|(_, v)| as_map(src, v))
        .is_some_and(|m| get_map_pair(src, m, "memory").is_some());
    if pair("mem_limit").is_none() && !has_deploy_mem_limit {
        out.push(
            "DKR011",
            svc_range,
            format!("Service '{svc_name}' has no memory limit (mem_limit or deploy.resources.limits.memory)."),
            qf("Add mem_limit: 512m", svc_insert, format!("\n{svc_indent}mem_limit: 512m")),
        );
    }

    // DKR013: pid: host or ipc: host
    for ns_key in ["pid", "ipc"] {
        let Some((nk, nv)) = pair(ns_key) else {
            continue;
        };
        if as_scalar(src, nv).is_some_and(|s| js::trim(&scalar_string(s)) == "host") {
            let line_span = full_line_span(content, range(nk).0);
            out.push(
                "DKR013",
                range(nv),
                format!("Service '{svc_name}' shares host namespace ({ns_key}: host)."),
                qf(format!("Remove {ns_key}: host"), line_span, ""),
            );
        }
    }

    // DKR014: missing security_opt no-new-privileges:true
    let sec_opt_pair = pair("security_opt");
    let sec_opt_seq = sec_opt_pair.and_then(|(_, v)| as_seq(src, v));
    let has_no_new_priv = sec_opt_seq.is_some_and(|items| {
        items.iter().any(|it| {
            as_scalar(src, it).is_some_and(|s| {
                scalar_string(s).chars().filter(|c| !js::is_space(*c)).collect::<String>() == "no-new-privileges:true"
            })
        })
    });
    if !has_no_new_priv {
        let quick_fix = match sec_opt_pair {
            Some((sk, _)) if sec_opt_seq.is_some() => {
                let at = line_insert_point_after(content, range(sk).1);
                qf(
                    "Add no-new-privileges:true to security_opt",
                    (at, at),
                    format!("\n{svc_indent}  - no-new-privileges:true"),
                )
            }
            _ => qf(
                "Add security_opt: [no-new-privileges:true]",
                svc_insert,
                format!("\n{svc_indent}security_opt:\n{svc_indent}  - no-new-privileges:true"),
            ),
        };
        out.push(
            "DKR014",
            svc_range,
            format!("Service '{svc_name}' is missing security_opt: [\"no-new-privileges:true\"]."),
            quick_fix,
        );
    }

    // DKR017: missing read_only: true
    let ro_pair = pair("read_only");
    let ro_scalar = ro_pair.and_then(|(_, v)| scalar_of(v));
    let ro_not_true = ro_scalar
        .as_ref()
        .is_some_and(|s| !matches!(s, Scalar::Boolean(true)));
    if ro_pair.is_none() || ro_not_true {
        let quick_fix = match ro_pair {
            Some((_, rv)) if ro_scalar.is_some() => qf("Set read_only: true", range(rv), "true"),
            _ => qf("Add read_only: true", svc_insert, format!("\n{svc_indent}read_only: true")),
        };
        out.push(
            "DKR017",
            svc_range,
            format!("Service '{svc_name}' has a writable root filesystem (read_only: true not set)."),
            quick_fix,
        );
    }

    // DKR018: missing logging max-size rotation
    let log_pair = pair("logging");
    let has_log_max_size = log_pair
        .and_then(|(_, v)| as_map(src, v))
        .and_then(|m| get_map_pair(src, m, "options"))
        .and_then(|(_, v)| as_map(src, v))
        .is_some_and(|m| get_map_pair(src, m, "max-size").is_some());
    if !has_log_max_size {
        let quick_fix = if log_pair.is_none() {
            qf(
                "Add json-file log rotation (max-size: \"10m\", max-file: \"3\")",
                svc_insert,
                format!(
                    "\n{svc_indent}logging:\n{svc_indent}  driver: json-file\n{svc_indent}  options:\n{svc_indent}    max-size: \"10m\"\n{svc_indent}    max-file: \"3\""
                ),
            )
        } else {
            None
        };
        out.push(
            "DKR018",
            svc_range,
            format!("Service '{svc_name}' does not configure log rotation (logging.options.max-size)."),
            quick_fix,
        );
    }
}

// ---------------------------------------------------------------------------------------------
// .env auditor
// ---------------------------------------------------------------------------------------------

/// Deterministic security auditor for .env files (reuses DKR009, DKR016, MCP006, MCP018).
///
/// Port of `auditDotEnv` (exported by `dockerRules.ts`; not routed by the auditor in TS either).
pub fn audit_dot_env(file_path: &str, content: &str) -> Vec<Finding> {
    let line_index = LineIndex::new(content);
    let mut findings = Vec::new();
    let mut push = |rule_id: &str, start: usize, end: usize, message: String| {
        findings.push(make_finding(FindingParams {
            rule_id,
            file_path,
            line_index: &line_index,
            start_offset: start,
            end_offset: end,
            message: Some(message),
            quick_fix: None,
        }));
    };

    // Offsets are tracked in UTF-16 code units, like `content.split("\n")` in JS.
    let mut offset = 0usize;
    for raw in content.split('\n') {
        let line_start = offset;
        let line_end = line_start + raw.encode_utf16().count();
        offset = line_end + 1;

        let trimmed = js::trim(raw);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let Some(caps) = dotenv_line_re().captures(raw) else {
            continue;
        };
        let key = caps.get(1).map_or("", |m| m.as_str());
        let mut val = js::trim(caps.get(2).map_or("", |m| m.as_str()));
        // Strip trailing inline comment for unquoted values
        if !val.starts_with('"') && !val.starts_with('\'')
            && let Some(hash_idx) = val.find(" #") {
                val = js::trim(&val[..hash_idx]);
            }
        let unquoted_owned = {
            let v = val.strip_prefix(['"', '\'']).unwrap_or(val);
            v.strip_suffix(['"', '\'']).unwrap_or(v).to_string()
        };
        let unquoted = js::trim(&unquoted_owned);
        let eq_byte = raw.find('=').unwrap_or(0);
        let val_start = line_start + raw[..eq_byte].encode_utf16().count() + 1;

        if (key == "NODE_TLS_REJECT_UNAUTHORIZED" && unquoted == "0")
            || (key == "PYTHONHTTPSVERIFY" && unquoted == "0")
            || (key == "N8N_SECURE_COOKIE" && unquoted.to_lowercase() == "false")
        {
            push(
                "DKR016",
                val_start,
                line_end,
                format!(".env weakens transport/cookie security with {key}={unquoted}."),
            );
            continue;
        }

        if key == "LD_PRELOAD" || key == "DYLD_INSERT_LIBRARIES" || key == "LD_LIBRARY_PATH" {
            push(
                "MCP018",
                line_start,
                line_end,
                format!(".env sets process-injection variable '{key}'."),
            );
            continue;
        }

        if dotenv_bind_key_re().is_match(key) && unquoted == "0.0.0.0" {
            push(
                "MCP006",
                val_start,
                line_end,
                format!(".env binds {key} to 0.0.0.0 (all interfaces). Restrict to 127.0.0.1."),
            );
            continue;
        }

        if let Some(secret_kind) = detect_hardcoded_secret(unquoted, Some(key)) {
            push(
                "DKR009",
                val_start,
                line_end,
                format!(".env hardcodes {secret_kind} in '{key}'. Replace with ${{{key}}} secret injection."),
            );
        }
    }

    findings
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

    fn slice16(content: &str, start: usize, end: usize) -> String {
        let units: Vec<u16> = content.encode_utf16().collect();
        String::from_utf16(&units[start..end]).unwrap()
    }

    const HARDENED: &str = "    healthcheck:\n      test: [\"CMD\", \"true\"]\n    restart: unless-stopped\n    user: \"1000:1000\"\n    mem_limit: 512m\n    security_opt:\n      - no-new-privileges:true\n    read_only: true\n    logging:\n      options:\n        max-size: \"10m\"\n";

    #[test]
    fn invalid_or_non_compose_yields_nothing() {
        assert!(audit_docker_compose("compose.yml", "").is_empty());
        assert!(audit_docker_compose("compose.yml", "- a\n- b\n").is_empty());
        assert!(audit_docker_compose("compose.yml", "services: [1]\n").is_empty());
        assert!(audit_docker_compose("compose.yml", "services:\n  a: [\n").is_empty());
    }

    #[test]
    fn hardened_service_is_clean() {
        let content = format!("services:\n  api:\n    image: ghcr.io/acme/api:1.2.3\n{HARDENED}");
        let f = audit_docker_compose("compose.yml", &content);
        assert!(f.is_empty(), "{:?}", ids(&f));
    }

    #[test]
    fn bare_service_gets_baseline_findings_with_quick_fixes() {
        let content = "services:\n  web:\n    image: nginx\n";
        let f = audit_docker_compose("docker-compose.yml", content);
        assert_eq!(
            ids(&f),
            vec!["DKR004", "DKR007", "DKR008", "DKR010", "DKR011", "DKR014", "DKR017", "DKR018"]
        );
        let dkr004 = find(&f, "DKR004");
        assert_eq!(
            dkr004.message,
            "Service 'web' uses unpinned image 'nginx'. Pin an explicit version tag or @sha256 digest."
        );
        assert_eq!(&content[dkr004.start_offset..dkr004.end_offset], "nginx");
        let dkr007 = find(&f, "DKR007");
        assert_eq!(&content[dkr007.start_offset..dkr007.end_offset], "web");
        assert_eq!((dkr007.line, dkr007.column), (2, 3));
        let dkr008 = find(&f, "DKR008");
        let qf = dkr008.quick_fix.as_ref().unwrap();
        assert_eq!(qf.start_offset, "services:\n  web:".len());
        assert_eq!(qf.replacement, "\n    restart: unless-stopped");
        let dkr018 = find(&f, "DKR018");
        assert_eq!(
            dkr018.quick_fix.as_ref().unwrap().replacement,
            "\n    logging:\n      driver: json-file\n      options:\n        max-size: \"10m\"\n        max-file: \"3\""
        );
    }

    #[test]
    fn dangerous_settings() {
        let content = "services:\n  db:\n    image: postgres:latest\n    privileged: true\n    network_mode: host\n    pid: host\n    user: root\n    restart: \"no\"\n    read_only: false\n    cap_add:\n      - cap_sys_admin\n      - CHOWN\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n      - /etc:/host/etc:ro\n      - type: bind\n        source: ~/.ssh\n        target: /root/.ssh\n      - data:/data\n    ports:\n      - \"5432:5432\"\n      - \"127.0.0.1:6379:6379\"\n      - 8080\n      - target: 27017\n        published: 27017\n      - \"0.0.0.0:9000:9000/tcp\"\n";
        let f = audit_docker_compose("compose.yml", content);
        assert_eq!(
            ids(&f),
            vec![
                "DKR004", "DKR001", "DKR001", "DKR001", "DKR001", "DKR002", "DKR003", "DKR012", "DKR012", "DKR005",
                "DKR006", "DKR007", "DKR008", "DKR010", "DKR011", "DKR013", "DKR014", "DKR017", "DKR018"
            ]
        );
        let port_fixes: Vec<&str> = f
            .iter()
            .filter(|x| x.rule_id == "DKR001")
            .map(|x| x.quick_fix.as_ref().map_or("-", |q| q.replacement.as_str()))
            .collect();
        assert_eq!(
            port_fixes,
            vec!["\"127.0.0.1:5432:5432\"", "\"127.0.0.1:8080:8080\"", "-", "\"127.0.0.1:9000:9000/tcp\""]
        );
        let long_form = f.iter().filter(|x| x.rule_id == "DKR001").nth(2).unwrap();
        assert_eq!(
            long_form.message,
            "Service 'db' publishes sensitive port 27017 without host_ip: 127.0.0.1."
        );
        assert_eq!(
            &content[long_form.start_offset..long_form.end_offset],
            "target: 27017\n        published: 27017\n"
        );
        let dkr006 = find(&f, "DKR006");
        assert_eq!(dkr006.message, "Service 'db' adds dangerous Linux capability 'cap_sys_admin'.");
        let dkr008 = find(&f, "DKR008");
        assert_eq!(&content[dkr008.start_offset..dkr008.end_offset], "restart: \"no\"");
        assert_eq!(dkr008.quick_fix.as_ref().unwrap().replacement, "unless-stopped");
        let dkr010 = find(&f, "DKR010");
        assert_eq!(dkr010.message, "Service 'db' explicitly runs as root (user: root).");
        let dkr013 = find(&f, "DKR013");
        let qf = dkr013.quick_fix.as_ref().unwrap();
        assert_eq!(&content[qf.start_offset..qf.end_offset], "    pid: host\n");
        let dkr002 = find(&f, "DKR002");
        assert_eq!(&content[dkr002.start_offset..dkr002.end_offset], "true");
        let dkr012: Vec<&str> = f
            .iter()
            .filter(|x| x.rule_id == "DKR012")
            .map(|x| &content[x.start_offset..x.end_offset])
            .collect();
        assert_eq!(dkr012, vec!["/etc:/host/etc:ro", "~/.ssh"]);
    }

    #[test]
    fn environment_secrets_and_insecure_flags() {
        let content = "services:\n  n8n:\n    image: n8nio/n8n:1.80.0\n    environment:\n      - N8N_SECURE_COOKIE=false\n      - DB_PASSWORD=supersecretvalue\n      - API_TOKEN=${API_TOKEN}\n  worker:\n    image: alpine:3.20\n    environment:\n      NODE_TLS_REJECT_UNAUTHORIZED: \"0\"\n      GITHUB_TOKEN: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n";
        let f = audit_docker_compose("compose.yml", content);
        let dkr016: Vec<&Finding> = f.iter().filter(|x| x.rule_id == "DKR016").collect();
        assert_eq!(dkr016.len(), 2);
        assert_eq!(dkr016[0].quick_fix.as_ref().unwrap().replacement, "N8N_SECURE_COOKIE=true");
        assert_eq!(dkr016[1].quick_fix.as_ref().unwrap().replacement, "\"1\"");
        assert_eq!(
            dkr016[0].message,
            "Service 'n8n' weakens transport/session security with N8N_SECURE_COOKIE=false."
        );
        let dkr009: Vec<&Finding> = f.iter().filter(|x| x.rule_id == "DKR009").collect();
        assert_eq!(dkr009.len(), 2);
        assert_eq!(
            dkr009[0].message,
            "Service 'n8n' hardcodes DB_PASSWORD value in environment variable 'DB_PASSWORD'."
        );
        assert_eq!(
            dkr009[0].quick_fix.as_ref().unwrap().replacement,
            "DB_PASSWORD=${DB_PASSWORD:?required}"
        );
        assert_eq!(
            dkr009[1].quick_fix.as_ref().unwrap().replacement,
            "\"${GITHUB_TOKEN:?required}\""
        );
        let dkr015 = find(&f, "DKR015");
        assert_eq!(
            dkr015.message,
            "n8n service 'n8n' does not define N8N_ENCRYPTION_KEY in environment."
        );
        let qf = dkr015.quick_fix.as_ref().unwrap();
        assert_eq!(qf.replacement, "\n      - N8N_ENCRYPTION_KEY=${N8N_ENCRYPTION_KEY:?required}");
        assert_eq!(qf.start_offset, content.find("environment:").unwrap() + "environment:".len());
        assert_eq!(f.iter().filter(|x| x.rule_id == "DKR015").count(), 1);
    }

    #[test]
    fn dkr015_resolves_yaml_merge_anchors() {
        let content = "x-n8n: &n8n-common\n  image: docker.n8n.io/n8nio/n8n:1.80.0\n  environment:\n    N8N_ENCRYPTION_KEY: ${N8N_ENCRYPTION_KEY}\nservices:\n  n8n-main:\n    <<: *n8n-common\n  n8n-worker:\n    <<: [*n8n-common]\n    command: worker\n  n8n-bad:\n    image: n8nio/n8n:1.80.0\n  n8n-postgres:\n    image: postgres:16\n  n8n-mcp:\n    environment:\n      A: b\n";
        let f = audit_docker_compose("compose.yml", content);
        let dkr015: Vec<&str> = f
            .iter()
            .filter(|x| x.rule_id == "DKR015")
            .map(|x| &content[x.start_offset..x.end_offset])
            .collect();
        assert_eq!(dkr015, vec!["n8n-bad"]);
        let bad = find(&f, "DKR015");
        assert_eq!(
            bad.quick_fix.as_ref().unwrap().replacement,
            "\n    environment:\n      N8N_ENCRYPTION_KEY: \"${N8N_ENCRYPTION_KEY:?required}\""
        );
        // Merged images are not checked for DKR004 (only the service's own `image:` pair).
        assert!(!f.iter().any(|x| x.rule_id == "DKR004"));
    }

    #[test]
    fn aliases_are_not_treated_as_maps_like_ts() {
        // `environment: *env` is an Alias node in the `yaml` model: no entry checks, DKR015 fires
        // with the "Add environment block" quick fix, and the merged key is not seen.
        let content = "x-env: &env\n  N8N_ENCRYPTION_KEY: abcdefghijkl\nservices:\n  n8n:\n    image: n8nio/n8n:1.0.0\n    environment: *env\n";
        let f = audit_docker_compose("compose.yml", content);
        let dkr015 = find(&f, "DKR015");
        assert_eq!(
            dkr015.quick_fix.as_ref().unwrap().title,
            "Add environment block with N8N_ENCRYPTION_KEY"
        );
        assert!(!f.iter().any(|x| x.rule_id == "DKR009"));
    }

    #[test]
    fn n8n_detection_by_service_name() {
        let content = "services:\n  n8n_main:\n    build: .\n  n8n-runner-1:\n    build: .\n  n8n-db:\n    build: .\n";
        let f = audit_docker_compose("compose.yml", content);
        let dkr015: Vec<&str> = f
            .iter()
            .filter(|x| x.rule_id == "DKR015")
            .map(|x| &content[x.start_offset..x.end_offset])
            .collect();
        assert_eq!(dkr015, vec!["n8n_main"]);
    }

    #[test]
    fn offsets_are_utf16_with_non_ascii_content() {
        let content = "# café 😀\nservices:\n  wéb:\n    image: \"nginx:latest\"\n    privileged: true\n";
        let f = audit_docker_compose("compose.yml", content);
        let dkr004 = find(&f, "DKR004");
        assert_eq!(slice16(content, dkr004.start_offset, dkr004.end_offset), "\"nginx:latest\"");
        let dkr002 = find(&f, "DKR002");
        assert_eq!(slice16(content, dkr002.start_offset, dkr002.end_offset), "true");
        let dkr007 = find(&f, "DKR007");
        assert_eq!(slice16(content, dkr007.start_offset, dkr007.end_offset), "wéb");
        assert_eq!(dkr007.message, "Service 'wéb' is missing a healthcheck definition.");
    }

    #[test]
    fn port_mapping_parser_matches_js_number_semantics() {
        let p = parse_port_mapping("0.0.0.0:5432:5432/TCP");
        assert_eq!(p.host_ip.as_deref(), Some("0.0.0.0"));
        assert_eq!((p.host_port, p.container_port), (Some(5432.0), Some(5432.0)));
        let p = parse_port_mapping("8000-8010:80");
        assert_eq!((p.host_port, p.container_port), (None, Some(80.0)));
        let p = parse_port_mapping(":5432");
        assert_eq!(p.host_port, Some(0.0));
        assert!(is_sensitive_host_path("/etc/"));
        assert!(is_sensitive_host_path("/home/u/.kube/config"));
        assert!(!is_sensitive_host_path("./data"));
    }

    #[test]
    fn dot_env_rules() {
        let content = "# comment\nexport NODE_TLS_REJECT_UNAUTHORIZED=0\nLD_PRELOAD=/tmp/x.so\nHOST=\"0.0.0.0\"\nDB_PASSWORD=hunter2hunter2 # inline\nAPI_KEY=${API_KEY}\nCRLF_SECRET=supersecretvalue\r\n";
        let f = audit_dot_env(".env", content);
        assert_eq!(ids(&f), vec!["DKR016", "MCP018", "MCP006", "DKR009"]);
        assert_eq!(
            f[0].message,
            ".env weakens transport/cookie security with NODE_TLS_REJECT_UNAUTHORIZED=0."
        );
        assert_eq!(
            f[3].message,
            ".env hardcodes DB_PASSWORD value in 'DB_PASSWORD'. Replace with ${DB_PASSWORD} secret injection."
        );
        assert_eq!(&content[f[3].start_offset..f[3].end_offset], "hunter2hunter2 # inline");
    }
}
