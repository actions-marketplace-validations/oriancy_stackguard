use serde::{Deserialize, Serialize};
use std::fmt;

pub const STACKGUARD_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleCategory {
    Mcp,
    N8n,
    Docker,
    Proxy,
}

impl RuleCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::N8n => "n8n",
            Self::Docker => "docker",
            Self::Proxy => "proxy",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "mcp" => Some(Self::Mcp),
            "n8n" => Some(Self::N8n),
            "docker" => Some(Self::Docker),
            "proxy" => Some(Self::Proxy),
            _ => None,
        }
    }
}

impl fmt::Display for RuleCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetType {
    Mcp,
    N8n,
    Docker,
    Proxy,
    Unknown,
}

impl TargetType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::N8n => "n8n",
            Self::Docker => "docker",
            Self::Proxy => "proxy",
            Self::Unknown => "unknown",
        }
    }

    pub fn as_category(self) -> Option<RuleCategory> {
        match self {
            Self::Mcp => Some(RuleCategory::Mcp),
            Self::N8n => Some(RuleCategory::N8n),
            Self::Docker => Some(RuleCategory::Docker),
            Self::Proxy => Some(RuleCategory::Proxy),
            Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "error" => Some(Self::Error),
            "warning" => Some(Self::Warning),
            "info" => Some(Self::Info),
            _ => None,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleTier {
    Free,
    Pro,
}

impl RuleTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Pro => "pro",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "free" => Some(Self::Free),
            "pro" => Some(Self::Pro),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ComplianceMapping {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soc2: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iso27001: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dora: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleDefinition {
    pub id: String,
    pub title: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub tier: RuleTier,
    pub description: String,
    pub remediation: String,
    pub compliance: ComplianceMapping,
    pub help_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickFixEdit {
    pub title: String,
    pub start_offset: usize,
    pub end_offset: usize,
    pub replacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub rule_id: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub tier: RuleTier,
    pub message: String,
    pub file_path: String,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
    pub start_offset: usize,
    pub end_offset: usize,
    pub snippet: String,
    pub remediation: String,
    pub compliance: ComplianceMapping,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quick_fix: Option<QuickFixEdit>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    pub pro_enabled: bool,
    pub disabled_rules: Vec<String>,
    pub minimum_severity: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditResult {
    pub file_path: String,
    pub target_type: TargetType,
    pub findings: Vec<Finding>,
    pub suppressed_pro_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed_pro_rule_ids: Option<Vec<String>>,
    pub score: u32,
    pub rule_count_evaluated: usize,
    pub duration_ms: u64,
}
