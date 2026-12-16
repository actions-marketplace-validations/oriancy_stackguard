use crate::engine::text_utils::LineIndex;
use crate::rules::catalog::get_rule;
use crate::types::{Finding, QuickFixEdit};

pub struct FindingParams<'a> {
    pub rule_id: &'a str,
    pub file_path: &'a str,
    pub line_index: &'a LineIndex<'a>,
    pub start_offset: usize,
    pub end_offset: usize,
    pub message: Option<String>,
    pub quick_fix: Option<QuickFixEdit>,
}

pub fn make_finding(params: FindingParams<'_>) -> Finding {
    let rule = get_rule(params.rule_id)
        .unwrap_or_else(|| panic!("Unknown StackGuard rule ID: {}", params.rule_id));
    let end_off = params.end_offset.max(params.start_offset);
    let (line, column) = params.line_index.position_at(params.start_offset);
    let (end_line, end_column) = params.line_index.position_at(end_off);
    let message = params
        .message
        .unwrap_or_else(|| format!("{}: {}", rule.title, rule.description));

    Finding {
        rule_id: rule.id.clone(),
        category: rule.category,
        severity: rule.severity,
        tier: rule.tier,
        message,
        file_path: params.file_path.to_string(),
        line,
        column,
        end_line,
        end_column,
        start_offset: params.start_offset,
        end_offset: params.end_offset,
        snippet: params
            .line_index
            .snippet_at(params.start_offset, params.end_offset),
        remediation: rule.remediation.clone(),
        compliance: rule.compliance.clone(),
        quick_fix: params.quick_fix,
    }
}
