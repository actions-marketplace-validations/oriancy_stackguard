use serde_json::Value;
use stackguard::engine::auditor::audit_content;
use stackguard::types::AuditOptions;
use std::fs;

#[test]
fn parity_74_rules_matrix_against_typescript_golden() {
    let golden_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../rules-matrix-golden.json");
    let raw = fs::read_to_string(golden_path)
        .expect("rules-matrix-golden.json must exist");
    let cases: Vec<Value> = serde_json::from_str(&raw).expect("valid golden json");
    assert_eq!(cases.len(), 74, "Expected all 74 rules in golden matrix");

    let mut mismatches = Vec::new();

    for case in &cases {
        let rule_id = case["ruleId"].as_str().unwrap();
        let file_path = case["filePath"].as_str().unwrap();
        let content = case["content"].as_str().unwrap();
        let expected = &case["expected"];

        let actual = audit_content(
            file_path,
            content,
            &AuditOptions {
                pro_enabled: true,
                disabled_rules: Vec::new(),
                minimum_severity: None,
            },
        );
        let mut actual_val = serde_json::to_value(&actual).unwrap();
        if let Some(obj) = actual_val.as_object_mut() {
            obj.remove("durationMs");
        }

        if &actual_val != expected {
            let exp_f = expected["findings"].as_array().unwrap();
            let act_f = actual_val["findings"].as_array().unwrap();
            let exp_ids: Vec<_> = exp_f
                .iter()
                .map(|f| {
                    format!(
                        "{}@L{}:{}",
                        f["ruleId"].as_str().unwrap_or("?"),
                        f["line"],
                        f["column"]
                    )
                })
                .collect();
            let act_ids: Vec<_> = act_f
                .iter()
                .map(|f| {
                    format!(
                        "{}@L{}:{}",
                        f["ruleId"].as_str().unwrap_or("?"),
                        f["line"],
                        f["column"]
                    )
                })
                .collect();

            let mut detail = format!(
                "[{rule_id}] score exp={} act={} | findings exp={exp_ids:?} act={act_ids:?}",
                expected["score"], actual_val["score"]
            );
            for i in 0..exp_f.len().max(act_f.len()) {
                if exp_f.get(i) != act_f.get(i) {
                    detail.push_str(&format!(
                        "\n  first diff[{i}]:\n    EXP: {}\n    ACT: {}",
                        exp_f.get(i).map(Value::to_string).unwrap_or_default(),
                        act_f.get(i).map(Value::to_string).unwrap_or_default()
                    ));
                    break;
                }
            }
            mismatches.push(detail);
        }
    }

    assert!(
        mismatches.is_empty(),
        "74-rule parity mismatches ({}/74 failed):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}
