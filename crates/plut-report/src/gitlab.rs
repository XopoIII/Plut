//! GitLab SAST output: the JSON array GitLab's security dashboard reads.

use plut_core::{Finding, Severity};
use serde_json::{Value, json};

/// Render findings as a GitLab SAST report.
#[must_use]
pub fn render(findings: &[Finding]) -> String {
    let items: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "description": finding.message,
                "check_name": finding.rule,
                "fingerprint": crate::fingerprint(finding),
                "severity": severity(finding.severity),
                "location": {
                    "file": finding.path.to_string_lossy(),
                    "start_line": finding.line,
                    "end_line": finding.line,
                },
            })
        })
        .collect();

    serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".to_owned())
}

const fn severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "High",
        Severity::Warning => "Medium",
        Severity::Info => "Low",
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{Finding, Severity};

    use super::render;

    #[test]
    fn a_finding_carries_its_location_and_severity() {
        let finding = Finding {
            rule: "GB101".to_owned(),
            severity: Severity::Warning,
            path: "src/Shop.server.luau".into(),
            line: 4,
            message: "a client value reaches a write".to_owned(),
            ..Finding::default()
        };
        let text = render(&[finding]);
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(document[0]["check_name"], "GB101");
        assert_eq!(document[0]["severity"], "Medium");
        assert_eq!(document[0]["location"]["start_line"].as_u64(), Some(4));
        assert_eq!(document[0]["location"]["file"], "src/Shop.server.luau");
    }
}
