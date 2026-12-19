//! Code Climate output: the JSON issue array GitLab Code Quality and many CI
//! dashboards read.

use plut_core::{Finding, Severity};
use serde_json::{Value, json};

/// Render findings as Code Climate issues.
#[must_use]
pub fn render(findings: &[Finding]) -> String {
    let items: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "type": "issue",
                "check_name": finding.rule,
                "description": finding.message,
                "categories": ["Security"],
                "severity": severity(finding.severity),
                "fingerprint": crate::fingerprint(finding),
                "location": {
                    "path": finding.path.to_string_lossy(),
                    "lines": { "begin": finding.line, "end": finding.line },
                },
            })
        })
        .collect();

    serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".to_owned())
}

const fn severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "critical",
        Severity::Warning => "major",
        Severity::Info => "minor",
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{Finding, Severity};

    use super::render;

    #[test]
    fn a_finding_is_a_security_issue() {
        let finding = Finding {
            rule: "GB201".to_owned(),
            severity: Severity::Error,
            path: "src/Admin.server.luau".into(),
            line: 9,
            message: "loadstring".to_owned(),
            ..Finding::default()
        };
        let text = render(&[finding]);
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(document[0]["type"], "issue");
        assert_eq!(document[0]["severity"], "critical");
        assert_eq!(document[0]["categories"][0], "Security");
        assert_eq!(document[0]["location"]["lines"]["begin"].as_u64(), Some(9));
    }
}
