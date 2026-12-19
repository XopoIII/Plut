//! `SonarQube` generic issue output: the JSON document `sonar-scanner` imports.

use plut_core::{Finding, Severity};
use serde_json::{Value, json};

/// Render findings as `SonarQube` generic issues.
#[must_use]
pub fn render(findings: &[Finding]) -> String {
    let issues: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "engineId": "plut",
                "ruleId": finding.rule,
                "severity": severity(finding.severity),
                "type": "VULNERABILITY",
                "primaryLocation": {
                    "message": finding.message,
                    "filePath": finding.path.to_string_lossy(),
                    "textRange": {
                        "startLine": finding.line,
                        "endLine": finding.line,
                        "startColumn": finding.column.saturating_sub(1),
                    },
                },
            })
        })
        .collect();

    serde_json::to_string_pretty(&json!({ "issues": issues }))
        .unwrap_or_else(|_| "{\"issues\":[]}".to_owned())
}

const fn severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "CRITICAL",
        Severity::Warning => "MAJOR",
        Severity::Info => "MINOR",
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{Finding, Severity};

    use super::render;

    #[test]
    fn a_finding_is_a_vulnerability() {
        let finding = Finding {
            rule: "GB103".to_owned(),
            severity: Severity::Warning,
            path: "src/Shop.server.luau".into(),
            line: 4,
            column: 2,
            message: "a client value crosses a module".to_owned(),
            ..Finding::default()
        };
        let text = render(&[finding]);
        let document: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(document["issues"][0]["type"], "VULNERABILITY");
        assert_eq!(document["issues"][0]["severity"], "MAJOR");
        assert_eq!(
            document["issues"][0]["primaryLocation"]["textRange"]["startLine"].as_u64(),
            Some(4)
        );
        assert_eq!(
            document["issues"][0]["primaryLocation"]["textRange"]["startColumn"].as_u64(),
            Some(1)
        );
    }
}
