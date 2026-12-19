//! `JUnit` XML output: one failing test case per finding, for CI that already
//! displays test results.

use std::fmt::Write as _;

use plut_core::Finding;

/// Render findings as a `JUnit` test suite.
#[must_use]
pub fn render(findings: &[Finding]) -> String {
    let count = findings.len();
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"plut\" tests=\"{count}\" failures=\"{count}\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"plut\" tests=\"{count}\" failures=\"{count}\">"
    );

    for finding in findings {
        let path = finding.path.to_string_lossy();
        let _ = writeln!(
            out,
            "    <testcase name=\"{}\" classname=\"{}\" file=\"{}\" line=\"{}\">",
            escape(&finding.rule),
            escape(&path),
            escape(&path),
            finding.line
        );
        let _ = writeln!(
            out,
            "      <failure message=\"{}\">{}</failure>",
            escape(&finding.message),
            escape(&format!("{}:{}:{}", path, finding.line, finding.column))
        );
        let _ = writeln!(out, "    </testcase>");
    }

    let _ = writeln!(out, "  </testsuite>");
    let _ = writeln!(out, "</testsuites>");
    out
}

/// XML text and attribute escaping for the five predefined entities.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use plut_core::{Finding, Severity};

    use super::render;

    #[test]
    fn a_finding_is_a_failing_case() {
        let finding = Finding {
            rule: "GB101".to_owned(),
            severity: Severity::Warning,
            path: "src/Shop.server.luau".into(),
            line: 4,
            column: 2,
            message: "a <client> value".to_owned(),
            ..Finding::default()
        };
        let text = render(&[finding]);
        assert!(text.contains("tests=\"1\" failures=\"1\""));
        assert!(text.contains("<failure message=\"a &lt;client&gt; value\">"));
        assert!(text.contains("file=\"src/Shop.server.luau\" line=\"4\""));
    }

    #[test]
    fn an_empty_scan_is_a_clean_suite() {
        let text = render(&[]);
        assert!(text.contains("tests=\"0\" failures=\"0\""));
    }
}
