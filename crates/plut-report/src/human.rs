//! Plain-text findings. The span is resolved to a line and column when the finding is
//! built, so this module never needs the source.

use std::fmt::Write;

use plut_core::Finding;

/// Render findings, one block each. Returns an empty string when there is nothing to say.
#[must_use]
pub fn render(findings: &[Finding]) -> String {
    let mut out = String::new();

    for finding in findings {
        let _ = writeln!(
            out,
            "{}[{}] {}:{}:{}",
            finding.severity.as_str(),
            finding.rule,
            finding.path.display(),
            finding.line,
            finding.column
        );
        let _ = writeln!(out, "  {}", finding.message);

        if let Some(help) = &finding.help {
            let _ = writeln!(out, "  help: {help}");
        }
        if let Some(exploit) = &finding.exploit {
            let _ = writeln!(out, "  exploit: {exploit}");
        }
        if let Some(remediation) = &finding.remediation {
            let _ = writeln!(out, "  remediation: {remediation}");
        }

        out.push('\n');
    }

    out
}

#[cfg(test)]
mod tests {
    use plut_core::{Finding, Severity, Span};

    use super::render;

    #[test]
    fn renders_one_block() {
        let finding = Finding {
            rule: "GB201".to_owned(),
            severity: Severity::Error,
            path: "src/Admin.server.luau".into(),
            line: 12,
            column: 5,
            span: Span::new(120, 140),
            message: "loadstring is called with a string built at runtime".to_owned(),
            help: Some("Remove it.".to_owned()),
            ..Default::default()
        };

        assert_eq!(
            render(&[finding]),
            "error[GB201] src/Admin.server.luau:12:5\n  \
             loadstring is called with a string built at runtime\n  help: Remove it.\n\n"
        );
    }

    #[test]
    fn renders_nothing_as_an_empty_string() {
        assert_eq!(render(&[]), "");
    }
    #[test]
    fn renders_the_structured_remediation() {
        let finding = Finding {
            rule: "GB110".to_owned(),
            severity: Severity::Warning,
            path: "Shop.server.luau".into(),
            line: 4,
            column: 2,
            span: Span::new(20, 30),
            message: "a number reaches DataStore".to_owned(),
            help: None,
            exploit: Some("The save fails and the profile rolls back.".to_owned()),
            remediation: Some("Check NaN and infinity.".to_owned()),
            ..Default::default()
        };

        let text = render(&[finding]);
        assert!(text.contains("exploit: The save fails"));
        assert!(text.contains("remediation: Check NaN"));
    }
}
