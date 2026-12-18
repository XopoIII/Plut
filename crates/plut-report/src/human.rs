//! Plain-text findings. The span is resolved to a line and column when the finding is
//! built, so this module never needs the source.

use std::fmt::Write;

use plut_core::{Finding, TraceStep, TraceStepKind};

use crate::style::{Role, Theme};

/// How many trace steps the terminal shows before it summarizes the rest.
const MAX_TRACE_STEPS: usize = 5;

/// Render findings, one block each. Returns an empty string when there is nothing to say.
#[must_use]
pub fn render(findings: &[Finding]) -> String {
    render_with(findings, Theme::plain())
}

/// Render findings painted for a terminal.
///
/// The text is identical to [`render`]; only the colour changes.
#[must_use]
pub fn render_with(findings: &[Finding], theme: Theme) -> String {
    let mut out = String::new();

    for finding in findings {
        let _ = writeln!(
            out,
            "{}[{}] {}",
            theme.paint(
                Role::of_severity(finding.severity),
                true,
                finding.severity.as_str()
            ),
            theme.paint(Role::Accent, true, &finding.rule),
            theme.paint(
                Role::Muted,
                false,
                &format!(
                    "{}:{}:{}",
                    finding.path.display(),
                    finding.line,
                    finding.column
                )
            )
        );
        let _ = writeln!(out, "  {}", finding.message);
        render_trace(&mut out, finding, theme);

        for (label, value) in [
            ("help", &finding.help),
            ("exploit", &finding.exploit),
            ("remediation", &finding.remediation),
        ] {
            if let Some(value) = value {
                let _ = writeln!(
                    out,
                    "  {} {}",
                    theme.paint(Role::Accent, false, &format!("{label}:")),
                    theme.paint(Role::Muted, false, value)
                );
            }
        }

        out.push('\n');
    }

    out
}

/// The source-to-sink path, compact: one line per step, the first few only.
fn render_trace(out: &mut String, finding: &Finding, theme: Theme) {
    if finding.trace.is_empty() {
        return;
    }

    let _ = writeln!(out, "  {}", theme.paint(Role::Accent, false, "trace:"));

    for (index, step) in finding.trace.iter().take(MAX_TRACE_STEPS).enumerate() {
        let arrow = if index == 0 { "  " } else { "->" };
        let _ = writeln!(
            out,
            "    {} {} {}",
            theme.paint(Role::Muted, false, arrow),
            theme.paint(
                role(step.kind),
                step.kind == TraceStepKind::Sink,
                &step.label
            ),
            theme.paint(Role::Faint, false, &location(step))
        );
    }

    let hidden = finding.trace.len().saturating_sub(MAX_TRACE_STEPS);
    if hidden > 0 {
        let _ = writeln!(
            out,
            "    {}",
            theme.paint(Role::Faint, false, &format!("... {hidden} more"))
        );
    }
}

fn location(step: &TraceStep) -> String {
    format!("{}:{}:{}", step.path.display(), step.line, step.column)
}

const fn role(kind: TraceStepKind) -> Role {
    match kind {
        TraceStepKind::Source => Role::Warn,
        TraceStepKind::Propagation => Role::Text,
        TraceStepKind::Sanitizer => Role::Info,
        TraceStepKind::Sink => Role::Err,
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{Finding, Severity, Span, TraceStep, TraceStepKind};

    use super::{render, render_with};
    use crate::style::Theme;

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
    fn the_styled_block_keeps_the_plain_text() {
        let finding = Finding {
            rule: "GB101".to_owned(),
            severity: Severity::Warning,
            path: "Shop.server.luau".into(),
            line: 12,
            column: 2,
            message: "the client value reaches the write".to_owned(),
            help: Some("Decide on the server.".to_owned()),
            ..Default::default()
        };

        assert_eq!(
            render_with(std::slice::from_ref(&finding), Theme::plain()),
            render(std::slice::from_ref(&finding))
        );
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

    #[test]
    fn renders_the_trace_when_one_is_present() {
        let finding = Finding {
            rule: "GB103".to_owned(),
            severity: Severity::Warning,
            path: "Shop.server.luau".into(),
            line: 7,
            column: 2,
            message: "a client value reaches a write".to_owned(),
            trace: vec![
                TraceStep {
                    kind: TraceStepKind::Source,
                    path: "Shop.server.luau".into(),
                    line: 3,
                    column: 2,
                    span: Span::new(10, 20),
                    label: "parameter 'price'".to_owned(),
                },
                TraceStep {
                    kind: TraceStepKind::Propagation,
                    path: "Util.luau".into(),
                    line: 5,
                    column: 10,
                    span: Span::new(30, 40),
                    label: "local 'value'".to_owned(),
                },
                TraceStep {
                    kind: TraceStepKind::Sink,
                    path: "Shop.server.luau".into(),
                    line: 7,
                    column: 2,
                    span: Span::new(50, 60),
                    label: "DataStore.SetAsync".to_owned(),
                },
            ],
            ..Default::default()
        };

        let text = render(&[finding]);
        assert!(text.contains("trace:"));
        assert!(text.contains("parameter 'price'"));
        assert!(text.contains("-> local 'value'"));
        assert!(text.contains("DataStore.SetAsync"));
        assert!(text.contains("Util.luau:5:10"));
    }
}
