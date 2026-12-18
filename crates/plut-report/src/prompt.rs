//! Agent-ready fix prompts.
//!
//! The prompt carries what a rule already knows: the location, the message, the exploit
//! scenario, the remediation and any machine-applicable edits. It is Markdown so a human
//! can read it before pasting it into an agent.

use std::fmt::Write as _;

use plut_core::Finding;

/// Render findings as one Markdown prompt an agent can act on.
#[must_use]
pub fn render(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "No findings to fix.\n".to_owned();
    }

    let mut out = String::from(
        "# Plut security findings\n\n\
         Fix the findings below in this Luau/Roblox project. Keep each change minimal, \
         do not weaken a check just to silence a rule, and rerun `plut` when you are done.\n",
    );

    for (index, finding) in findings.iter().enumerate() {
        let _ = writeln!(out, "\n## {}. {}", index + 1, finding.rule);
        write_finding(&mut out, finding);
    }

    out
}

fn write_finding(out: &mut String, finding: &Finding) {
    let _ = writeln!(
        out,
        "\n`{}:{}:{}`\n",
        finding.path.to_string_lossy(),
        finding.line,
        finding.column
    );
    let _ = writeln!(
        out,
        "{} ({}, {} confidence)\n",
        finding.message,
        finding.severity.as_str(),
        finding.confidence.as_str()
    );

    if !finding.trace.is_empty() {
        let _ = writeln!(out, "- Dataflow:");
        for (index, step) in finding.trace.iter().enumerate() {
            let _ = writeln!(
                out,
                "  {}. {} at `{}:{}:{}`",
                index + 1,
                step.label,
                step.path.to_string_lossy(),
                step.line,
                step.column
            );
        }
    }
    if let Some(exploit) = &finding.exploit {
        let _ = writeln!(out, "- Why it matters: {exploit}");
    }
    if let Some(remediation) = &finding.remediation {
        let _ = writeln!(out, "- How to fix: {remediation}");
    }
    if let Some(help) = &finding.help {
        let _ = writeln!(out, "- Hint: {help}");
    }

    if finding.edits.is_empty() {
        let _ = writeln!(
            out,
            "\nNo automatic edit: decide the change from the context above.\n"
        );
        return;
    }

    let _ = writeln!(out, "\nSuggested edits (review before applying):\n");
    for edit in &finding.edits {
        let fence = fence(&edit.replacement);
        let _ = writeln!(
            out,
            "Replace bytes {}..{} with:\n\n{fence}luau\n{}\n{fence}\n",
            edit.start, edit.end, edit.replacement
        );
    }
}

/// A code fence longer than any run of backticks in the replacement.
fn fence(text: &str) -> String {
    let mut longest = 0;
    let mut current = 0;
    for character in text.chars() {
        if character == '`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }

    "`".repeat((longest + 1).max(3))
}

#[cfg(test)]
mod tests {
    use plut_core::{Finding, FixSafety, Severity, Span, TextEdit, TraceStep, TraceStepKind};

    use super::render;

    fn finding() -> Finding {
        Finding {
            rule: "GB101".to_owned(),
            severity: Severity::Error,
            path: "src/Shop.server.luau".into(),
            line: 12,
            column: 5,
            span: Span::new(64, 80),
            message: "the client value 'price' reaches a stat write".to_owned(),
            exploit: Some("a client can set its own coins".to_owned()),
            remediation: Some("derive the price from server state".to_owned()),
            help: Some("clamp the value".to_owned()),
            edits: vec![TextEdit {
                start: 64,
                end: 80,
                replacement: "local price = item.Price".to_owned(),
            }],
            fix_safety: Some(FixSafety::ReviewRequired),
            ..Default::default()
        }
    }

    #[test]
    fn an_empty_scan_says_there_is_nothing_to_fix() {
        assert_eq!(render(&[]), "No findings to fix.\n");
    }

    #[test]
    fn a_finding_carries_its_context_and_edit() {
        let prompt = render(&[finding()]);

        assert!(prompt.contains("`src/Shop.server.luau:12:5`"));
        assert!(prompt.contains("Why it matters: a client can set its own coins"));
        assert!(prompt.contains("How to fix: derive the price from server state"));
        assert!(prompt.contains("Replace bytes 64..80"));
        assert!(prompt.contains("```luau\nlocal price = item.Price\n```"));
    }

    #[test]
    fn the_fence_grows_past_backticks_in_the_replacement() {
        let mut finding = finding();
        finding.edits[0].replacement = "local x = ```quoted```".to_owned();

        let prompt = render(&[finding]);
        assert!(prompt.contains("````luau\nlocal x = ```quoted```\n````"));
    }

    #[test]
    fn a_finding_without_an_edit_still_has_a_prompt() {
        let mut finding = finding();
        finding.edits.clear();

        let prompt = render(&[finding]);
        assert!(prompt.contains("No automatic edit"));
    }

    #[test]
    fn a_trace_becomes_a_numbered_path() {
        let mut finding = finding();
        finding.trace = vec![
            TraceStep {
                kind: TraceStepKind::Source,
                path: "src/Shop.server.luau".into(),
                line: 8,
                column: 20,
                span: Span::new(40, 50),
                label: "parameter 'price'".to_owned(),
            },
            TraceStep {
                kind: TraceStepKind::Sink,
                path: "src/Shop.server.luau".into(),
                line: 12,
                column: 5,
                span: Span::new(64, 80),
                label: "DataStore.SetAsync".to_owned(),
            },
        ];

        let prompt = render(&[finding]);
        assert!(prompt.contains("- Dataflow:"));
        assert!(prompt.contains("1. parameter 'price' at `src/Shop.server.luau:8:20`"));
        assert!(prompt.contains("2. DataStore.SetAsync at `src/Shop.server.luau:12:5`"));
    }
}
