//! Per-file findings that do not need a parsed AST: Blink IDL checks and GB000.

use std::collections::BTreeMap;

use plut_core::{Finding, Severity, SourceFile, Span};

pub(super) fn blink(
    file: &SourceFile,
    source: &str,
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for rule in plut_rules::idl::rules() {
        let enabled = match switches.get(rule.meta.id).map(String::as_str) {
            Some("off") => false,
            Some("on") => true,
            _ => rule.meta.default_enabled,
        };
        if !enabled {
            continue;
        }
        out.extend(plut_rules::idl::check(&file.relative, rule.meta, source));
    }
    out
}

pub(super) fn unreadable(path: &std::path::Path, error: &std::io::Error) -> Finding {
    Finding {
        rule: "GB000".to_owned(),
        severity: Severity::Error,
        path: path.to_path_buf(),
        line: 0,
        column: 0,
        span: Span::new(0, 0),
        message: format!("file could not be read: {error}"),
        help: None,
        ..Default::default()
    }
}

pub(super) fn unparseable(path: &std::path::Path, error: &plut_syntax::ParseError) -> Finding {
    Finding {
        rule: "GB000".to_owned(),
        severity: Severity::Error,
        path: path.to_path_buf(),
        line: 0,
        column: 0,
        span: Span::new(0, 0),
        message: format!("file could not be parsed: {error}"),
        help: Some(
            "A file that does not parse is not analyzed. Fix the syntax, then re-run.".to_owned(),
        ),
        ..Default::default()
    }
}
