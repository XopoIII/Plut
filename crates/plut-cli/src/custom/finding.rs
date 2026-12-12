//! Turn the runner's JSON back into findings.

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_core::{Confidence, Finding, Project, Severity, Span, Target};
use serde_json::Value;

use super::manifest::PROTOCOL;

pub(super) const MAX_REPORTED_ERRORS: usize = 10;

/// What one runtime invocation produced: findings, and how many per-file errors the
/// runner reported. A caller that must not ignore errors (the rule tests) reads the count.
pub(crate) struct ScanOutput {
    pub(crate) findings: Vec<Finding>,
    pub(crate) errors: usize,
}

/// Parse a scan output: the last non-empty line is the JSON document.
pub(super) fn parse(
    project: &Project,
    targets: &[Target],
    stdout: &str,
) -> Result<ScanOutput, String> {
    let document = document(stdout)?;
    check_protocol(&document)?;

    let mut findings = Vec::new();
    let mut errors = Vec::new();

    for error in document
        .get("errors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let path = error.get("path").and_then(Value::as_str).unwrap_or("-");
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        errors.push(format!("{path}: {message}"));
    }

    let mut cache = BTreeMap::new();
    for value in document
        .get("findings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        match finding_from(project, targets, &mut cache, value) {
            Ok(finding) => findings.push(finding),
            Err(message) => errors.push(message),
        }
    }

    let count = errors.len();
    report(&errors);
    Ok(ScanOutput {
        findings,
        errors: count,
    })
}

/// The JSON document the runner printed last.
pub(super) fn document(stdout: &str) -> Result<Value, String> {
    let last = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or("custom rule runner produced no output")?;
    let mut document: Value = serde_json::from_str(last)
        .map_err(|error| format!("custom rule output is not JSON: {error}"))?;
    normalize_arrays(&mut document);
    Ok(document)
}

/// Lune's JSON encoder writes an empty Luau table as `{}`, even when the field is a list.
/// Normalize the known list fields so the report is valid JSON for consumers.
fn normalize_arrays(document: &mut Value) {
    let Some(object) = document.as_object_mut() else {
        return;
    };
    for key in ["findings", "rules", "errors", "skipped"] {
        let is_empty_object = object
            .get(key)
            .and_then(Value::as_object)
            .is_some_and(serde_json::Map::is_empty);
        if is_empty_object {
            object.insert(key.to_owned(), Value::Array(Vec::new()));
        }
    }
}

/// A runner older or newer than the protocol this build expects is a hard error: silently
/// interpreting a different shape would report nonsense.
pub(super) fn check_protocol(document: &Value) -> Result<(), String> {
    let protocol = document
        .get("protocol")
        .and_then(Value::as_u64)
        .ok_or("custom rule runner did not report a protocol version")?;
    if protocol != PROTOCOL {
        return Err(format!(
            "custom rule runner speaks protocol {protocol}, but plut expects {PROTOCOL}; update `luneblox`"
        ));
    }
    Ok(())
}

fn finding_from(
    project: &Project,
    targets: &[Target],
    cache: &mut BTreeMap<PathBuf, Option<String>>,
    value: &Value,
) -> Result<Finding, String> {
    let rule = text(value, "rule").ok_or("finding without a rule id")?;
    let relative = text(value, "path").ok_or("finding without a path")?;
    let file = project
        .files
        .iter()
        .find(|file| file.relative.to_string_lossy() == relative)
        .ok_or_else(|| format!("{relative}: unknown file"))?;
    let line =
        number(value, "line").ok_or_else(|| format!("{relative}: finding without a line"))?;
    let column = number(value, "column").unwrap_or(1);
    let message =
        text(value, "message").ok_or_else(|| format!("{relative}: finding without a message"))?;
    let help = text(value, "help").map(str::to_owned);

    let source = cache
        .entry(file.relative.clone())
        .or_insert_with(|| std::fs::read_to_string(&file.path).ok());
    let span = source
        .as_deref()
        .map_or_else(|| Span::new(0, 0), |source| span_for(source, line, column));

    Ok(Finding {
        rule: rule.to_owned(),
        namespace: plut_core::Namespace::Custom,
        targets: targets.to_vec(),
        severity: severity(text(value, "severity")),
        confidence: confidence(text(value, "confidence")),
        cwe: number(value, "cwe").and_then(|cwe| u32::try_from(cwe).ok()),
        path: file.relative.clone(),
        line,
        column,
        span,
        message: message.to_owned(),
        help,
        ..Default::default()
    })
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn number(value: &Value, key: &str) -> Option<usize> {
    usize::try_from(value.get(key)?.as_u64()?).ok()
}

fn severity(value: Option<&str>) -> Severity {
    match value {
        Some("info") => Severity::Info,
        Some("error") => Severity::Error,
        _ => Severity::Warning,
    }
}

fn confidence(value: Option<&str>) -> Confidence {
    match value {
        Some("low") => Confidence::Low,
        Some("high") => Confidence::High,
        _ => Confidence::Medium,
    }
}

/// The byte span of a one-based line and column. A column past the end of the line is
/// clamped to it, and a line past the end of the file maps to the end of the file, so a
/// slightly wrong finding still has a stable baseline fingerprint.
pub(super) fn span_for(source: &str, line: usize, column: usize) -> Span {
    let mut start = 0;
    let mut current = 1;
    for (offset, byte) in source.bytes().enumerate() {
        if current >= line {
            break;
        }
        if byte == b'\n' {
            current += 1;
            start = offset + 1;
        }
    }

    if line > current {
        return Span::new(source.len(), source.len());
    }

    let line_end = source[start..]
        .find('\n')
        .map_or(source.len(), |offset| start + offset);
    let start = (start + column.saturating_sub(1)).min(line_end);
    Span::new(start, start)
}

fn report(errors: &[String]) {
    for error in errors.iter().take(MAX_REPORTED_ERRORS) {
        crate::color::report_error(format_args!("custom rule: {error}"));
    }
    if errors.len() > MAX_REPORTED_ERRORS {
        crate::color::report_error(format_args!(
            "custom rule: {} more errors",
            errors.len() - MAX_REPORTED_ERRORS
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::{document, normalize_arrays};

    #[test]
    fn an_empty_list_becomes_an_array() {
        let document = document(r#"{"protocol":2,"errors":{},"findings":{}}"#).expect("a document");
        assert!(document["errors"].is_array());
        assert!(document["findings"].is_array());
    }

    #[test]
    fn a_non_empty_list_is_untouched() {
        let mut value = serde_json::json!({ "errors": [{"path": "x"}] });
        normalize_arrays(&mut value);
        assert_eq!(value["errors"].as_array().expect("an array").len(), 1);
    }
}
