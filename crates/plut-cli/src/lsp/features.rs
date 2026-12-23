//! Hover and code actions for the stdio language server.

use std::collections::BTreeMap;

use plut_core::Finding;
use plut_syntax::ParsedFile;
use serde_json::{Value, json};

use super::workspace::Workspace;
use super::{Document, diagnostic, finding_range, range_of};

/// Hover on a finding: the rule, its severity and the documentation link.
pub(super) fn hover(
    documents: &BTreeMap<String, Document>,
    request: &Value,
    workspace: Option<&Workspace>,
) -> Value {
    let Some(document) = request_document(documents, request) else {
        return Value::Null;
    };
    let Some((line, character)) = request_position(request) else {
        return Value::Null;
    };
    let Ok(parsed) = ParsedFile::parse(&document.text) else {
        return Value::Null;
    };
    let offset = offset_at(&document.text, line, character);
    let Some(finding) = document
        .findings(&parsed, workspace)
        .into_iter()
        .find(|finding| {
            finding.span.start <= offset && offset < finding.span.end.max(finding.span.start + 1)
        })
    else {
        return Value::Null;
    };

    let summary = plut_rules::all_meta()
        .into_iter()
        .find(|meta| meta.id == finding.rule)
        .map_or("", |meta| meta.summary);
    let url = format!(
        "https://xopoiii.github.io/Plut/rules/{}/",
        finding.rule.to_ascii_lowercase()
    );

    json!({
        "contents": {
            "kind": "markdown",
            "value": format!(
                "**{}** `{}`\n\n{summary}\n\n[Rule documentation]({url})",
                finding.rule,
                finding.severity.as_str()
            )
        },
        "range": finding_range(&document.text, &parsed, &finding),
    })
}

/// Quick fixes for the findings that overlap the requested range.
pub(super) fn code_actions(
    documents: &BTreeMap<String, Document>,
    request: &Value,
    workspace: Option<&Workspace>,
) -> Value {
    let Some(document) = request_document(documents, request) else {
        return json!([]);
    };
    let Ok(parsed) = ParsedFile::parse(&document.text) else {
        return json!([]);
    };
    let range = request_range(&document.text, request);

    let actions: Vec<Value> = document
        .findings(&parsed, workspace)
        .iter()
        .filter(|finding| !finding.edits.is_empty())
        .filter(|finding| match range {
            Some((start, end)) => finding.span.start < end && start < finding.span.end,
            None => true,
        })
        .map(|finding| action(document, &parsed, finding))
        .collect();

    Value::Array(actions)
}

fn action(document: &Document, parsed: &ParsedFile, finding: &Finding) -> Value {
    let edits: Vec<Value> = finding
        .edits
        .iter()
        .map(|edit| {
            json!({
                "range": range_of(&document.text, parsed, edit.start, edit.end),
                "newText": edit.replacement,
            })
        })
        .collect();
    let safety = match finding.fix_safety {
        Some(plut_core::FixSafety::Safe) => "safe",
        Some(plut_core::FixSafety::Migration) => "migration",
        Some(plut_core::FixSafety::ReviewRequired) | None => "review",
    };

    json!({
        "title": format!("Plut {} ({safety}): {}", finding.rule, finding.message),
        "kind": if safety == "safe" { "quickfix" } else { "refactor.rewrite" },
        "diagnostics": [diagnostic(&document.text, parsed, finding)],
        "edit": { "changes": { document.uri.clone(): edits } },
    })
}

fn request_document<'a>(
    documents: &'a BTreeMap<String, Document>,
    request: &Value,
) -> Option<&'a Document> {
    let uri = request
        .get("params")?
        .get("textDocument")?
        .get("uri")?
        .as_str()?;
    documents.get(uri)
}

fn request_position(request: &Value) -> Option<(usize, usize)> {
    let position = request.get("params")?.get("position")?;
    Some((
        usize::try_from(position.get("line")?.as_u64()?).ok()?,
        usize::try_from(position.get("character")?.as_u64()?).ok()?,
    ))
}

fn request_range(source: &str, request: &Value) -> Option<(usize, usize)> {
    let range = request.get("params")?.get("range")?;
    let point = |value: &Value| -> Option<usize> {
        let line = usize::try_from(value.get("line")?.as_u64()?).ok()?;
        let character = usize::try_from(value.get("character")?.as_u64()?).ok()?;
        Some(offset_at(source, line, character))
    };
    Some((point(range.get("start")?)?, point(range.get("end")?)?))
}

/// A byte offset from an LSP position, counting UTF-16 units.
pub(super) fn offset_at(source: &str, line: usize, character: usize) -> usize {
    let mut offset = 0;
    for (index, text) in source.split_inclusive('\n').enumerate() {
        if index == line {
            let mut utf16 = 0;
            for (byte, character_text) in text.char_indices() {
                if utf16 >= character {
                    return offset + byte;
                }
                utf16 += character_text.len_utf16();
            }
            return offset + text.len();
        }
        offset += text.len();
    }
    source.len()
}
