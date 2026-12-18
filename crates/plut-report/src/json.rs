//! JSON output. Stable schema, versioned, one object per finding plus a summary.

use plut_core::Finding;
use serde_json::{Value, json};

/// The schema version. Bumped only on a breaking change.
pub const SCHEMA: u32 = 2;

/// Render findings as JSON.
pub fn render(files: usize, findings: &[Finding]) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&document(files, findings))
}

/// The same document as a value, for callers that embed it.
pub fn document(files: usize, findings: &[Finding]) -> Value {
    json!({
        "schema": SCHEMA,
        "files": files,
        "findings": findings_value(findings),
    })
}

/// The findings with the fingerprint the triage file and SARIF share.
fn findings_value(findings: &[Finding]) -> Vec<Value> {
    findings
        .iter()
        .map(|finding| {
            let mut value = serde_json::to_value(finding).unwrap_or(Value::Null);
            if let (Some(hash), Some(object)) = (&finding.context_hash, value.as_object_mut()) {
                object.insert("fingerprint".to_owned(), Value::String(hash.clone()));
            }
            value
        })
        .collect()
}

/// The same document with extra top-level fields, such as the Studio context.
pub fn document_with(files: usize, findings: &[Finding], extra: Value) -> Value {
    let mut document = document(files, findings);

    if let (Some(object), Some(extra)) = (document.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            object.insert(key.clone(), value.clone());
        }
    }

    document
}

/// Render the document with extra top-level fields.
pub fn render_with(
    files: usize,
    findings: &[Finding],
    extra: Value,
) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&document_with(files, findings, extra))
}

#[cfg(test)]
mod tests {
    use plut_core::Finding;

    use super::document;

    #[test]
    fn a_finding_with_a_context_hash_carries_its_fingerprint() {
        let finding = Finding {
            rule: "GB101".to_owned(),
            context_hash: Some("abc".to_owned()),
            ..Finding::default()
        };
        let document = document(1, &[finding]);
        assert_eq!(document["findings"][0]["fingerprint"], "abc");
    }

    #[test]
    fn a_finding_without_a_hash_has_no_fingerprint() {
        let document = document(1, &[Finding::default()]);
        assert!(document["findings"][0].get("fingerprint").is_none());
    }
}
