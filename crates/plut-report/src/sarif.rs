//! SARIF 2.1.0 output, for GitHub code scanning and anything else that reads the
//! standard.

use std::collections::BTreeMap;

use plut_core::{Confidence, Finding, Severity};
use serde_json::{Value, json};

/// The SARIF schema URI.
pub const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// The name of the SARIF taxonomy that carries CWE ids.
const CWE_TAXONOMY: &str = "CWE";

/// A built-in rule description used in `tool.driver.rules`.
#[derive(Debug, Clone)]
pub struct RuleInfo {
    /// The rule id.
    pub id: String,
    /// The rule name.
    pub name: String,
    /// A one-line description.
    pub summary: String,
    /// The rule's default severity.
    pub severity: Severity,
    /// How strongly the rule believes its findings.
    pub confidence: Confidence,
    /// The CWE this rule maps to, when one applies.
    pub cwe: Option<u32>,
}

/// Render findings as a SARIF log without rule metadata.
pub fn render(findings: &[Finding]) -> Result<String, serde_json::Error> {
    render_with_rules(findings, &[])
}

/// Render findings as a SARIF log with rule metadata.
pub fn render_with_rules(
    findings: &[Finding],
    rules: &[RuleInfo],
) -> Result<String, serde_json::Error> {
    let index: BTreeMap<&str, usize> = rules
        .iter()
        .enumerate()
        .map(|(position, info)| (info.id.as_str(), position))
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|finding| result(finding, &index))
        .collect();
    let taxonomy = cwe_taxonomy(rules, findings);
    let rules: Vec<Value> = rules.iter().map(rule).collect();

    let mut run = json!({
        "tool": {
            "driver": {
                "name": "plut",
                "informationUri": "https://github.com/XopoIII/Plut",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }
        },
        "results": results,
    });
    if let Some(taxonomy) = taxonomy {
        run["taxonomies"] = json!([taxonomy]);
    }

    let document = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    });

    serde_json::to_string_pretty(&document)
}

/// The CWE taxonomy for every weakness this run mentions, in numeric order.
fn cwe_taxonomy(rules: &[RuleInfo], findings: &[Finding]) -> Option<Value> {
    let mut ids: Vec<u32> = rules
        .iter()
        .filter_map(|info| info.cwe)
        .chain(findings.iter().filter_map(|finding| finding.cwe))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return None;
    }

    let taxa: Vec<Value> = ids
        .into_iter()
        .map(|id| {
            json!({
                "id": id.to_string(),
                "name": format!("CWE-{id}"),
                "shortDescription": { "text": format!("CWE-{id}") },
                "helpUri": format!("https://cwe.mitre.org/data/definitions/{id}.html"),
            })
        })
        .collect();

    Some(json!({
        "name": CWE_TAXONOMY,
        "organization": "MITRE",
        "informationUri": "https://cwe.mitre.org/",
        "shortDescription": { "text": "Common Weakness Enumeration" },
        "taxa": taxa,
    }))
}

fn rule(info: &RuleInfo) -> Value {
    let mut properties = serde_json::Map::new();
    properties.insert(
        "confidence".to_owned(),
        Value::String(info.confidence.as_str().to_owned()),
    );
    if let Some(cwe) = info.cwe {
        properties.insert("cwe".to_owned(), Value::from(cwe));
    }

    let mut descriptor = json!({
        "id": info.id,
        "name": info.name,
        "shortDescription": { "text": info.summary },
        "helpUri": format!("https://xopoiii.github.io/Plut/rules/{}/", info.id.to_ascii_lowercase()),
        "defaultConfiguration": { "level": level(info.severity) },
        "properties": properties,
    });
    if let Some(cwe) = info.cwe {
        descriptor["relationships"] = json!([{
            "target": {
                "id": cwe.to_string(),
                "toolComponent": { "name": CWE_TAXONOMY },
            },
            "kinds": ["superset"],
        }]);
    }

    descriptor
}

fn result(finding: &Finding, rule_index: &BTreeMap<&str, usize>) -> Value {
    let mut result = serde_json::Map::new();
    result.insert("ruleId".to_owned(), json!(finding.rule));
    result.insert("level".to_owned(), json!(level(finding.severity)));
    result.insert("message".to_owned(), json!({ "text": finding.message }));
    result.insert(
        "locations".to_owned(),
        json!([{
            "physicalLocation": {
                "artifactLocation": { "uri": finding.path.to_string_lossy() },
                "region": {
                    "startLine": finding.line,
                    "startColumn": finding.column,
                    "startOffset": finding.span.start,
                    "endOffset": finding.span.end,
                }
            }
        }]),
    );

    if let Some(position) = rule_index.get(finding.rule.as_str()) {
        result.insert("ruleIndex".to_owned(), Value::from(*position));
    }
    if let Some(context) = &finding.context_hash {
        result.insert(
            "partialFingerprints".to_owned(),
            json!({
                "primaryLocationLineHash": context,
                "plut/v1": format!("{}:{}:{context}", finding.rule, finding.path.to_string_lossy()),
            }),
        );
    }
    if let Some(cwe) = finding.cwe {
        result.insert(
            "taxa".to_owned(),
            json!([{
                "id": cwe.to_string(),
                "toolComponent": { "name": CWE_TAXONOMY },
            }]),
        );
    }
    if !finding.trace.is_empty() {
        result.insert("codeFlows".to_owned(), code_flows(finding));
    }
    if !finding.edits.is_empty() {
        result.insert("fixes".to_owned(), fixes(finding));
    }

    let mut properties = serde_json::Map::new();
    properties.insert(
        "namespace".to_owned(),
        Value::String(finding.namespace.as_str().to_owned()),
    );
    properties.insert(
        "targets".to_owned(),
        Value::Array(
            finding
                .targets
                .iter()
                .map(|target| Value::String(target.as_str().to_owned()))
                .collect(),
        ),
    );
    properties.insert(
        "confidence".to_owned(),
        Value::String(finding.confidence.as_str().to_owned()),
    );
    if let Some(cwe) = finding.cwe {
        properties.insert("cwe".to_owned(), Value::from(cwe));
    }
    if let Some(exploit) = &finding.exploit {
        properties.insert("exploit".to_owned(), Value::String(exploit.clone()));
    }
    if let Some(remediation) = &finding.remediation {
        properties.insert("remediation".to_owned(), Value::String(remediation.clone()));
    }
    if !properties.is_empty() {
        result.insert("properties".to_owned(), Value::Object(properties));
    }

    Value::Object(result)
}

/// The source-to-sink path as one SARIF code flow.
fn code_flows(finding: &Finding) -> Value {
    let locations: Vec<Value> = finding
        .trace
        .iter()
        .enumerate()
        .map(|(order, step)| {
            json!({
                "location": {
                    "physicalLocation": {
                        "artifactLocation": { "uri": step.path.to_string_lossy() },
                        "region": {
                            "startLine": step.line,
                            "startColumn": step.column,
                            "startOffset": step.span.start,
                            "endOffset": step.span.end,
                        }
                    },
                    "message": { "text": step.label },
                },
                "nestingLevel": 0,
                "executionOrder": order,
            })
        })
        .collect();

    json!([{ "threadFlows": [{ "locations": locations }] }])
}

/// The machine-applicable edits as one SARIF fix per finding.
fn fixes(finding: &Finding) -> Value {
    let replacements: Vec<Value> = finding
        .edits
        .iter()
        .map(|edit| {
            json!({
                "deletedRegion": {
                    "byteOffset": edit.start,
                    "byteLength": edit.end.saturating_sub(edit.start),
                },
                "insertedContent": { "text": edit.replacement },
            })
        })
        .collect();

    json!([{
        "description": {
            "text": finding
                .help
                .clone()
                .unwrap_or_else(|| "Apply the suggested edit".to_owned())
        },
        "artifactChanges": [{
            "artifactLocation": { "uri": finding.path.to_string_lossy() },
            "replacements": replacements,
        }],
    }])
}

const fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{Confidence, Finding, Severity, Span, TextEdit, TraceStep, TraceStepKind};
    use serde_json::Value;

    use super::{RuleInfo, render_with_rules};

    fn report() -> Value {
        let finding = Finding {
            rule: "GB201".to_owned(),
            severity: Severity::Error,
            confidence: Confidence::High,
            cwe: Some(94),
            path: "src/Admin.server.luau".into(),
            line: 2,
            column: 1,
            span: Span::new(10, 20),
            message: "loadstring".to_owned(),
            context_hash: Some("0f0f".to_owned()),
            ..Default::default()
        };
        let info = RuleInfo {
            id: "GB201".to_owned(),
            name: "loadstring-computed-string".to_owned(),
            summary: "loadstring called with a computed string".to_owned(),
            severity: Severity::Error,
            confidence: Confidence::High,
            cwe: Some(94),
        };

        let text = render_with_rules(&[finding], &[info]).expect("sarif");
        serde_json::from_str(&text).expect("json")
    }

    #[test]
    fn includes_rule_metadata_and_confidence() {
        let document = report();
        let rule = &document["runs"][0]["tool"]["driver"]["rules"][0];

        assert_eq!(rule["name"], "loadstring-computed-string");
        assert_eq!(
            rule["shortDescription"]["text"],
            "loadstring called with a computed string"
        );
        assert_eq!(rule["properties"]["confidence"], "high");
        assert_eq!(rule["properties"]["cwe"].as_u64(), Some(94));
        assert_eq!(rule["relationships"][0]["target"]["id"], "94");
        assert_eq!(rule["relationships"][0]["kinds"][0], "superset");
    }

    #[test]
    fn includes_fingerprints_and_taxonomy() {
        let document = report();
        let run = &document["runs"][0];
        let finding = &run["results"][0];

        assert_eq!(finding["ruleIndex"].as_u64(), Some(0));
        assert_eq!(
            finding["partialFingerprints"]["primaryLocationLineHash"],
            "0f0f"
        );
        assert_eq!(finding["taxa"][0]["id"], "94");
        assert_eq!(run["taxonomies"][0]["name"], "CWE");
        assert_eq!(run["taxonomies"][0]["taxa"][0]["name"], "CWE-94");
    }

    #[test]
    fn a_trace_becomes_a_code_flow() {
        let finding = Finding {
            rule: "GB110".to_owned(),
            path: "Shop.server.luau".into(),
            line: 7,
            column: 2,
            span: Span::new(50, 60),
            message: "a number reaches DataStore".to_owned(),
            trace: vec![
                TraceStep {
                    kind: TraceStepKind::Source,
                    path: "Shop.server.luau".into(),
                    line: 3,
                    column: 2,
                    span: Span::new(10, 20),
                    label: "parameter 'amount'".to_owned(),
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

        let text = render_with_rules(&[finding], &[]).expect("sarif");
        let document: Value = serde_json::from_str(&text).expect("json");
        let locations =
            &document["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"];

        assert_eq!(
            locations[0]["location"]["message"]["text"],
            "parameter 'amount'"
        );
        assert_eq!(locations[1]["executionOrder"].as_u64(), Some(1));
        assert_eq!(
            locations[1]["location"]["physicalLocation"]["region"]["startLine"].as_u64(),
            Some(7)
        );
    }

    #[test]
    fn an_edit_becomes_a_fix() {
        let finding = Finding {
            rule: "GB201".to_owned(),
            path: "Admin.server.luau".into(),
            edits: vec![TextEdit {
                start: 10,
                end: 20,
                replacement: "loadstring = nil".to_owned(),
            }],
            ..Default::default()
        };

        let text = render_with_rules(&[finding], &[]).expect("sarif");
        let document: Value = serde_json::from_str(&text).expect("json");
        let replacement =
            &document["runs"][0]["results"][0]["fixes"][0]["artifactChanges"][0]["replacements"][0];

        assert_eq!(
            replacement["deletedRegion"]["byteOffset"].as_u64(),
            Some(10)
        );
        assert_eq!(
            replacement["deletedRegion"]["byteLength"].as_u64(),
            Some(10)
        );
        assert_eq!(replacement["insertedContent"]["text"], "loadstring = nil");
    }
}
