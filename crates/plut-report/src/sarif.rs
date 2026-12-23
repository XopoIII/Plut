//! SARIF 2.1.0 output, for GitHub code scanning and anything else that reads the
//! standard.

use std::collections::BTreeMap;

use plut_core::{Confidence, Finding, Severity};
use serde_json::{Value, json};

/// The SARIF schema URI.
pub const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// The name of the SARIF taxonomy that carries CWE ids.
const CWE_TAXONOMY: &str = "CWE";

/// One hidden finding carried into a SARIF result with its suppression.
#[derive(Debug, Clone)]
pub struct Suppressed<'a> {
    /// The finding that was hidden.
    pub finding: &'a Finding,
    /// Why it was hidden, when a reason was recorded.
    pub reason: Option<&'a str>,
    /// `inSource` for an inline comment, `external` for a triage decision.
    pub kind: &'a str,
}

/// Additional SARIF fields.
#[derive(Debug, Default, Clone, Copy)]
pub struct Options<'a> {
    /// The `automationDetails.id` category, when a caller supplies one.
    pub category: Option<&'a str>,
    /// Inline-suppressed findings to include with their suppressions.
    pub suppressed: &'a [Suppressed<'a>],
    /// Triaged findings to include with their suppressions.
    pub triaged: &'a [Suppressed<'a>],
}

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
    render_with_options(findings, rules, &Options::default())
}

/// Render findings as a SARIF log with optional suppression and category metadata.
pub fn render_with_options(
    findings: &[Finding],
    rules: &[RuleInfo],
    options: &Options<'_>,
) -> Result<String, serde_json::Error> {
    let index: BTreeMap<&str, usize> = rules
        .iter()
        .enumerate()
        .map(|(position, info)| (info.id.as_str(), position))
        .collect();
    let mut results: Vec<Value> = findings
        .iter()
        .map(|finding| result(finding, &index))
        .collect();
    for suppressed in options.suppressed.iter().chain(options.triaged.iter()) {
        let mut item = result(suppressed.finding, &index);
        let mut entry = serde_json::Map::new();
        entry.insert("kind".to_owned(), json!(suppressed.kind));
        entry.insert("status".to_owned(), json!("accepted"));
        if let Some(reason) = suppressed.reason.filter(|reason| !reason.is_empty()) {
            entry.insert("justification".to_owned(), json!(reason));
        }
        item["suppressions"] = json!([Value::Object(entry)]);
        results.push(item);
    }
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
    if let Some(category) = options.category.filter(|category| !category.is_empty()) {
        run["automationDetails"] = json!({ "id": category });
    }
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
    properties.insert(
        "security-severity".to_owned(),
        Value::String(severity_score(info.severity).to_owned()),
    );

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
                    "byteOffset": finding.span.start,
                    "byteLength": finding.span.end.saturating_sub(finding.span.start),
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
                            "byteOffset": step.span.start,
                            "byteLength": step.span.end.saturating_sub(step.span.start),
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

/// The GitHub code-scanning severity score for a rule severity.
const fn severity_score(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "8.0",
        Severity::Warning => "5.0",
        Severity::Info => "1.0",
    }
}

const fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    }
}

#[cfg(test)]
mod tests;
