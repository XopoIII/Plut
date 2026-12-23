use plut_core::{Confidence, Finding, Severity, Span, TextEdit, TraceStep, TraceStepKind};
use serde_json::Value;

use super::{Options, RuleInfo, Suppressed, render_with_options, render_with_rules};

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
    assert_eq!(rule["properties"]["security-severity"], "8.0");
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
        finding["locations"][0]["physicalLocation"]["region"]["byteOffset"].as_u64(),
        Some(10)
    );
    assert_eq!(
        finding["locations"][0]["physicalLocation"]["region"]["byteLength"].as_u64(),
        Some(10)
    );
    assert!(
        finding["locations"][0]["physicalLocation"]["region"]
            .get("startOffset")
            .is_none()
    );
    assert_eq!(
        finding["partialFingerprints"]["primaryLocationLineHash"],
        "0f0f"
    );
    assert_eq!(finding["taxa"][0]["id"], "94");
    assert_eq!(run["taxonomies"][0]["name"], "CWE");
    assert_eq!(run["taxonomies"][0]["taxa"][0]["name"], "CWE-94");
    assert!(run.get("automationDetails").is_none());
    assert!(finding.get("suppressions").is_none());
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

#[test]
fn suppressed_and_triaged_findings_carry_their_reasons() {
    let hidden = Finding {
        rule: "GB201".to_owned(),
        path: "Admin.server.luau".into(),
        message: "hidden".to_owned(),
        ..Default::default()
    };
    let acknowledged = Finding {
        rule: "GB110".to_owned(),
        path: "Shop.server.luau".into(),
        message: "acknowledged".to_owned(),
        ..Default::default()
    };
    let suppressed = [Suppressed {
        finding: &hidden,
        reason: Some("reviewed: literal"),
        kind: "inSource",
    }];
    let triaged = [Suppressed {
        finding: &acknowledged,
        reason: Some("accepted risk"),
        kind: "external",
    }];
    let options = Options {
        category: Some("plut/economy"),
        suppressed: &suppressed,
        triaged: &triaged,
    };
    let text = render_with_options(&[], &[], &options).expect("sarif");
    let document: Value = serde_json::from_str(&text).expect("json");
    let run = &document["runs"][0];
    assert_eq!(run["automationDetails"]["id"], "plut/economy");
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["suppressions"][0]["kind"], "inSource");
    assert_eq!(results[0]["suppressions"][0]["status"], "accepted");
    assert_eq!(
        results[0]["suppressions"][0]["justification"],
        "reviewed: literal"
    );
    assert_eq!(results[1]["suppressions"][0]["kind"], "external");
    assert_eq!(
        results[1]["suppressions"][0]["justification"],
        "accepted risk"
    );
}

#[test]
fn severity_scores_follow_the_rule_severity() {
    let info = RuleInfo {
        id: "GB999".to_owned(),
        name: "example".to_owned(),
        summary: "example".to_owned(),
        severity: Severity::Warning,
        confidence: Confidence::Medium,
        cwe: None,
    };
    let text = render_with_rules(&[], &[info]).expect("sarif");
    let document: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(
        document["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
        "5.0"
    );
}
