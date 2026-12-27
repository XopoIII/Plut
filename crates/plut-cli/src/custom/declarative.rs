//! Declarative custom rules written in TOML under `.plut/rules/*.toml`.
//!
//! Unlike `.luau` custom rules, declarative TOML rules run directly inside Plut on every
//! OS with zero external runtime (`luneblox` is not required).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use plut_core::{
    Confidence, Config, FileKind, Finding, Namespace, Project, RunContext, Severity, Target,
};
use plut_rules::tokens::Significant;
use plut_syntax::ParsedFile;
use plut_syntax::full_moon::tokenizer::Symbol;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct DeclarativeRule {
    id: String,
    #[serde(default = "default_severity")]
    severity: String,
    #[serde(default = "default_confidence")]
    confidence: String,
    #[serde(default)]
    contexts: Vec<String>,
    #[serde(default)]
    cwe: Option<u32>,
    message: String,
    #[serde(default)]
    help: Option<String>,
    #[serde(default)]
    match_calls: Vec<String>,
    #[serde(default)]
    match_identifiers: Vec<String>,
    #[serde(default)]
    match_strings: Vec<String>,
}

fn default_severity() -> String {
    "warning".to_owned()
}

fn default_confidence() -> String {
    "medium".to_owned()
}

/// Discover and run all `*.toml` custom rules under `[custom].dir` and `[custom].include`.
#[must_use]
pub(super) fn check(
    project: &Project,
    config: &Config,
    switches: &BTreeMap<String, String>,
    targets: &[Target],
) -> Vec<Finding> {
    let paths = discover_toml(&project.root, config);
    if paths.is_empty() {
        return Vec::new();
    }

    let mut rules = Vec::new();
    for path in paths {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        match toml::from_str::<DeclarativeRule>(&text) {
            Ok(rule) => {
                if switches.get(&rule.id).map(String::as_str) != Some("off") {
                    rules.push(rule);
                }
            }
            Err(error) => {
                crate::color::report_error(format_args!(
                    "declarative rule '{}' failed to parse: {error}",
                    path.display()
                ));
            }
        }
    }

    if rules.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    for file in &project.files {
        if file.kind != FileKind::Luau {
            continue;
        }
        let Ok(source) = fs::read_to_string(&file.path) else {
            continue;
        };
        let Ok(parsed) = ParsedFile::parse(&source) else {
            continue;
        };
        let tokens = Significant::new(&parsed);

        for rule in &rules {
            if !context_matches(&rule.contexts, file.run_context) {
                continue;
            }
            eval_rule(rule, file, &parsed, &tokens, targets, &mut out);
        }
    }

    out
}

fn eval_rule(
    rule: &DeclarativeRule,
    file: &plut_core::SourceFile,
    parsed: &ParsedFile,
    tokens: &Significant<'_>,
    targets: &[Target],
    out: &mut Vec<Finding>,
) {
    let severity = parse_severity(&rule.severity);
    let confidence = parse_confidence(&rule.confidence);

    for index in 0..tokens.len() {
        let matched = if let Some(name) = tokens.identifier_at(index) {
            let call_hit = rule.match_calls.iter().any(|target| target == name)
                && tokens.symbol(index + 1, Symbol::LeftParen);
            let ident_hit = rule.match_identifiers.iter().any(|target| target == name);
            call_hit || ident_hit
        } else if let Some(text) = tokens.string_literal_text(index) {
            rule.match_strings
                .iter()
                .any(|needle| text.contains(needle))
        } else {
            false
        };

        if !matched {
            continue;
        }
        let Some(span) = tokens.span(index, index) else {
            continue;
        };
        let (line, column) = parsed.line_index.line_col(span.start);
        out.push(Finding {
            rule: rule.id.clone(),
            namespace: Namespace::Custom,
            targets: targets.to_vec(),
            severity,
            confidence,
            cwe: rule.cwe,
            path: file.relative.clone(),
            line,
            column,
            span,
            message: rule.message.clone(),
            help: rule.help.clone(),
            ..Default::default()
        });
    }
}

fn discover_toml(root: &Path, config: &Config) -> Vec<PathBuf> {
    let mut dirs = vec![root.join(&config.custom.dir)];
    dirs.extend(config.custom.include.iter().map(|dir| root.join(dir)));
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_file() && path.extension().is_some_and(|ext| ext == "toml") {
                out.push(path);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn context_matches(contexts: &[String], actual: RunContext) -> bool {
    if contexts.is_empty() {
        return true;
    }
    let name = match actual {
        RunContext::Server => "server",
        RunContext::Client => "client",
        RunContext::Shared => "shared",
        RunContext::Unknown => "unknown",
    };
    contexts
        .iter()
        .any(|ctx| ctx.eq_ignore_ascii_case("all") || ctx.eq_ignore_ascii_case(name))
}

fn parse_severity(value: &str) -> Severity {
    match value.to_ascii_lowercase().as_str() {
        "error" => Severity::Error,
        "info" => Severity::Info,
        _ => Severity::Warning,
    }
}

fn parse_confidence(value: &str) -> Confidence {
    match value.to_ascii_lowercase().as_str() {
        "high" => Confidence::High,
        "low" => Confidence::Low,
        _ => Confidence::Medium,
    }
}

#[cfg(test)]
mod tests {
    use super::{DeclarativeRule, eval_rule};
    use plut_core::{FileKind, RunContext, SourceFile, Target};
    use plut_rules::tokens::Significant;
    use plut_syntax::ParsedFile;

    #[test]
    fn evaluates_call_and_string_rules() {
        let rule: DeclarativeRule = toml::from_str(
            r#"
id = "C100"
severity = "warning"
confidence = "high"
contexts = ["client"]
message = "client code must not call print"
match_calls = ["print"]
"#,
        )
        .expect("rule");
        let parsed = ParsedFile::parse("print('hello')").expect("parse");
        let file = SourceFile {
            path: "Ui.client.luau".into(),
            relative: "Ui.client.luau".into(),
            kind: FileKind::Luau,
            instance_path: "StarterPlayer/Ui".to_owned(),
            class_name: "LocalScript".to_owned(),
            run_context: RunContext::Client,
        };
        let tokens = Significant::new(&parsed);
        let mut out = Vec::new();
        eval_rule(&rule, &file, &parsed, &tokens, &[Target::Roblox], &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].rule, "C100");
    }
}
