//! `plut rules test`: run a rule against its fixtures and compare to `expected.json`.
//!
//! A fixture directory sits next to a rule: `no-print.luau` is tested by
//! `no-print.test/*.luau`. The file name sets the run context, so `Shop.client.luau`
//! is client code. `expected.json` is a sorted list of findings; `--update` rewrites it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args as ClapArgs;
use plut_core::{Config, FileKind, Finding, ModelSource, Project, RunContext, SourceFile, Target};
use serde_json::Value;

use crate::color::{errln, outln, report_error, theme};
use crate::custom;
use plut_report::style::Role;

use super::paths;

/// A fixture is testing the rule itself, so it runs under every target; the rule's own
/// `targets` field decides where a scan actually applies it.
const TEST_TARGETS: [Target; 4] = [Target::Roblox, Target::Lute, Target::Luneblox, Target::Bare];

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Rule files or directories. Defaults to `[custom].dir`.
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Configuration file instead of `plut.toml` in the current directory.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Rewrite `expected.json` from the current output.
    #[arg(long)]
    update: bool,
}

pub(crate) fn run(args: &Args) -> ExitCode {
    let root = match std::fs::canonicalize(".") {
        Ok(root) => root,
        Err(error) => {
            report_error(format_args!(
                "could not resolve the current directory: {error}"
            ));
            return ExitCode::from(2);
        }
    };
    let config = match Config::load(args.config.as_deref(), &root) {
        Ok(config) => config,
        Err(error) => {
            report_error(error);
            return ExitCode::from(2);
        }
    };

    let rules = paths::resolve(&root, &config, &args.paths);
    if rules.is_empty() {
        outln!(
            "{}",
            theme().paint(Role::Muted, false, "no custom rules found")
        );
        return ExitCode::SUCCESS;
    }

    let fixtures: Vec<Fixture> = rules
        .iter()
        .filter_map(|rule| Fixture::load(rule))
        .collect();
    if fixtures.is_empty() {
        outln!(
            "{}",
            theme().paint(Role::Muted, false, "no rule fixtures found")
        );
        return ExitCode::SUCCESS;
    }

    let mut failures = 0_usize;
    for fixture in &fixtures {
        match run_fixture(&root, &config, fixture, args.update) {
            Ok(true) => {}
            Ok(false) => failures += 1,
            Err(Failure::Runtime(note)) => {
                report_error(note);
                return ExitCode::from(2);
            }
            Err(Failure::Rule(note)) => {
                report_error(format_args!("{}: {note}", fixture.rule.display()));
                failures += 1;
            }
        }
    }

    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

struct Fixture {
    rule: PathBuf,
    directory: PathBuf,
    inputs: Vec<PathBuf>,
}

impl Fixture {
    /// A rule is tested when `<stem>.test/` exists beside it and contains at least one
    /// `*.luau` file.
    fn load(rule: &Path) -> Option<Self> {
        let stem = rule.file_stem()?.to_str()?;
        let directory = rule.parent()?.join(format!("{stem}.test"));
        if !directory.is_dir() {
            return None;
        }

        let Ok(entries) = std::fs::read_dir(&directory) else {
            return None;
        };
        let mut inputs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_file() && path.extension().is_some_and(|ext| ext == "luau"))
            .collect();
        inputs.sort();
        if inputs.is_empty() {
            return None;
        }

        Some(Self {
            rule: rule.to_path_buf(),
            directory,
            inputs,
        })
    }
}

enum Failure {
    /// The runtime did not start or the protocol mismatched.
    Runtime(String),
    /// The rule itself failed for a file, or the fixture is malformed.
    Rule(String),
}

fn run_fixture(
    root: &Path,
    config: &Config,
    fixture: &Fixture,
    update: bool,
) -> Result<bool, Failure> {
    let files: Vec<SourceFile> = fixture
        .inputs
        .iter()
        .map(|path| {
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            SourceFile {
                path: path.clone(),
                relative: PathBuf::from(&name),
                kind: FileKind::Luau,
                instance_path: name.clone(),
                class_name: "ModuleScript".to_owned(),
                run_context: RunContext::resolve(path, ""),
            }
        })
        .collect();

    let project = Project {
        root: root.to_path_buf(),
        files,
        generated: 0,
        dependencies: Vec::new(),
        aliases: Vec::new(),
        model: ModelSource::Suffixes,
        notes: Vec::new(),
    };

    let scan = custom::scan(
        &project,
        config,
        &BTreeMap::new(),
        std::slice::from_ref(&fixture.rule),
        &TEST_TARGETS,
    )
    .map_err(Failure::Runtime)?;

    if scan.errors > 0 {
        return Err(Failure::Rule(format!(
            "the rule reported {} error(s); see the messages above",
            scan.errors
        )));
    }

    let actual = keys(&scan.findings);
    if update {
        write_expected(&fixture.directory, &actual).map_err(Failure::Rule)?;
        outln!(
            "{} {}",
            theme().paint(Role::Muted, false, "updated"),
            theme().paint(
                Role::Strong,
                true,
                &fixture
                    .directory
                    .join("expected.json")
                    .display()
                    .to_string()
            )
        );
        return Ok(true);
    }

    let expected = read_expected(&fixture.directory)?;
    if actual == expected {
        outln!(
            "{} {}",
            theme().paint(Role::Accent, true, "ok"),
            theme().paint(Role::Strong, false, &fixture.rule.display().to_string())
        );
        Ok(true)
    } else {
        report_mismatch(fixture, &actual, &expected);
        Ok(false)
    }
}

/// One finding, normalized for comparison. Ordering is the fixture file order, so the
/// output is stable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    rule: String,
    file: String,
    line: u64,
    column: u64,
    message: String,
    severity: String,
    confidence: String,
    help: Option<String>,
}

fn keys(findings: &[Finding]) -> Vec<Key> {
    let mut keys: Vec<Key> = findings.iter().map(key).collect();
    keys.sort();
    keys
}

fn key(finding: &Finding) -> Key {
    Key {
        rule: finding.rule.clone(),
        file: finding.path.to_string_lossy().into_owned(),
        line: u64::try_from(finding.line).unwrap_or(0),
        column: u64::try_from(finding.column).unwrap_or(0),
        message: finding.message.clone(),
        severity: finding.severity.as_str().to_owned(),
        confidence: finding.confidence.as_str().to_owned(),
        help: finding.help.clone(),
    }
}

fn read_expected(directory: &Path) -> Result<Vec<Key>, Failure> {
    let path = directory.join("expected.json");
    let text = std::fs::read_to_string(&path).map_err(|_| {
        Failure::Rule(format!(
            "missing {}; run `plut rules test --update`",
            path.display()
        ))
    })?;
    let document: Value = serde_json::from_str(&text)
        .map_err(|error| Failure::Rule(format!("{}: {error}", path.display())))?;
    let items = document
        .as_array()
        .ok_or_else(|| Failure::Rule(format!("{}: expected a JSON array", path.display())))?;

    let mut keys = Vec::with_capacity(items.len());
    for item in items {
        keys.push(from_value(item).map_err(Failure::Rule)?);
    }
    keys.sort();
    Ok(keys)
}

fn write_expected(directory: &Path, keys: &[Key]) -> Result<(), String> {
    let values: Vec<Value> = keys.iter().map(value).collect();
    let text = serde_json::to_string_pretty(&values)
        .map_err(|error| format!("could not serialize the findings: {error}"))?;
    let path = directory.join("expected.json");
    std::fs::write(&path, format!("{text}\n"))
        .map_err(|error| format!("could not write {}: {error}", path.display()))
}

fn from_value(value: &Value) -> Result<Key, String> {
    let rule = text(value, "rule").ok_or("a finding without a rule id")?;
    let file = text(value, "file").ok_or("a finding without a file")?;
    let line = number(value, "line").ok_or("a finding without a line")?;
    let column = number(value, "column").unwrap_or(1);
    let message = text(value, "message").ok_or("a finding without a message")?;
    let severity = text(value, "severity").unwrap_or("warning");
    let confidence = text(value, "confidence").unwrap_or("medium");
    let help = text(value, "help").map(str::to_owned);

    Ok(Key {
        rule: rule.to_owned(),
        file: file.to_owned(),
        line,
        column,
        message: message.to_owned(),
        severity: severity.to_owned(),
        confidence: confidence.to_owned(),
        help,
    })
}

fn value(key: &Key) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("rule".to_owned(), Value::String(key.rule.clone()));
    object.insert("file".to_owned(), Value::String(key.file.clone()));
    object.insert("line".to_owned(), Value::from(key.line));
    object.insert("column".to_owned(), Value::from(key.column));
    object.insert("message".to_owned(), Value::String(key.message.clone()));
    object.insert("severity".to_owned(), Value::String(key.severity.clone()));
    object.insert(
        "confidence".to_owned(),
        Value::String(key.confidence.clone()),
    );
    if let Some(help) = &key.help {
        object.insert("help".to_owned(), Value::String(help.clone()));
    }
    Value::Object(object)
}

fn report_mismatch(fixture: &Fixture, actual: &[Key], expected: &[Key]) {
    let theme = theme();
    report_error(format_args!(
        "{}: expected {} finding(s), got {}",
        fixture.rule.display(),
        expected.len(),
        actual.len()
    ));
    for key in actual.iter().filter(|key| !expected.contains(key)) {
        errln!(
            "  {} {}:{}:{} {}",
            theme.paint(Role::Err, true, "unexpected:"),
            key.file,
            key.line,
            key.column,
            key.message
        );
    }
    for key in expected.iter().filter(|key| !actual.contains(key)) {
        errln!(
            "  {}    {}:{}:{} {}",
            theme.paint(Role::Warn, true, "missing:"),
            key.file,
            key.line,
            key.column,
            key.message
        );
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn number(value: &Value, key: &str) -> Option<u64> {
    value.get(key)?.as_u64()
}

#[cfg(test)]
mod tests {
    use super::{Key, from_value, value};

    #[test]
    fn a_finding_round_trips_with_defaults() {
        let key = from_value(&serde_json::json!({
            "rule": "C001",
            "file": "input.luau",
            "line": 3,
            "message": "a message",
        }))
        .expect("a key");

        assert_eq!(key.column, 1);
        assert_eq!(key.severity, "warning");
        assert_eq!(key.confidence, "medium");
        assert_eq!(key.help, None);
        assert_eq!(from_value(&value(&key)).expect("a round trip"), key);
    }

    #[test]
    fn the_help_is_kept_when_present() {
        let key = from_value(&serde_json::json!({
            "rule": "C001",
            "file": "input.luau",
            "line": 2,
            "column": 5,
            "message": "a message",
            "help": "do this instead",
        }))
        .expect("a key");

        assert_eq!(key.help.as_deref(), Some("do this instead"));
        assert!(value(&key).get("help").is_some());
    }

    #[test]
    fn keys_sort_by_file_and_position() {
        let mut keys = [
            Key {
                rule: "C001".to_owned(),
                file: "b.luau".to_owned(),
                line: 1,
                column: 1,
                message: String::new(),
                severity: "warning".to_owned(),
                confidence: "medium".to_owned(),
                help: None,
            },
            Key {
                rule: "C001".to_owned(),
                file: "a.luau".to_owned(),
                line: 2,
                column: 1,
                message: String::new(),
                severity: "warning".to_owned(),
                confidence: "medium".to_owned(),
                help: None,
            },
        ];
        keys.sort();
        assert_eq!(keys[0].file, "a.luau");
    }
}
