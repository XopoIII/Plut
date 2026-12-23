//! The capability benchmark: paired cases per Luau construct.
//!
//! Every `tests/capabilities/<construct>/<case>.luau` starts with two comment lines:
//!
//! ```lua
//! -- rule: GB110
//! -- expect: 1
//! ```
//!
//! The case runs the rule on the snippet as server code and compares the finding
//! count. A positive and a negative case per construct make a pair: a rule that fires
//! on both, or on neither, is a measured gap, not a lucky corpus.
//!
//! Add `-- known: true` when the expected result is what the engine *should* do but
//! does not yet. The case is reported as a known failure instead of failing the run,
//! and the fix flips it to a normal case in the same commit.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a capability case fails loudly"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use plut_core::{FileKind, ModelSource, Project, RunContext, SourceFile};
use plut_rules::{FileCtx, gb110, gb118, gb119, registry};
use plut_syntax::ParsedFile;

struct Case {
    path: PathBuf,
    construct: String,
    rule: String,
    expect: usize,
    known: bool,
    project: bool,
    source: String,
}

fn collect(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            collect(&path, out);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "luau")
        {
            out.push(path);
        }
    }
}

fn header(source: &str, path: &Path) -> (String, usize, bool, bool) {
    let mut rule = None;
    let mut expect = None;
    let mut known = false;
    let mut project = false;

    for line in source.lines().take(6) {
        if let Some(rest) = line.strip_prefix("-- rule:") {
            rule = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("-- expect:") {
            expect = rest.trim().parse::<usize>().ok();
        } else if let Some(rest) = line.strip_prefix("-- known:") {
            known = rest.trim() == "true";
        } else if let Some(rest) = line.strip_prefix("-- project:") {
            project = rest.trim() == "true";
        }
    }

    let rule = rule.unwrap_or_else(|| panic!("{}: missing `-- rule:`", path.display()));
    let expect = expect.unwrap_or_else(|| panic!("{}: missing `-- expect:`", path.display()));
    (rule, expect, known, project)
}

fn load(root: &Path) -> Vec<Case> {
    let mut files = Vec::new();
    collect(root, &mut files);

    files
        .into_iter()
        .map(|path| {
            let source = fs::read_to_string(&path).expect("a capability case is readable");
            let (rule, expect, known, project) = header(&source, &path);
            let relative = path.strip_prefix(root).expect("a case is under the root");
            let construct = relative
                .components()
                .next()
                .map_or_else(String::new, |component| {
                    component.as_os_str().to_string_lossy().into_owned()
                });
            Case {
                path,
                construct,
                rule,
                expect,
                known,
                project,
                source,
            }
        })
        .collect()
}

fn run(case: &Case) -> usize {
    let parsed = ParsedFile::parse(&case.source)
        .unwrap_or_else(|error| panic!("{}: does not parse: {error}", case.path.display()));
    let relative = case
        .path
        .strip_prefix(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/capabilities")
                .as_path(),
        )
        .unwrap_or(&case.path)
        .to_path_buf();
    let file = SourceFile {
        path: case.path.clone(),
        relative,
        kind: FileKind::Luau,
        instance_path: "ServerScriptService/Case".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    if case.project {
        let project = Project {
            root: Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/capabilities"),
            files: vec![file.clone()],
            generated: 0,
            dependencies: Vec::new(),
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        };
        let sources = vec![(file, parsed.lexed())];
        // A project pass reads the switch map, so an opt-in rule needs to be on.
        let switches = BTreeMap::from([(case.rule.clone(), "on".to_owned())]);
        return match case.rule.as_str() {
            "GB110" => gb110::check_project(&project, &sources, &switches).len(),
            "GB118" => gb118::check_project(&project, &sources, &switches).len(),
            "GB119" => gb119::check_project(&project, &sources, &switches).len(),
            other => panic!(
                "{}: project case for unsupported rule {other}",
                case.path.display()
            ),
        };
    }

    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &plut_taint::CallModel::EMPTY,
        dependencies: &[],
    };

    let rule = registry()
        .iter()
        .find(|rule| rule.meta().id == case.rule)
        .unwrap_or_else(|| panic!("{}: unknown rule {}", case.path.display(), case.rule));

    rule.check(&ctx).len()
}

#[test]
fn every_capability_case_matches() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/capabilities");
    let cases = load(&root);
    assert!(
        !cases.is_empty(),
        "no capability cases under {}",
        root.display()
    );

    let mut passed: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut failures = Vec::new();
    let mut known = Vec::new();

    for case in &cases {
        let actual = run(case);
        let entry = passed.entry(&case.construct).or_default();
        entry.1 += 1;

        if actual == case.expect {
            entry.0 += 1;
        } else if case.known {
            known.push(format!(
                "{}: {} expected {}, got {} (known)",
                case.path.display(),
                case.rule,
                case.expect,
                actual
            ));
        } else {
            failures.push(format!(
                "{}: {} expected {}, got {}",
                case.path.display(),
                case.rule,
                case.expect,
                actual
            ));
        }
    }

    for (construct, (ok, total)) in &passed {
        println!("{construct}: {ok}/{total}");
    }
    for line in &known {
        println!("{line}");
    }
    assert!(
        failures.is_empty(),
        "{} capability case(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
