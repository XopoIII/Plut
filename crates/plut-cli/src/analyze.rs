//! Turn a project into findings: read, parse, run the rules that apply to each file's run
//! context. A file that cannot be read or parsed becomes `GB000`; it is never dropped
//! (ADR-006).

use std::collections::BTreeMap;
use std::fs;

use plut_core::{
    Config, FileKind, Finding, Project, RunContext, Severity, SourceFile, Span, source_hash,
};
use plut_rules::{FileCtx, TargetMask};
use plut_syntax::{LexedFile, ParsedFile};
use rayon::prelude::*;

/// Analyze every file in the project.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "the project pass keeps the per-file and project-rule orchestration in one place"
)]
pub(crate) fn project(
    project: &Project,
    rules: &[&dyn plut_rules::Rule],
    switches: &BTreeMap<String, String>,
    config: &Config,
    targets: TargetMask,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut modules = Vec::new();
    let mut client_modules = Vec::new();
    let mut hashes: BTreeMap<std::path::PathBuf, String> = BTreeMap::new();
    let call_model = plut_rules::call_model::from_config(&config.taint);
    let collect_clients =
        targets.intersects(TargetMask::ROBLOX) && plut_rules::gb311::enabled(switches);
    let collect_modules = targets.intersects(TargetMask::ROBLOX)
        && (plut_rules::gb101::enabled(switches)
            || plut_rules::gb103::enabled(switches)
            || plut_rules::gb105::enabled(switches)
            || plut_rules::gb107::enabled(switches)
            || plut_rules::gb109::enabled(switches)
            || plut_rules::gb905::enabled(switches)
            || plut_rules::gb906::enabled(switches)
            || plut_rules::gb902::enabled(switches)
            || plut_rules::gb116::enabled(switches)
            || plut_rules::gb113::enabled(switches)
            || plut_rules::gb110::enabled(switches)
            || plut_rules::gb111::enabled(switches)
            || plut_rules::gb114::enabled(switches)
            || plut_rules::gb117::enabled(switches)
            || plut_rules::gb118::enabled(switches)
            || plut_rules::gb119::enabled(switches)
            || plut_rules::gb120::enabled(switches)
            || plut_rules::gb311::enabled(switches));

    let cache = config.run.cache.then(|| {
        crate::cache::Cache::new(
            &project.root,
            cache_key(rules, switches, targets, config, &project.dependencies),
        )
    });

    // Files are independent and the rules are `Sync`, so the per-file work runs in
    // parallel. An indexed parallel iterator keeps the results in file order, and the
    // merge below is the same sequential merge as before.
    let outcomes: Vec<FileOutcome> = project
        .files
        .par_iter()
        .map(|file| {
            analyze_file(
                file,
                project,
                rules,
                switches,
                &config.semantics,
                &call_model,
                targets,
                collect_modules,
                collect_clients,
                cache.as_ref(),
            )
        })
        .collect();

    for outcome in outcomes {
        findings.extend(outcome.findings);
        modules.extend(outcome.modules);
        client_modules.extend(outcome.client_modules);
        if let Some((path, hash)) = outcome.hash {
            hashes.insert(path, hash);
        }
    }

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
            .then(left.line.cmp(&right.line))
    });

    let seeds = plut_rules::project_handler_seeds(project, &modules, &call_model);
    project_rules(
        project,
        &modules,
        &client_modules,
        switches,
        config,
        targets,
        &call_model,
        &seeds,
        &mut findings,
    );

    // One finding per rule and location. A project pass knows the source-to-sink path
    // that the per-file pass could not see, so a duplicate keeps the trace rather than
    // dropping it with the second finding.
    let mut unique: BTreeMap<(String, std::path::PathBuf, usize), usize> = BTreeMap::new();
    let mut kept: Vec<Finding> = Vec::with_capacity(findings.len());
    for finding in findings {
        let key = (
            finding.rule.clone(),
            finding.path.clone(),
            finding.span.start,
        );
        if let Some(&index) = unique.get(&key) {
            if kept[index].trace.is_empty() && !finding.trace.is_empty() {
                kept[index].trace = finding.trace;
            }
        } else {
            unique.insert(key, kept.len());
            kept.push(finding);
        }
    }
    findings = kept;

    for finding in &mut findings {
        if finding.source_hash.is_none() {
            finding.source_hash = hashes.get(&finding.path).cloned();
        }
    }

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.span.start.cmp(&right.span.start))
            .then(left.line.cmp(&right.line))
    });

    findings
}

#[expect(
    clippy::too_many_arguments,
    reason = "the project pass needs the project, modules, switches, config, targets, call model, seeds and output"
)]
fn project_rules(
    project: &Project,
    modules: &[(SourceFile, LexedFile)],
    client_modules: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    config: &Config,
    targets: TargetMask,
    call_model: &plut_taint::CallModel,
    seeds: &[Vec<plut_rules::HandlerSeed>],
    findings: &mut Vec<Finding>,
) {
    let roblox = targets.intersects(TargetMask::ROBLOX);
    findings.extend(seeded_rules(
        roblox, project, modules, switches, call_model, seeds,
    ));
    if roblox && plut_rules::gb110::enabled(switches) {
        findings.extend(plut_rules::gb110::check_project_with_seeds(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb111::enabled(switches) {
        findings.extend(plut_rules::gb111::check_project_with_seeds(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb114::enabled(switches) {
        findings.extend(plut_rules::gb114::check_project_with_seeds(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb119::enabled(switches) {
        findings.extend(plut_rules::gb119::check_project_with_seeds(
            project, modules, switches, call_model, seeds,
        ));
    }
    findings.extend(taint_model(
        roblox, project, modules, switches, config, seeds,
    ));
    if roblox && plut_rules::gb311::enabled(switches) {
        findings.extend(plut_rules::gb311::check_project_with_clients(
            project,
            modules,
            client_modules,
            switches,
        ));
    }
    if roblox && plut_rules::gb117::enabled(switches) {
        // The project pass owns GB117: it resolves named handlers and reads the
        // configured remote list. Drop the per-file findings, which only saw the
        // anonymous bodies and the built-in names.
        findings.retain(|finding| finding.rule != "GB117");
        findings.extend(plut_rules::gb117::check_project(
            project,
            modules,
            switches,
            &config.rule.gb117,
        ));
    }
    if roblox && plut_rules::gb118::enabled(switches) {
        // The project pass follows the client-selected key into a required module.
        findings.retain(|finding| finding.rule != "GB118");
        findings.extend(plut_rules::gb118::check_project_with_seeds(
            project, modules, switches, call_model, seeds,
        ));
    }
    let mut specific = Vec::new();
    if roblox && plut_rules::gb902::enabled(switches) {
        specific.extend(plut_rules::gb902::check(project, modules, switches));
    }
    if roblox && plut_rules::gb116::enabled(switches) {
        let unbounded = plut_rules::gb116::check(project, modules, switches);
        if !unbounded.is_empty() {
            specific.retain(|finding: &Finding| {
                !unbounded
                    .iter()
                    .any(|item| item.path == finding.path && item.span == finding.span)
            });
            specific.extend(unbounded);
        }
    }
    if !specific.is_empty() {
        findings.retain(|finding| !plut_rules::gb902::supersedes(finding, &specific));
        findings.extend(specific);
    }
}

/// The handler-based rules that also run on project-resolved handler bodies.
fn seeded_rules(
    roblox: bool,
    project: &Project,
    modules: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    call_model: &plut_taint::CallModel,
    seeds: &[Vec<plut_rules::HandlerSeed>],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    if roblox && plut_rules::gb101::enabled(switches) {
        findings.extend(plut_rules::gb101::check_project(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb103::enabled(switches) {
        findings.extend(plut_rules::gb103::check_with(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb105::enabled(switches) {
        findings.extend(plut_rules::gb105::check_project(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb107::enabled(switches) {
        findings.extend(plut_rules::gb107::check_project(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb109::enabled(switches) {
        findings.extend(plut_rules::gb109::check_project(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb905::enabled(switches) {
        findings.extend(plut_rules::gb905::check_with(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb906::enabled(switches) {
        findings.extend(plut_rules::gb906::check_with(
            project, modules, switches, call_model, seeds,
        ));
    }
    if roblox && plut_rules::gb113::enabled(switches) {
        findings.extend(plut_rules::gb113::check_with_seeds(
            project, modules, switches, call_model, seeds,
        ));
    }

    findings
}

/// The project-level `GB120` pass, kept out of `project_rules` so its branch count
/// stays readable.
fn taint_model(
    roblox: bool,
    project: &Project,
    modules: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    config: &Config,
    seeds: &[Vec<plut_rules::HandlerSeed>],
) -> Vec<Finding> {
    if !roblox || config.taint.is_empty() || !plut_rules::gb120::enabled(switches) {
        return Vec::new();
    }
    plut_rules::gb120::check_project_with_seeds(project, modules, switches, &config.taint, seeds)
}

/// The cache key: every input that can change a per-file finding.
fn cache_key(
    rules: &[&dyn plut_rules::Rule],
    switches: &BTreeMap<String, String>,
    targets: TargetMask,
    config: &Config,
    dependencies: &[plut_core::Dependency],
) -> String {
    let ids: Vec<&str> = rules.iter().map(|rule| rule.meta().id).collect();
    source_hash(&format!(
        "{ids:?}|{switches:?}|{:?}|{:?}|{:?}|{:?}|{dependencies:?}",
        targets.targets(),
        config.semantics,
        config.rule,
        config.taint
    ))
}

/// What one file produced, so the parallel pass can merge in file order.
struct FileOutcome {
    findings: Vec<Finding>,
    modules: Vec<(SourceFile, LexedFile)>,
    client_modules: Vec<(SourceFile, LexedFile)>,
    hash: Option<(std::path::PathBuf, String)>,
}

/// Parsed sources in the shape a project rule expects.
type ModuleSources = Vec<(SourceFile, LexedFile)>;

#[expect(
    clippy::too_many_arguments,
    reason = "one file needs the project, the rules, the run switches and the cache"
)]
fn analyze_file(
    file: &SourceFile,
    project: &Project,
    rules: &[&dyn plut_rules::Rule],
    switches: &BTreeMap<String, String>,
    semantics: &plut_core::SemanticsConfig,
    call_model: &plut_taint::CallModel,
    targets: TargetMask,
    collect_modules: bool,
    collect_clients: bool,
    cache: Option<&crate::cache::Cache>,
) -> FileOutcome {
    let source = match fs::read_to_string(&file.path) {
        Ok(source) => source,
        Err(error) => {
            return FileOutcome {
                findings: vec![unreadable(&file.relative, &error)],
                modules: Vec::new(),
                client_modules: Vec::new(),
                hash: None,
            };
        }
    };
    let source_digest = source_hash(&source);

    if let Some(cache) = cache
        && let Some(findings) = cache.get(&file.relative, &source_digest)
    {
        // A project rule still needs the parsed module, so a cached file is re-parsed
        // for that purpose only; its rules are not run again.
        let (modules, client_modules) =
            cached_modules(file, &source, collect_modules, collect_clients);
        return FileOutcome {
            findings,
            modules,
            client_modules,
            hash: Some((file.relative.clone(), source_digest)),
        };
    }

    let mut findings = Vec::new();
    let mut modules = Vec::new();
    let mut client_modules = Vec::new();
    match file.kind {
        FileKind::Blink if !targets.intersects(TargetMask::ROBLOX) => {}
        FileKind::Blink => findings.extend(blink(file, &source, switches)),
        FileKind::Luau => luau(
            LuauInput {
                file,
                source: &source,
                project,
                rules,
                semantics,
                call_model,
                collect_modules,
                collect_clients,
            },
            &mut findings,
            &mut modules,
            &mut client_modules,
        ),
    }

    if let Some(cache) = cache {
        cache.put(&file.relative, &source_digest, &findings);
    }

    FileOutcome {
        findings,
        modules,
        client_modules,
        hash: Some((file.relative.clone(), source_digest)),
    }
}

/// Re-parse a cached file when a project rule needs its tokens.
fn cached_modules(
    file: &SourceFile,
    source: &str,
    collect_modules: bool,
    collect_clients: bool,
) -> (ModuleSources, ModuleSources) {
    if !collect_modules && !collect_clients {
        return (Vec::new(), Vec::new());
    }
    let Ok(parsed) = ParsedFile::parse(source) else {
        return (Vec::new(), Vec::new());
    };
    if file.run_context == RunContext::Client {
        let clients = if collect_clients {
            vec![(file.clone(), parsed.lexed())]
        } else {
            Vec::new()
        };
        (Vec::new(), clients)
    } else {
        let modules = if collect_modules {
            vec![(file.clone(), parsed.lexed())]
        } else {
            Vec::new()
        };
        (modules, Vec::new())
    }
}

/// The immutable inputs for one Luau file.
struct LuauInput<'a> {
    file: &'a SourceFile,
    source: &'a str,
    project: &'a Project,
    rules: &'a [&'a dyn plut_rules::Rule],
    semantics: &'a plut_core::SemanticsConfig,
    call_model: &'a plut_taint::CallModel,
    collect_modules: bool,
    collect_clients: bool,
}

fn luau(
    input: LuauInput<'_>,
    findings: &mut Vec<Finding>,
    modules: &mut Vec<(SourceFile, LexedFile)>,
    client_modules: &mut Vec<(SourceFile, LexedFile)>,
) {
    let LuauInput {
        file,
        source,
        project,
        rules,
        semantics,
        call_model,
        collect_modules,
        collect_clients,
    } = input;
    match ParsedFile::parse(source) {
        Err(error) => findings.push(unparseable(&file.relative, &error)),
        Ok(parsed) => {
            let ctx = FileCtx {
                file,
                parsed: &parsed,
                call_model,
                dependencies: &project.dependencies,
            };

            for rule in rules {
                if !rule.meta().contexts.contains(file.run_context) {
                    continue;
                }
                findings.extend(rule.check_with(&ctx, semantics));
            }

            // A client-only file is never on the other side of a server-side `require`,
            // so `GB103` only needs the server, shared and unresolved files. `GB311`
            // joins a client purchase callback to a server remote handler, so it asks for
            // the client files separately.
            if file.run_context == RunContext::Client {
                if collect_clients {
                    client_modules.push((file.clone(), parsed.lexed()));
                }
            } else if collect_modules {
                modules.push((file.clone(), parsed.lexed()));
            }
        }
    }
}

fn blink(file: &SourceFile, source: &str, switches: &BTreeMap<String, String>) -> Vec<Finding> {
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

fn unreadable(path: &std::path::Path, error: &std::io::Error) -> Finding {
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

fn unparseable(path: &std::path::Path, error: &plut_syntax::ParseError) -> Finding {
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
