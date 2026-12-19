//! The `plut` command line.

mod analyze;
mod cache;
mod color;
mod custom;
mod diff;
mod drift;
mod fix;
mod init;
mod lsp;
mod mcp;
mod metrics;
mod options;
mod place;
mod precision;
mod project_cli;
mod roots;
mod rules;
mod rules_cli;
mod studio;
mod suppress;
mod switches;
mod trace;
mod triage;
mod validate;
mod virtual_project;

use color::{outln, report_error, report_note};
use options::{ConfidenceLevel, ContextsLevel, Level, ModelLevel, OutputFormat, TargetLevel};
use rules_cli::{rule_infos, rules_info};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;
use switches::switches_selected;

use clap::{Args, Parser, Subcommand};
use plut_core::{Config, Finding, ModelSource, Project};
use plut_report::style::Role;
use plut_report::{Tally, baseline};

/// Fix mode: show edits, apply them, or allow migrations.
#[derive(Debug, Args)]
struct FixArgs {
    /// Show the machine-readable edits attached to findings, without writing them.
    #[arg(long)]
    fix: bool,

    /// Apply the safe edits. Requires --fix.
    #[arg(long, requires = "fix")]
    fix_write: bool,

    /// Allow migration edits (such as wait -> task.wait) on write. Requires --fix-write.
    #[arg(long, requires = "fix_write")]
    allow_migration: bool,
}

/// Switches that only affect what is printed.
#[derive(Debug, Args)]
struct OutputArgs {
    /// Print each file's run context and exit.
    #[arg(long)]
    print_context: bool,

    /// Print findings removed by a suppression comment.
    #[arg(long)]
    show_suppressed: bool,

    /// Print where the project model came from.
    #[arg(short, long)]
    verbose: bool,
}

/// Security analysis for Luau and Roblox projects.
#[derive(Debug, Parser)]
#[command(name = "plut", version, about, long_about = None)]
#[command(args_conflicts_with_subcommands = true)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "a command line is a set of independent flags"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Files or directories to analyze. Defaults to the current directory.
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,

    /// Use this configuration file instead of `plut.toml`.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Use this sourcemap instead of looking for one.
    #[arg(long, value_name = "FILE")]
    sourcemap: Option<PathBuf>,

    /// Project model: auto, rojo or plain. Defaults to plut.toml.
    #[arg(long, value_enum)]
    model: Option<ModelLevel>,

    /// How a plain tree assigns a run context: suffixes or paths. Defaults to plut.toml.
    #[arg(long, value_enum)]
    contexts: Option<ContextsLevel>,

    /// Runtime semantics: roblox, lute, luneblox or bare. May be repeated.
    #[arg(long, value_enum, value_name = "TARGET")]
    target: Vec<TargetLevel>,

    /// Baseline file, relative to the working directory.
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// Write a baseline from the current findings and exit.
    #[arg(long)]
    write_baseline: bool,

    /// Report only findings in files changed since this git revision.
    #[arg(long, value_name = "REV")]
    diff_base: Option<String>,

    /// Exit 0 even when findings are at or above the deny level.
    #[arg(long)]
    exit_zero: bool,

    /// Triage file, relative to the working directory. Defaults to plut-triage.json.
    #[arg(long, value_name = "FILE")]
    triage: Option<PathBuf>,

    /// Print findings hidden by the triage file.
    #[arg(long)]
    show_triaged: bool,

    /// Never run `rojo sourcemap`; use only what is on disk.
    #[arg(long)]
    no_generate: bool,

    /// Do not read or write the per-file analysis cache.
    #[arg(long)]
    no_cache: bool,

    /// Do not run custom rules from the project's rule directories.
    #[arg(long)]
    no_custom_rules: bool,

    /// Severity at which findings fail the run.
    #[arg(long, value_enum, default_value_t = Level::Warning)]
    deny: Level,

    #[command(flatten)]
    fix: FixArgs,

    #[command(flatten)]
    output: OutputArgs,

    /// Run only these rule IDs. May be repeated or comma-separated.
    #[arg(long, value_delimiter = ',', value_name = "ID")]
    tests: Vec<String>,

    /// Skip these rule IDs. May be repeated or comma-separated.
    #[arg(long, value_delimiter = ',', value_name = "ID")]
    skips: Vec<String>,

    /// Run only these rule families. May be repeated or comma-separated.
    #[arg(
        long = "ruleset",
        value_enum,
        value_delimiter = ',',
        value_name = "NAME"
    )]
    rulesets: Vec<switches::Ruleset>,

    /// Hide findings below this confidence.
    #[arg(long, value_enum, default_value_t = ConfidenceLevel::Low)]
    min_confidence: ConfidenceLevel,

    /// List every built-in rule and exit.
    #[arg(long)]
    list_rules: bool,

    /// Explain one built-in rule and exit.
    #[arg(long, value_name = "ID")]
    explain: Option<String>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Speak the Model Context Protocol on stdio, for coding agents.
    Mcp,
    /// Speak the Language Server Protocol on stdio, for editors.
    Lsp,
    /// Measure raw lines and cyclomatic complexity, like Radon.
    Metrics(metrics::Args),
    /// Aggregate reviewed findings into per-rule precision.
    Precision(precision::Args),
    /// Analyze the scripts in an open Roblox Studio place through its MCP server.
    Studio(studio::Args),
    /// Explain the handlers, taint and sanitizers the engine sees.
    Trace(trace::Args),
    /// Analyze the scripts inside a .rbxl, .rbxlx, .rbxm or .rbxmx file.
    Place(place::Args),
    /// Create a minimal plut.toml and a custom-rules directory.
    Init(init::Args),
    /// Check, scaffold and test custom rules.
    Rules(rules::Args),
    /// Record and inspect reviewed findings.
    Triage(triage::Args),
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return usage_exit(error),
    };

    if cli.list_rules || cli.explain.is_some() {
        return rules_info(&cli);
    }

    if let Some(id) = switches::unknown_selection(&cli.tests, &cli.skips) {
        report_error(format_args!("unknown rule ID '{id}' (see --list-rules)"));
        return ExitCode::from(3);
    }

    if let Some(path) = validate::missing_baseline(cli.baseline.as_deref(), cli.write_baseline) {
        report_error(format_args!(
            "baseline file '{}' does not exist",
            path.display()
        ));
        return ExitCode::from(3);
    }

    if let Some(path) = &cli.triage
        && !path.is_file()
    {
        report_error(format_args!(
            "triage file '{}' does not exist",
            path.display()
        ));
        return ExitCode::from(3);
    }

    match &cli.command {
        Some(Command::Mcp) => return mcp::serve(),
        Some(Command::Lsp) => return lsp::serve(),
        Some(Command::Metrics(args)) => return metrics::run(args),
        Some(Command::Precision(args)) => return precision::run(args),
        Some(Command::Studio(args)) => {
            return match studio::run(args) {
                Ok(code) => code,
                Err(error) => {
                    report_error(error);
                    ExitCode::from(2)
                }
            };
        }
        Some(Command::Trace(args)) => {
            return match trace::run(args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    report_error(error);
                    ExitCode::from(2)
                }
            };
        }
        Some(Command::Place(args)) => {
            return match place::run(args) {
                Ok(code) => code,
                Err(error) => {
                    report_error(error);
                    ExitCode::from(2)
                }
            };
        }
        Some(Command::Init(args)) => {
            return match init::run(args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    report_error(error);
                    ExitCode::from(2)
                }
            };
        }
        Some(Command::Rules(args)) => return rules::run(args),
        Some(Command::Triage(args)) => return triage::run(args),
        None => {}
    }

    match run(&cli) {
        Ok(code) => code,
        Err(error) => {
            report_error(error);
            ExitCode::from(2)
        }
    }
}

/// Map a clap parse error to the documented exit code. Help and version are success;
/// every other parse error is a usage error (`3`).
fn usage_exit(error: clap::Error) -> ExitCode {
    let informational = matches!(
        error.kind(),
        clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
    );
    let _ = error.print();
    if informational {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn run(cli: &Cli) -> Result<ExitCode, plut_core::Error> {
    let started = Instant::now();
    let roots = roots::resolve(&cli.paths)?;
    let (mut findings, files, suppressed_total) = analyze_roots(cli, &roots)?;

    let minimum = plut_core::Confidence::from(cli.min_confidence);
    findings.retain(|finding| finding.confidence >= minimum);
    findings.sort_by(compare_findings);

    if cli.write_baseline {
        write_baseline(cli, &findings)?;
        return Ok(ExitCode::SUCCESS);
    }

    let (triaged, findings) = apply_triage(cli, findings)?;
    let (baselined, findings) = apply_baseline(cli, findings)?;
    let mut tally = Tally::new(files, &findings);
    tally.baselined = baselined.len();
    tally.suppressed = suppressed_total;
    tally.triaged = triaged.len();
    if cli.show_triaged && !triaged.is_empty() {
        let rendered = plut_report::human::render_with(&triaged, color::theme());
        color::text(format_args!("{rendered}"));
    }
    emit(
        cli.format.into(),
        files,
        &findings,
        &tally,
        started.elapsed(),
    );

    if !cli.exit_zero && tally.at_least(cli.deny.into()) > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

/// Findings plus the file count and the suppressed count.
type RootReport = (Vec<Finding>, usize, usize);

/// Findings covered by the baseline, and findings that are not.
type Baselined = (Vec<Finding>, Vec<Finding>);

/// Analyze every root, returning the findings, the file count and the suppressed count.
fn analyze_roots(cli: &Cli, roots: &[PathBuf]) -> Result<RootReport, plut_core::Error> {
    let mut findings = Vec::new();
    let mut files = 0;
    let mut suppressed_total = 0;

    for root in roots {
        let (root_findings, root_files, suppressed) = analyze_root(cli, root)?;
        files += root_files;
        suppressed_total += suppressed;
        findings.extend(root_findings);
    }

    Ok((findings, files, suppressed_total))
}

/// Analyze one root: load the project, run the rules, suppress, optionally fix, stabilize.
fn analyze_root(cli: &Cli, root: &Path) -> Result<RootReport, plut_core::Error> {
    let mut config = Config::load(cli.config.as_deref(), root)?;
    if let Some(model) = cli.model {
        config.project.model = model.into();
    }
    if let Some(contexts) = cli.contexts {
        config.project.contexts = contexts.into();
    }
    if cli.no_cache {
        config.run.cache = false;
    }
    let project = Project::load(root, &config, cli.sourcemap.as_deref(), !cli.no_generate)?;

    for note in &project.notes {
        report_note(note);
    }

    let targets =
        rules_cli::resolve_targets(&config, project.model == ModelSource::Plain, &cli.target);
    let target_mask = plut_rules::TargetMask::from_targets(&targets);

    if cli.output.verbose {
        project_cli::print_model(&project, &targets);
    }

    if cli.output.print_context {
        project_cli::print_context(&project);
    }

    let switches = switches_selected(&config, false, &cli.tests, &cli.skips, &cli.rulesets);
    let rules = plut_rules::enabled_for(&switches, target_mask);
    let mut root_findings = analyze::project(&project, &rules, &switches, &config, target_mask);
    root_findings.extend(drift::check(&project, &switches));
    if !cli.no_custom_rules {
        root_findings.extend(custom::check(&project, &config, &switches, &targets));
    }

    let suppressed = suppress::apply(root, &mut root_findings);
    if cli.output.show_suppressed && !suppressed.is_empty() {
        let rendered = plut_report::human::render_with(&suppressed, color::theme());
        color::text(format_args!("{rendered}"));
    }

    if cli.fix.fix {
        let report = fix::apply_root(
            root,
            &root_findings,
            fix::Options {
                write: cli.fix.fix_write,
                allow_migration: cli.fix.allow_migration,
            },
        )?;
        if !report.messages.is_empty() || report.applied > 0 {
            report.print();
        }
    }

    if let Some(base) = &cli.diff_base {
        let changed = diff::changed_files(root, base)?;
        root_findings = diff::filter(root_findings, &changed);
    }

    baseline::stabilize(&mut root_findings, root);
    Ok((root_findings, project.files.len(), suppressed.len()))
}

fn compare_findings(left: &Finding, right: &Finding) -> std::cmp::Ordering {
    left.path
        .cmp(&right.path)
        .then(left.span.start.cmp(&right.span.start))
        .then(left.line.cmp(&right.line))
}

/// Write the current findings as the new baseline.
fn write_baseline(cli: &Cli, findings: &[Finding]) -> Result<(), plut_core::Error> {
    let path = cli
        .baseline
        .clone()
        .unwrap_or_else(|| PathBuf::from("plut-baseline.json"));
    let document = baseline::Baseline::from_findings(findings);
    document
        .write(&path)
        .map_err(|source| plut_core::Error::Write {
            path: path.clone(),
            source,
        })?;
    let theme = color::theme();
    outln!(
        "wrote {} findings to {}",
        theme.paint(Role::Strong, true, &findings.len().to_string()),
        theme.paint(Role::Muted, false, &path.display().to_string())
    );
    Ok(())
}

/// Split the findings into the ones covered by the triage file and the ones that are not.
fn apply_triage(cli: &Cli, findings: Vec<Finding>) -> Result<Baselined, plut_core::Error> {
    let path = cli
        .triage
        .clone()
        .unwrap_or_else(|| PathBuf::from(triage::DEFAULT));
    let Some(document) = triage::Triage::load(&path)? else {
        return Ok((Vec::new(), findings));
    };
    let today = triage::today();

    Ok(findings
        .into_iter()
        .partition(|finding| document.contains(finding, &today)))
}

/// Split the findings into the ones covered by the baseline and the ones that are not.
fn apply_baseline(cli: &Cli, findings: Vec<Finding>) -> Result<Baselined, plut_core::Error> {
    let path = cli
        .baseline
        .clone()
        .unwrap_or_else(|| PathBuf::from("plut-baseline.json"));
    let frozen = baseline::Baseline::load(&path).map_err(|source| plut_core::Error::Read {
        path: path.clone(),
        source,
    })?;

    Ok(findings.into_iter().partition(|finding| {
        frozen
            .as_ref()
            .is_some_and(|baseline| baseline.contains(finding))
    }))
}

fn emit(
    format: plut_report::Format,
    files: usize,
    findings: &[Finding],
    tally: &Tally,
    elapsed: std::time::Duration,
) {
    match format {
        plut_report::Format::Human => {
            let theme = color::theme();
            let rendered = plut_report::human::render_with(findings, theme);
            if !rendered.is_empty() {
                color::text(format_args!("{rendered}"));
            }
            outln!("{}", tally.summary_line_with(elapsed, theme));
        }
        plut_report::Format::Json => {
            if let Ok(text) = plut_report::json::render(files, findings) {
                println!("{text}");
            }
        }
        plut_report::Format::Sarif => {
            if let Ok(text) = plut_report::sarif::render_with_rules(findings, &rule_infos()) {
                println!("{text}");
            }
        }
        plut_report::Format::Markdown => {
            print!("{}", plut_report::markdown::render(findings));
        }
        plut_report::Format::Badge => {
            print!("{}", plut_report::badge::render(findings));
        }
        plut_report::Format::Prompt => {
            print!("{}", plut_report::prompt::render(findings));
        }
        plut_report::Format::GitLab => {
            print!("{}", plut_report::gitlab::render(findings));
        }
        plut_report::Format::CodeClimate => {
            print!("{}", plut_report::codeclimate::render(findings));
        }
        plut_report::Format::Junit => {
            print!("{}", plut_report::junit::render(findings));
        }
        plut_report::Format::SonarQube => {
            print!("{}", plut_report::sonarqube::render(findings));
        }
    }
}
