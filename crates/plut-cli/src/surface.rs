//! `plut surface`: print an inventory of a Roblox project's attack surface.
//!
//! Inspired by Slither's audit printers, this command maps every client-to-server entry
//! point, monetization callback, external HTTP call, persistent store, and prompt trigger
//! along with the visible guards (`typeof`, bounds/NaN, auth, rate-limit, UTF-8/length)
//! so reviewers have an instant security map even when a scan reports zero findings.

use std::fmt::Write;
use std::fs;
use std::path::PathBuf;

use clap::{Args as ClapArgs, ValueEnum};
use plut_core::{Config, FileKind, Project, RunContext};
use plut_rules::frameworks;
use plut_rules::tokens::Significant;
use plut_syntax::ParsedFile;
use plut_taint::Sanitizer;
use serde::Serialize;

/// Output format for `plut surface`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum SurfaceFormat {
    Human,
    Markdown,
    Json,
}

/// Arguments for `plut surface`.
#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Project directory to map. Defaults to the current directory.
    #[arg(value_name = "PATH")]
    pub path: Option<PathBuf>,

    /// Output format: human, markdown or json.
    #[arg(long, value_enum, default_value_t = SurfaceFormat::Human)]
    pub format: SurfaceFormat,

    /// Configuration file instead of `plut.toml`.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Never run `rojo sourcemap`; use only what is on disk.
    #[arg(long)]
    pub no_generate: bool,
}

#[derive(Debug, Serialize)]
struct SurfaceReport {
    files: usize,
    frameworks: Vec<String>,
    remotes: Vec<RemoteEntry>,
    receipts: usize,
    http_calls: usize,
    datastore_writes: usize,
    memorystore_writes: usize,
    prompt_triggers: usize,
}

#[derive(Debug, Serialize)]
struct RemoteEntry {
    path: String,
    line: usize,
    params: Vec<String>,
    guards: Vec<&'static str>,
}

/// Run `plut surface`.
pub(crate) fn run(args: &Args) -> Result<(), plut_core::Error> {
    let root = args.path.clone().unwrap_or_else(|| PathBuf::from("."));
    let config = Config::load(args.config.as_deref(), &root)?;
    let project = Project::load(&root, &config, None, !args.no_generate)?;
    let report = build_report(&project, &config);

    match args.format {
        SurfaceFormat::Json => {
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                println!("{json}");
            }
        }
        SurfaceFormat::Markdown => print!("{}", render_markdown(&report)),
        SurfaceFormat::Human => print!("{}", render_human(&report)),
    }

    Ok(())
}

fn build_report(project: &Project, config: &Config) -> SurfaceReport {
    let call_model = plut_rules::call_model::from_project(project, &config.taint);
    let mut detected: Vec<String> = frameworks::detect(project)
        .into_iter()
        .map(|fw| fw.name().to_owned())
        .collect();
    for dep in &project.dependencies {
        let lower = dep.name.to_ascii_lowercase();
        if lower.contains("keepblox") && !detected.iter().any(|name| name == "KeepBlox") {
            detected.push("KeepBlox".to_owned());
        }
        if lower.contains("blinkblox") && !detected.iter().any(|name| name == "BlinkBlox") {
            detected.push("BlinkBlox".to_owned());
        }
    }
    detected.sort();

    let mut report = SurfaceReport {
        files: project.files.len(),
        frameworks: detected,
        remotes: Vec::new(),
        receipts: 0,
        http_calls: 0,
        datastore_writes: 0,
        memorystore_writes: 0,
        prompt_triggers: 0,
    };

    for file in &project.files {
        if file.kind != FileKind::Luau || file.run_context == RunContext::Client {
            continue;
        }
        let Ok(source) = fs::read_to_string(&file.path) else {
            continue;
        };
        let Ok(parsed) = ParsedFile::parse(&source) else {
            continue;
        };
        collect_file(
            &file.relative.display().to_string(),
            &parsed,
            &call_model,
            &mut report,
        );
    }

    report
}

fn collect_file(
    path: &str,
    parsed: &ParsedFile,
    call_model: &plut_taint::CallModel,
    report: &mut SurfaceReport,
) {
    for handler in plut_taint::handlers_with(&parsed.ast, call_model) {
        let line = handler
            .params
            .first()
            .and_then(|param| handler.parameter_range(param))
            .or_else(|| {
                handler
                    .player
                    .as_deref()
                    .and_then(|player| handler.parameter_range(player))
            })
            .map_or(1, |(start, _)| parsed.line_index.line_col(start).0);

        let guards = visible_guards(&handler, call_model);
        report.remotes.push(RemoteEntry {
            path: path.to_owned(),
            line,
            params: handler.params.clone(),
            guards,
        });
    }

    let tokens = Significant::new(parsed);
    for index in 0..tokens.len() {
        let Some(name) = tokens.identifier_at(index) else {
            continue;
        };
        match name {
            "ProcessReceipt" | "BindReceiptHandler" => report.receipts += 1,
            "GetAsync" | "PostAsync" | "RequestAsync"
                if index >= 2 && is_service_hint(&tokens, index, "http") =>
            {
                report.http_calls += 1;
            }
            "SetAsync" | "UpdateAsync" | "IncrementAsync" | "RemoveAsync"
                if index >= 2 && is_service_hint(&tokens, index, "memory") =>
            {
                report.memorystore_writes += 1;
            }
            "SetAsync" | "UpdateAsync" | "IncrementAsync" | "RemoveAsync"
                if index >= 2 && is_service_hint(&tokens, index, "store") =>
            {
                report.datastore_writes += 1;
            }
            "Triggered" | "MouseClick" => report.prompt_triggers += 1,
            _ => {}
        }
    }
}

fn is_service_hint(tokens: &Significant<'_>, index: usize, needle: &str) -> bool {
    tokens
        .identifier_at(index - 2)
        .is_some_and(|recv| recv.to_ascii_lowercase().contains(needle))
}

fn visible_guards(
    handler: &plut_taint::Handler,
    call_model: &plut_taint::CallModel,
) -> Vec<&'static str> {
    let cfg = plut_taint::Cfg::build_with_player(
        handler.body.block(),
        handler.player.clone().map(plut_taint::Binding::new),
    );
    let states = cfg.analyze_with(handler.initial_state(), call_model);
    let mut guards = Vec::new();
    let body_text = handler.body.to_string().to_ascii_lowercase();

    let has = |sanitizer: Sanitizer| {
        states.iter().flatten().any(|state| {
            handler
                .params
                .iter()
                .chain(handler.player.iter())
                .any(|name| {
                    state.is_sanitized_any(&plut_taint::Binding::new(name.clone()), sanitizer)
                })
        })
    };

    if has(Sanitizer::TypeNumber)
        || has(Sanitizer::TypeString)
        || has(Sanitizer::TypeInstance)
        || has(Sanitizer::TypeTable)
    {
        guards.push("typeof");
    }
    if has(Sanitizer::NotNan) || has(Sanitizer::Finite) || has(Sanitizer::PositiveBound) {
        guards.push("bounds");
    }
    if has(Sanitizer::Utf8) || has(Sanitizer::BoundedLength) {
        guards.push("utf8/len");
    }
    if has(Sanitizer::Authorized) {
        guards.push("auth");
    }
    if has(Sanitizer::Owner) || has(Sanitizer::IsDescendantOf) {
        guards.push("owner");
    }
    if body_text.contains("cooldown")
        || body_text.contains("debounce")
        || body_text.contains("ratelimit")
        || body_text.contains("throttle")
    {
        guards.push("rate-limit");
    }

    guards
}

fn render_human(report: &SurfaceReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Plut Attack Surface Map ({} files)", report.files);
    if !report.frameworks.is_empty() {
        let _ = writeln!(out, "  frameworks: {}", report.frameworks.join(", "));
    }
    let _ = writeln!(
        out,
        "  entry points: {} remotes, {} receipts, {} http, {} datastore writes, {} memorystore writes, {} prompt/click triggers",
        report.remotes.len(),
        report.receipts,
        report.http_calls,
        report.datastore_writes,
        report.memorystore_writes,
        report.prompt_triggers,
    );
    if !report.remotes.is_empty() {
        out.push('\n');
        for remote in &report.remotes {
            let params = if remote.params.is_empty() {
                "(none)".to_owned()
            } else {
                remote.params.join(", ")
            };
            let guards = if remote.guards.is_empty() {
                "none".to_owned()
            } else {
                remote.guards.join(", ")
            };
            let _ = writeln!(
                out,
                "  {}:{}  params=[{params}]  guards=[{guards}]",
                remote.path, remote.line
            );
        }
    }
    out
}

fn render_markdown(report: &SurfaceReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## Plut Attack Surface ({} files)\n", report.files);
    if !report.frameworks.is_empty() {
        let _ = writeln!(out, "**Frameworks:** {}\n", report.frameworks.join(", "));
    }
    let _ = writeln!(
        out,
        "| Metric | Count |\n| --- | ---: |\n| Remote handlers | {} |\n| Receipt handlers | {} |\n| HttpService calls | {} |\n| DataStore writes | {} |\n| MemoryStore writes | {} |\n| Prompt / Click triggers | {} |\n",
        report.remotes.len(),
        report.receipts,
        report.http_calls,
        report.datastore_writes,
        report.memorystore_writes,
        report.prompt_triggers,
    );
    if !report.remotes.is_empty() {
        out.push_str("| Handler | Parameters | Visible Guards |\n| --- | --- | --- |\n");
        for remote in &report.remotes {
            let params = if remote.params.is_empty() {
                "-".to_owned()
            } else {
                remote.params.join(", ")
            };
            let guards = if remote.guards.is_empty() {
                "none".to_owned()
            } else {
                remote.guards.join(", ")
            };
            let _ = writeln!(
                out,
                "| `{}:{}` | `{params}` | {guards} |",
                remote.path, remote.line
            );
        }
    }
    out
}
