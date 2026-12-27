//! Render the trace report for a project.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use plut_core::{Config, FileKind, Project, RunContext};
use plut_report::style::{Role, Theme};
use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::{Call, Expression, FunctionArgs, FunctionCall, Suffix};
use plut_syntax::full_moon::node::Node as _;
use plut_syntax::full_moon::tokenizer::Position;
use plut_syntax::full_moon::visitors::{Visit, Visitor};
use plut_taint::{
    CallModel, Cfg, Node, Sanitizer, SanitizerSet, State, condition, handler_paths_with,
    handlers_with, transfer,
};

macro_rules! write_line {
    ($out:expr, $($arg:tt)*) => {{
        let _ = writeln!($out, $($arg)*);
    }};
}

/// Build the trace text for one project path.
pub(super) fn project(
    path: &Path,
    config_path: Option<&Path>,
    models: bool,
    stats: bool,
    no_generate: bool,
    theme: Theme,
) -> Result<String, plut_core::Error> {
    let root =
        fs::canonicalize(path).map_err(|_| plut_core::Error::NotFound(path.to_path_buf()))?;
    let config = Config::load(config_path, &root)?;
    let call_model = plut_rules::call_model::from_config(&config.taint);
    let project = Project::load(&root, &config, None, !no_generate)?;
    let targets = crate::rules_cli::resolve_targets(
        &config,
        matches!(project.model, plut_core::ModelSource::Plain),
        &[],
    );
    let mut out = String::new();

    if models {
        print_models(&mut out, &config.taint, theme);
        return Ok(out);
    }

    let extra_sinks: Vec<String> = config
        .trace
        .sinks
        .iter()
        .chain(config.taint.sinks.iter())
        .cloned()
        .collect();
    let sources = load_sources(&project)?;
    let seeds = plut_rules::project_handler_seeds(&project, &sources, &call_model);

    if stats {
        let coverage = plut_rules::trust_boundary_coverage_with_seeds(
            &project,
            &sources,
            &extra_sinks,
            &call_model,
            &seeds,
        );
        print_coverage(&mut out, &coverage, theme);
        return Ok(out);
    }

    let seeds_by_path: std::collections::BTreeMap<std::path::PathBuf, &[plut_rules::HandlerSeed]> =
        sources
            .iter()
            .enumerate()
            .map(|(index, (source, _))| {
                (
                    source.relative.clone(),
                    seeds.get(index).map_or(&[][..], Vec::as_slice),
                )
            })
            .collect();

    for target in targets {
        if let Some(semantics) = plut_rules::semantics_for_config(target, &config.semantics) {
            print_semantics(&mut out, &semantics, theme);
        }
    }

    for file in &project.files {
        if file.kind != FileKind::Luau || file.run_context == RunContext::Client {
            continue;
        }
        let source = fs::read_to_string(&file.path).map_err(|source| plut_core::Error::Read {
            path: file.path.clone(),
            source,
        })?;
        let Ok(parsed) = ParsedFile::parse(&source) else {
            continue;
        };
        let file_seeds = seeds_by_path.get(&file.relative).copied().unwrap_or(&[]);
        trace_handlers(
            &mut out,
            &parsed,
            file,
            &extra_sinks,
            &call_model,
            file_seeds,
            theme,
        );
    }

    Ok(out)
}

/// The parsed sources of a project.
type Sources = Vec<(plut_core::SourceFile, plut_syntax::LexedFile)>;

fn load_sources(project: &Project) -> Result<Sources, plut_core::Error> {
    let mut sources = Vec::new();
    for file in &project.files {
        if file.kind != FileKind::Luau {
            continue;
        }
        let source = fs::read_to_string(&file.path).map_err(|source| plut_core::Error::Read {
            path: file.path.clone(),
            source,
        })?;
        if let Ok(parsed) = ParsedFile::parse(&source) {
            sources.push((file.clone(), parsed.lexed()));
        }
    }
    Ok(sources)
}

fn print_coverage(out: &mut String, coverage: &plut_rules::Coverage, theme: Theme) {
    let percentage = if coverage.handlers == 0 {
        0.0
    } else {
        100.0 * coverage.reaching_sink as f64 / coverage.handlers as f64
    };
    write_line!(
        out,
        "{} {} handlers, {} with a client argument, {} with a tainted argument, {} reaching a modeled sink",
        theme.paint(Role::Accent, true, "trust boundary:"),
        theme.paint(Role::Strong, true, &coverage.handlers.to_string()),
        theme.paint(Role::Strong, true, &coverage.client_argument.to_string()),
        theme.paint(Role::Strong, true, &coverage.tainted_argument.to_string()),
        theme.paint(Role::Strong, true, &coverage.reaching_sink.to_string())
    );
    write_line!(
        out,
        "{} {}/{} ({percentage:.1}%)",
        theme.paint(Role::Accent, true, "coverage:"),
        theme.paint(Role::Strong, true, &coverage.reaching_sink.to_string()),
        theme.paint(Role::Muted, false, &coverage.handlers.to_string())
    );
    if coverage.handlers > 0 && coverage.client_argument == 0 {
        write_line!(
            out,
            "{} {}",
            theme.paint(Role::Accent, true, "warning:"),
            theme.paint(
                Role::Muted,
                false,
                "handlers were found but none has a modeled client argument; zero findings here does not mean the handlers are clean"
            )
        );
    }
}

fn trace_handlers(
    out: &mut String,
    parsed: &ParsedFile,
    file: &plut_core::SourceFile,
    extra_sinks: &[String],
    model: &CallModel,
    handler_seeds: &[plut_rules::HandlerSeed],
    theme: Theme,
) {
    let mut found = handlers_with(&parsed.ast, model);
    found.extend(plut_rules::ast_handlers(parsed, handler_seeds));
    let mut unique = std::collections::BTreeSet::new();
    found.retain(|handler| {
        let key = handler.body.start_position().map_or(0, Position::bytes);
        unique.insert(key)
    });
    let targets = handler_paths_with(&parsed.ast, model);
    if found.is_empty() && targets.is_empty() {
        return;
    }

    write_line!(
        out,
        "{} [{}]",
        theme.paint(Role::Strong, true, &file.relative.display().to_string()),
        theme.paint(Role::Accent, false, file.run_context.as_str())
    );

    for target in targets {
        write_line!(
            out,
            "  {} {target} (resolved by the project scan, not by trace)",
            theme.paint(Role::Accent, false, "handler target")
        );
    }

    for handler in found {
        let params: Vec<String> = handler
            .body
            .parameters()
            .iter()
            .filter_map(|parameter| match parameter {
                plut_syntax::full_moon::ast::Parameter::Name(token) => {
                    Some(token.token().to_string())
                }
                plut_syntax::full_moon::ast::Parameter::Ellipsis(_) => {
                    Some(plut_taint::VARARG.to_owned())
                }
                _ => None,
            })
            .collect();
        let (line, column) = line_col(parsed, handler.body.block());

        write_line!(
            out,
            "  {} at {}:{} params: {}",
            theme.paint(Role::Accent, false, "handler"),
            theme.paint(Role::Muted, false, &line.to_string()),
            theme.paint(Role::Muted, false, &column.to_string()),
            if params.is_empty() {
                "-".to_owned()
            } else {
                params.join(", ")
            }
        );

        let cfg = Cfg::build(handler.body.block());
        let states = cfg.analyze_with(handler.initial_state(), model);
        for (id, state) in states.iter().enumerate() {
            let Some(state) = state else {
                continue;
            };
            for call in calls_in_node(cfg.node(id)) {
                print_call(out, parsed, &call, state, extra_sinks, model, theme);
            }
        }
    }
}

struct CallCollect {
    calls: Vec<FunctionCall>,
}

impl Visitor for CallCollect {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        self.calls.push(call.clone());
    }
}

fn calls_in_node(node: &Node<'_>) -> Vec<FunctionCall> {
    let mut collect = CallCollect { calls: Vec::new() };
    match node {
        Node::Stmt(statement) => statement.visit(&mut collect),
        Node::Condition(expression) => expression.visit(&mut collect),
        Node::Last(statement) => statement.visit(&mut collect),
        _ => {}
    }
    collect.calls
}

fn print_models(out: &mut String, model: &plut_core::TaintConfig, theme: Theme) {
    write_line!(out, "{}", theme.paint(Role::Accent, true, "taint model"));
    if model.is_empty() {
        write_line!(out, "  {}", theme.paint(Role::Muted, false, "empty"));
        return;
    }
    for (label, values) in [
        ("handlers", &model.handlers),
        ("sources", &model.sources),
        ("propagators", &model.propagators),
        ("sinks", &model.sinks),
        ("sanitizers", &model.sanitizers),
    ] {
        if !values.is_empty() {
            write_line!(
                out,
                "  {}: {}",
                theme.paint(Role::Muted, false, label),
                values.join(", ")
            );
        }
    }
}

fn print_semantics(out: &mut String, semantics: &plut_rules::SemanticsSummary, theme: Theme) {
    write_line!(
        out,
        "{} {}",
        theme.paint(Role::Accent, true, "semantics"),
        theme.paint(Role::Strong, true, semantics.runtime)
    );
    semantics_line(out, theme, "sources", &semantics.source_vars);
    semantics_line(out, theme, "source calls", &semantics.source_calls);
    semantics_line(out, theme, "serve callbacks", &semantics.serve_calls);
    semantics_line(out, theme, "command sinks", &semantics.command_sinks);
    semantics_line(out, theme, "path sinks", &semantics.path_first_sinks);
    semantics_line(
        out,
        theme,
        "path sinks (either argument)",
        &semantics.path_any_sinks,
    );
    semantics_line(out, theme, "url sinks", &semantics.url_sinks);
    semantics_line(out, theme, "log sinks", &semantics.log_sinks);
}

fn semantics_line(out: &mut String, theme: Theme, label: &str, values: &[String]) {
    if !values.is_empty() {
        write_line!(
            out,
            "  {}: {}",
            theme.paint(Role::Muted, false, label),
            values.join(", ")
        );
    }
}

fn print_call(
    out: &mut String,
    parsed: &ParsedFile,
    call: &FunctionCall,
    state: &State,
    extra_sinks: &[String],
    model: &CallModel,
    theme: Theme,
) {
    let path = condition::call_path(call);
    let method = last_method(call);
    let label = if path.is_empty() {
        method.clone().unwrap_or_else(|| "?".to_owned())
    } else {
        let mut parts = path.clone();
        if let Some(method) = &method {
            parts.push(method.clone());
        }
        parts.join(".")
    };

    let (line, column) = line_col(parsed, call);
    let sink = if plut_rules::is_modeled_sink_with(call, extra_sinks) {
        theme.paint(Role::Err, true, " [sink]")
    } else {
        String::new()
    };
    let yielding = if is_yield(method.as_deref(), &path) {
        theme.paint(Role::Warn, false, " [yield]")
    } else {
        String::new()
    };

    write_line!(
        out,
        "    {} {} at {}:{}{sink}{yielding}",
        theme.paint(Role::Accent, false, "call"),
        theme.paint(Role::Strong, true, &label),
        theme.paint(Role::Muted, false, &line.to_string()),
        theme.paint(Role::Muted, false, &column.to_string())
    );

    for (index, argument) in arguments(call).iter().enumerate() {
        let taint = transfer::expression_with(argument, state, model);
        let sanitized = condition::binding_of(argument).map_or_else(
            || "n/a".to_owned(),
            |binding| {
                let names = sanitizer_names(state.sanitizers(&binding));
                if names.is_empty() {
                    "none".to_owned()
                } else {
                    names.join(", ")
                }
            },
        );

        if taint.is_tainted() || sanitized != "none" {
            write_line!(
                out,
                "      {} {index}: {} taint={:?} tags={:?} sanitizers={sanitized}",
                theme.paint(Role::Muted, false, "arg"),
                argument.to_string().trim(),
                taint.level,
                taint.tags
            );
        }
    }
}

fn line_col(parsed: &ParsedFile, node: &impl plut_syntax::full_moon::node::Node) -> (usize, usize) {
    let bytes = node.start_position().map_or(0, Position::bytes);
    parsed.line_index.line_col(bytes)
}

fn last_method(call: &FunctionCall) -> Option<String> {
    call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
        _ => None,
    })
}

fn arguments(call: &FunctionCall) -> Vec<&Expression> {
    let suffixes: Vec<&Suffix> = call.suffixes().collect();
    let arguments = suffixes.iter().rev().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        _ => None,
    });
    let Some(FunctionArgs::Parentheses { arguments, .. }) = arguments else {
        return Vec::new();
    };
    arguments.iter().collect()
}

fn is_yield(method: Option<&str>, path: &[String]) -> bool {
    let method = method.unwrap_or_default();
    let path = path.join(".").to_ascii_lowercase();
    matches!(
        method,
        "wait"
            | "Wait"
            | "SetAsync"
            | "UpdateAsync"
            | "GetAsync"
            | "IncrementAsync"
            | "RemoveAsync"
            | "UserOwnsGamePassAsync"
            | "PromptGamePassPurchase"
            | "InvokeClient"
            | "FilterStringAsync"
            | "RequestAsync"
            | "PublishAsync"
            | "TeleportAsync"
            | "Teleport"
    ) || path.contains("marketplaceservice")
        || path.contains("datastore")
}

fn sanitizer_names(set: SanitizerSet) -> Vec<&'static str> {
    const ALL: &[Sanitizer] = &[
        Sanitizer::TypeNumber,
        Sanitizer::TypeString,
        Sanitizer::TypeInstance,
        Sanitizer::TypeTable,
        Sanitizer::NotNan,
        Sanitizer::Finite,
        Sanitizer::Utf8,
        Sanitizer::BoundedLength,
        Sanitizer::IsA,
        Sanitizer::IsDescendantOf,
        Sanitizer::Distance,
        Sanitizer::Owner,
        Sanitizer::OwnerKey,
        Sanitizer::FilteredText,
        Sanitizer::PositiveBound,
        Sanitizer::Integer,
        Sanitizer::Authorized,
        Sanitizer::UrlAllowlist,
    ];
    ALL.iter()
        .filter(|sanitizer| set.contains(**sanitizer))
        .map(|sanitizer| match sanitizer {
            Sanitizer::TypeNumber => "TypeNumber",
            Sanitizer::TypeString => "TypeString",
            Sanitizer::TypeInstance => "TypeInstance",
            Sanitizer::TypeTable => "TypeTable",
            Sanitizer::NotNan => "NotNan",
            Sanitizer::Finite => "Finite",
            Sanitizer::Utf8 => "Utf8",
            Sanitizer::BoundedLength => "BoundedLength",
            Sanitizer::IsA => "IsA",
            Sanitizer::IsDescendantOf => "IsDescendantOf",
            Sanitizer::Distance => "Distance",
            Sanitizer::Owner => "Owner",
            Sanitizer::OwnerKey => "OwnerKey",
            Sanitizer::FilteredText => "FilteredText",
            Sanitizer::PositiveBound => "PositiveBound",
            Sanitizer::Integer => "Integer",
            Sanitizer::Authorized => "Authorized",
            Sanitizer::UrlAllowlist => "UrlAllowlist",
        })
        .collect()
}
