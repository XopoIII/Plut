//! `plut trace`: explain what the taint engine sees in a project.
//!
//! The normal scan reports findings. This command reports the inputs to a finding: the
//! handlers, the taint on each call argument, and the sanitizers that are (or are not)
//! present. It is the tool for answering "why is this quiet?" without guessing.

use std::fs;
use std::path::PathBuf;

use clap::Args as ClapArgs;
use plut_core::{Config, FileKind, Project, RunContext};
use plut_report::style::Role;
use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::{Call, Expression, FunctionArgs, FunctionCall, Suffix};
use plut_syntax::full_moon::tokenizer::Position;
use plut_syntax::full_moon::visitors::{Visit, Visitor};
use plut_taint::{
    CallModel, Cfg, Node, Sanitizer, SanitizerSet, State, condition, handler_paths_with,
    handlers_with, transfer,
};

use crate::color::{outln, theme};

/// Arguments for `plut trace`.
#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Files or directories to trace. Defaults to the current directory.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Print a trust-boundary coverage summary instead of the handler trace.
    #[arg(long)]
    pub stats: bool,

    /// Print the effective [taint] model and exit.
    #[arg(long)]
    pub models: bool,

    /// Use this configuration file instead of `plut.toml`.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Never run `rojo sourcemap`; use only what is on disk.
    #[arg(long)]
    pub no_generate: bool,
}

/// Print the taint engine's view of every handler in the project.
pub(crate) fn run(args: &Args) -> Result<(), plut_core::Error> {
    let paths = if args.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        args.paths.clone()
    };

    for path in paths {
        let root = fs::canonicalize(&path).map_err(|_| plut_core::Error::NotFound(path.clone()))?;
        let config = Config::load(args.config.as_deref(), &root)?;
        let call_model = plut_rules::call_model::from_config(&config.taint);
        let project = Project::load(&root, &config, None, !args.no_generate)?;
        let targets = crate::rules_cli::resolve_targets(
            &config,
            matches!(project.model, plut_core::ModelSource::Plain),
            &[],
        );

        if args.models {
            print_models(&config.taint);
            continue;
        }

        // A [taint] sink is authoritative for the coverage summary and the call
        // labels as well, so trace shows the project's own model.
        let extra_sinks: Vec<String> = config
            .trace
            .sinks
            .iter()
            .chain(config.taint.sinks.iter())
            .cloned()
            .collect();

        if args.stats {
            let sources = load_sources(&project)?;
            print_coverage(&plut_rules::trust_boundary_coverage_with(
                &project,
                &sources,
                &extra_sinks,
                &call_model,
            ));
            continue;
        }

        for target in targets {
            if let Some(semantics) = plut_rules::semantics_for_config(target, &config.semantics) {
                print_semantics(&semantics);
            }
        }

        for file in &project.files {
            if file.kind != FileKind::Luau || file.run_context == RunContext::Client {
                continue;
            }

            let source =
                fs::read_to_string(&file.path).map_err(|source| plut_core::Error::Read {
                    path: file.path.clone(),
                    source,
                })?;
            let Ok(parsed) = ParsedFile::parse(&source) else {
                continue;
            };

            trace_handlers(&parsed, file, &extra_sinks, &call_model);
        }
    }

    Ok(())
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

fn print_coverage(coverage: &plut_rules::Coverage) {
    let percentage = if coverage.handlers == 0 {
        0.0
    } else {
        100.0 * coverage.reaching_sink as f64 / coverage.handlers as f64
    };
    let theme = theme();
    outln!(
        "{} {} handlers, {} with a client argument, {} with a tainted argument, {} reaching a modeled sink",
        theme.paint(Role::Accent, true, "trust boundary:"),
        theme.paint(Role::Strong, true, &coverage.handlers.to_string()),
        theme.paint(Role::Strong, true, &coverage.client_argument.to_string()),
        theme.paint(Role::Strong, true, &coverage.tainted_argument.to_string()),
        theme.paint(Role::Strong, true, &coverage.reaching_sink.to_string())
    );
    outln!(
        "{} {}/{} ({percentage:.1}%)",
        theme.paint(Role::Accent, true, "coverage:"),
        theme.paint(Role::Strong, true, &coverage.reaching_sink.to_string()),
        theme.paint(Role::Muted, false, &coverage.handlers.to_string())
    );
}

fn trace_handlers(
    parsed: &ParsedFile,
    file: &plut_core::SourceFile,
    extra_sinks: &[String],
    model: &CallModel,
) {
    let found = handlers_with(&parsed.ast, model);
    let targets = handler_paths_with(&parsed.ast, model);
    if found.is_empty() && targets.is_empty() {
        return;
    }

    let theme = theme();
    outln!(
        "{} [{}]",
        theme.paint(Role::Strong, true, &file.relative.display().to_string()),
        theme.paint(Role::Accent, false, file.run_context.as_str())
    );

    for target in targets {
        outln!(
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
                _ => None,
            })
            .collect();
        let (line, column) = line_col(parsed, handler.body.block());

        outln!(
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
                print_call(parsed, &call, state, extra_sinks, model);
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

/// Every call in one CFG node, including calls nested in assignments and conditions.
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

fn print_models(model: &plut_core::TaintConfig) {
    let theme = theme();
    outln!("{}", theme.paint(Role::Accent, true, "taint model"));
    if model.is_empty() {
        outln!("  {}", theme.paint(Role::Muted, false, "empty"));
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
            outln!(
                "  {}: {}",
                theme.paint(Role::Muted, false, label),
                values.join(", ")
            );
        }
    }
}

fn print_semantics(semantics: &plut_rules::SemanticsSummary) {
    let theme = theme();
    outln!(
        "{} {}",
        theme.paint(Role::Accent, true, "semantics"),
        theme.paint(Role::Strong, true, semantics.runtime)
    );
    let line = |label: &str, values: &[String]| {
        if !values.is_empty() {
            outln!(
                "  {}: {}",
                theme.paint(Role::Muted, false, label),
                values.join(", ")
            );
        }
    };
    line("sources", &semantics.source_vars);
    line("source calls", &semantics.source_calls);
    line("serve callbacks", &semantics.serve_calls);
    line("command sinks", &semantics.command_sinks);
    line("path sinks", &semantics.path_first_sinks);
    line("path sinks (either argument)", &semantics.path_any_sinks);
    line("url sinks", &semantics.url_sinks);
    line("log sinks", &semantics.log_sinks);
}

fn print_call(
    parsed: &ParsedFile,
    call: &FunctionCall,
    state: &State,
    extra_sinks: &[String],
    model: &CallModel,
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

    let theme = theme();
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

    outln!(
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
            outln!(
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
        })
        .collect()
}
