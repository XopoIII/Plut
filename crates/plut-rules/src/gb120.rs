//! `GB120`: a client-controlled value reaches a project-defined sink.
//!
//! Every game has its own authoritative calls: a service wrapper, a profile
//! method, a remote dispatcher. `[taint]` in `plut.toml` names them, and this rule
//! runs the same handler-to-callee walk as the built-in sink rules:
//!
//! ```toml
//! [taint]
//! sinks = ["Services.handle", "Profile.add:param:2"]
//! sanitizers = ["isValid"]
//! ```
//!
//! A selector is `Name`, `Name:param:N` (one-based) or `Name:return`. A path
//! matches the full dotted path, the first segment or the last segment,
//! case-insensitively. The rule is opt-in: a project that declares no model gets
//! nothing.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Selector, Severity, SourceFile, Span, TaintConfig};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::{Expression, Stmt};
use plut_syntax::full_moon::node::Node as _;
use plut_taint::{Node, State, condition, transfer};

use crate::RuleMeta;
use crate::finding;
use crate::with_remediation;

/// `GB120` is project-level: it needs the handler and the calls it reaches.
pub static GB120: RuleMeta = RuleMeta {
    id: "GB120",
    name: "client-value-reaches-project-sink",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(20),
    targets: crate::TargetMask::ROBLOX,
    contexts: crate::ContextMask::SERVER,
    summary: "a client-controlled value reaches a sink declared in [taint]",
    default_enabled: false,
};

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB120.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB120.default_enabled,
    }
}

/// Report configured sinks reached from a handler.
#[must_use]
pub fn check_project(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    model: &TaintConfig,
) -> Vec<Finding> {
    check_project_with_seeds(project, sources, switches, model, &[])
}

/// Report configured sinks reached from a handler, including project-resolved handlers.
#[must_use]
pub fn check_project_with_seeds(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    model: &TaintConfig,
    seeds: &[Vec<crate::HandlerSeed>],
) -> Vec<Finding> {
    if !enabled(switches) || model.is_empty() {
        return Vec::new();
    }
    let (Ok(sinks), Ok(sanitizers)) = (model.sink_selectors(), model.sanitizer_selectors()) else {
        return Vec::new();
    };

    let call_model = crate::call_model::from_config(model);
    crate::flow::run_model(
        project,
        sources,
        |ctx, node, state, _guarded, _origins| {
            sink(ctx, node, state, &sinks, &sanitizers, &call_model)
        },
        None,
        false,
        &call_model,
        seeds,
    )
}

fn sink(
    ctx: &crate::FileCtx<'_>,
    node: &Node<'_>,
    state: &State,
    sinks: &[Selector],
    sanitizers: &[Selector],
    call_model: &plut_taint::CallModel,
) -> Vec<Finding> {
    let Node::Stmt(Stmt::FunctionCall(call)) = node else {
        return Vec::new();
    };
    let path = condition::call_path(call);
    let arguments = crate::flow::call_arguments(call);

    for selector in sinks {
        if !selector.matches(&path) {
            continue;
        }
        let indexes: Vec<usize> = selector
            .argument()
            .map_or_else(|| (0..arguments.len()).collect(), |index| vec![index]);

        for index in indexes {
            let Some(argument) = arguments.get(index) else {
                continue;
            };
            if !is_untrusted(argument, state, sanitizers, call_model) {
                continue;
            }
            return vec![build(ctx, call, argument, selector, index)];
        }
    }

    Vec::new()
}

/// Whether the expression carries taint and no configured sanitizer wraps it.
fn is_untrusted(
    expression: &Expression,
    state: &State,
    sanitizers: &[Selector],
    call_model: &plut_taint::CallModel,
) -> bool {
    !is_sanitized(expression, sanitizers)
        && transfer::expression_with(expression, state, call_model).is_tainted()
}

fn is_sanitized(expression: &Expression, sanitizers: &[Selector]) -> bool {
    match expression {
        Expression::FunctionCall(call) => {
            let path = condition::call_path(call);
            sanitizers.iter().any(|selector| selector.matches(&path))
        }
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => is_sanitized(expression, sanitizers),
        _ => false,
    }
}

fn build(
    ctx: &crate::FileCtx<'_>,
    call: &plut_syntax::full_moon::ast::FunctionCall,
    argument: &Expression,
    selector: &Selector,
    index: usize,
) -> Finding {
    let label = condition::binding_of(argument).map_or_else(
        || argument.to_string().trim().to_owned(),
        |binding| binding.as_str().to_owned(),
    );
    let span = span_of(call).unwrap_or_default();

    with_remediation(
        finding(
            &GB120,
            ctx,
            span,
            format!(
                "the client-controlled value '{label}' reaches the configured sink \
                 '{}' (argument {})",
                selector.path(),
                index + 1
            ),
            Some(
                "Validate the value before this call, or remove the call from \
                 [taint] sinks if it is not authoritative."
                    .to_owned(),
            ),
        ),
        "A client can choose this value, and the project declared this call \
         authoritative.",
        "Validate, clamp or sanitize the value, or make the decision on the server.",
    )
}

fn span_of(call: &plut_syntax::full_moon::ast::FunctionCall) -> Option<Span> {
    Some(Span::new(
        call.start_position()?.bytes(),
        call.end_position()?.bytes(),
    ))
}
