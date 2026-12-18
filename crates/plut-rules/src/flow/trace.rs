//! Source-to-sink steps for the flow walk.
//!
//! A step is built only from a location the walk actually visited: a handler
//! parameter, a call that seeds a callee, a closure argument, or the sink the rule
//! reported. When the walk has no path, the finding keeps an empty trace rather than
//! an invented one.

use plut_core::{Finding, SourceFile, Span, TraceStep, TraceStepKind};
use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::{Expression, FunctionCall};
use plut_syntax::full_moon::node::Node as _;
use plut_taint::Handler;

/// The longest path kept on one work item. A deeper flow still reports its finding;
/// the witness just stops growing.
pub(super) const MAX_PATH: usize = 32;

/// How many client parameters become source steps.
const MAX_SOURCES: usize = 4;

/// One step at a byte span, with the line and column resolved from the file.
pub(super) fn step(
    kind: TraceStepKind,
    file: &SourceFile,
    parsed: &ParsedFile,
    span: Span,
    label: String,
) -> TraceStep {
    let (line, column) = parsed.line_index.line_col(span.start);
    TraceStep {
        kind,
        path: file.relative.clone(),
        line,
        column,
        span,
        label,
    }
}

/// The client-controlled parameters of a handler, one source step each.
pub(super) fn sources(file: &SourceFile, parsed: &ParsedFile, handler: &Handler) -> Vec<TraceStep> {
    handler
        .params
        .iter()
        .take(MAX_SOURCES)
        .filter_map(|param| {
            let (start, end) = handler.parameter_range(param)?;
            Some(step(
                TraceStepKind::Source,
                file,
                parsed,
                Span::new(start, end),
                format!("parameter '{param}'"),
            ))
        })
        .collect()
}

/// The call that carries taint into a callee.
pub(super) fn call(
    file: &SourceFile,
    parsed: &ParsedFile,
    call: &FunctionCall,
    callee: &str,
) -> Option<TraceStep> {
    let span = Span::new(call.start_position()?.bytes(), call.end_position()?.bytes());
    Some(step(
        TraceStepKind::Propagation,
        file,
        parsed,
        span,
        format!("call to {callee}"),
    ))
}

/// A closure argument, which captures the caller's state.
pub(super) fn closure(
    file: &SourceFile,
    parsed: &ParsedFile,
    expression: &Expression,
) -> Option<TraceStep> {
    let span = Span::new(
        expression.start_position()?.bytes(),
        expression.end_position()?.bytes(),
    );
    Some(step(
        TraceStepKind::Propagation,
        file,
        parsed,
        span,
        "closure".to_owned(),
    ))
}

/// The sink step, read from the finding the rule built.
pub(super) fn sink(finding: &Finding) -> TraceStep {
    TraceStep {
        kind: TraceStepKind::Sink,
        path: finding.path.clone(),
        line: finding.line,
        column: finding.column,
        span: finding.span,
        label: "sink".to_owned(),
    }
}

/// Append a step, dropping a consecutive duplicate and keeping the path bounded.
pub(super) fn append(path: &mut Vec<TraceStep>, next: TraceStep) {
    if path
        .last()
        .is_some_and(|last| last.path == next.path && last.span == next.span)
    {
        return;
    }
    if path.len() < MAX_PATH {
        path.push(next);
    }
}

/// Keep one witness per seed: the first non-empty path wins, and a later call does not
/// replace it. Returns whether the stored path changed.
pub(super) fn merge(stored: &mut Vec<TraceStep>, incoming: Vec<TraceStep>) -> bool {
    if stored.is_empty() && !incoming.is_empty() {
        *stored = incoming;
        return true;
    }
    false
}
