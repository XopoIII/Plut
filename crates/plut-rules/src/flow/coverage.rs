//! Cross-module trust-boundary coverage for `plut trace --stats`.
//!
//! The walk reuses the rule flow engine: the same handler seeds, the same callees, and
//! the same taint state. It counts a handler as reaching a sink when a tainted argument
//! or receiver reaches a modeled sink anywhere on a reachable path.

use std::collections::BTreeSet;

use plut_core::{Project, SourceFile};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::FunctionCall;
use plut_taint::{Binding, CallModel, Node, State, condition, transfer};

use crate::sink::is_modeled_sink_with;

use super::{call_arguments, calls_in_node, run_with_meta};

/// One coverage summary for a project.
#[derive(Debug, Clone, Copy, Default)]
pub struct Coverage {
    /// Every seeded server handler.
    pub handlers: usize,
    /// Handlers with at least one client-controlled parameter after the player.
    pub client_argument: usize,
    /// Handlers whose reachable code passes a tainted value to a call.
    pub tainted_argument: usize,
    /// Handlers whose reachable code passes a tainted value to an authoritative sink.
    pub reaching_sink: usize,
}

/// Run the project flow and count handler coverage.
pub(crate) fn coverage(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    extra_sinks: &[String],
    model: &CallModel,
    seeds: &[Vec<crate::HandlerSeed>],
) -> Coverage {
    let mut tainted: BTreeSet<usize> = BTreeSet::new();
    let mut reaching: BTreeSet<usize> = BTreeSet::new();

    let (_findings, origins) = run_with_meta(
        project,
        sources,
        |_ctx, node, state, _guarded, origins| {
            if node_has_tainted_argument(node, state, model) {
                tainted.extend(origins.iter().copied());
            }
            if node_reaches_sink(node, state, extra_sinks, model) {
                reaching.extend(origins.iter().copied());
            }
            Vec::new()
        },
        None,
        true,
        model,
        seeds,
    );

    Coverage {
        handlers: origins.len(),
        client_argument: origins
            .iter()
            .filter(|origin| origin.client_argument)
            .count(),
        tainted_argument: tainted.len(),
        reaching_sink: reaching.len(),
    }
}

fn node_has_tainted_argument(node: &Node<'_>, state: &State, model: &CallModel) -> bool {
    calls_in_node(node)
        .iter()
        .any(|call| call_has_tainted_argument(call, state, model))
}

fn node_reaches_sink(node: &Node<'_>, state: &State, extra: &[String], model: &CallModel) -> bool {
    calls_in_node(node).iter().any(|call| {
        is_modeled_sink_with(call, extra)
            && (call_has_tainted_argument(call, state, model) || receiver_tainted(call, state))
    })
}

fn call_has_tainted_argument(call: &FunctionCall, state: &State, model: &CallModel) -> bool {
    call_arguments(call)
        .iter()
        .any(|argument| transfer::expression_with(argument, state, model).is_tainted())
}

fn receiver_tainted(call: &FunctionCall, state: &State) -> bool {
    condition::call_path(call)
        .first()
        .is_some_and(|root| state.get(&Binding::new(root.clone())).is_tainted())
}
