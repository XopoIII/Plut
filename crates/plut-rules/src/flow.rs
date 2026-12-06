//! Follow a remote handler into the functions it calls, carrying the taint of the
//! arguments.
//!
//! `GB113` answers a reachability question: is this function called from a handler, and
//! does its body contain a race? The sink rules need one more fact: which parameters are
//! client-controlled at the call. This module builds the same call graph, seeds each
//! callee parameter from a tainted argument, and runs the rule's sink check on every
//! reachable node.
//!
//! It is a may-analysis. A parameter is tainted when any reachable call passes a tainted
//! value into it; a later call with a clean value does not clear it. That is deliberate:
//! a sink that can receive client data must be checked, even if one caller is safe.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use plut_core::{Finding, Project, SourceFile};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::{
    Call, Expression, FunctionArgs, FunctionBody, FunctionCall, LastStmt, Suffix,
};
use plut_syntax::full_moon::node::Node as _;
use plut_syntax::full_moon::tokenizer::Position;
use plut_syntax::full_moon::visitors::{Visit, Visitor};
use plut_taint::{Binding, Cfg, Node, State, TaintValue, condition, transfer};

use crate::FileCtx;
use crate::gb103::resolve;
use crate::gb113::cross;

mod coverage;
mod seed;

pub use coverage::Coverage;
pub(crate) use coverage::coverage;
use seed::{enqueue_closure, seed_handlers, start};

/// The handler that seeded a reachable function. The index is stable for one run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Origin {
    /// The handler has at least one client-controlled parameter after the player.
    pub client_argument: bool,
}

/// A function body reached during the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    file: usize,
    start: usize,
}

#[derive(Clone)]
struct Seed {
    state: State,
    guarded: bool,
    origins: BTreeSet<usize>,
}

#[derive(Clone)]
struct Work {
    key: Key,
    name: Option<String>,
    body: FunctionBody,
    state: State,
    guarded: bool,
    origins: BTreeSet<usize>,
}

/// The immutable context shared by the two worklist passes.
#[derive(Clone, Copy)]
struct Pass<'a> {
    data: &'a [Option<cross::FileData>],
    project: &'a Project,
    fields: &'a BTreeMap<String, usize>,
    body_ownership: Option<&'a [String]>,
    summaries: Option<&'a BTreeMap<String, TaintValue>>,
}

/// Run `sink` over every node reachable from a remote handler. The sink returns the
/// findings for one node; the caller keeps its own rule metadata and message.
// The worklist loop reads better as one function: every branch touches the same queues
// and seed map, and splitting it would pass eight mutable locals through a helper.
#[allow(clippy::too_many_lines)]
pub(crate) fn run<F>(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    sink: F,
    ownership: Option<&[String]>,
    summaries: bool,
) -> Vec<Finding>
where
    F: FnMut(&FileCtx<'_>, &Node<'_>, &State, bool, &BTreeSet<usize>) -> Vec<Finding>,
{
    run_with_meta(project, sources, sink, ownership, summaries).0
}

/// Run the walk and also return the handlers that seeded it.
pub(crate) fn run_with_meta<F>(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    mut sink: F,
    ownership: Option<&[String]>,
    summaries: bool,
) -> (Vec<Finding>, Vec<Origin>)
where
    F: FnMut(&FileCtx<'_>, &Node<'_>, &State, bool, &BTreeSet<usize>) -> Vec<Finding>,
{
    let files: Vec<&SourceFile> = sources.iter().map(|(file, _)| file).collect();
    let index = resolve::Index::build(project, &files);
    let data = cross::build_data(sources, &index);
    let fields = cross::collect_fields(&data);
    let body_ownership: Option<Vec<String>> = ownership.map(without_owner);

    let mut seeds: BTreeMap<Key, Seed> = BTreeMap::new();
    let mut queue: VecDeque<Work> = VecDeque::new();
    let mut origins = Vec::new();
    seed_handlers(
        &data,
        &fields,
        &mut seeds,
        &mut queue,
        &mut origins,
        body_ownership.as_deref(),
    );

    let pass = Pass {
        data: &data,
        project,
        fields: &fields,
        body_ownership: body_ownership.as_deref(),
        summaries: None,
    };

    if !summaries {
        let mut collected = BTreeMap::new();
        let findings = run_pass(
            &pass,
            &mut seeds,
            &mut queue,
            Some(&mut sink),
            &mut collected,
        );
        return (findings, origins);
    }

    let initial_seeds = seeds.clone();
    let initial_queue = queue.clone();
    let mut collected = BTreeMap::new();
    run_pass::<F>(&pass, &mut seeds, &mut queue, None, &mut collected);
    seeds = initial_seeds;
    queue = initial_queue;
    let pass = Pass {
        summaries: Some(&collected),
        ..pass
    };
    let mut ignored = BTreeMap::new();
    let findings = run_pass(&pass, &mut seeds, &mut queue, Some(&mut sink), &mut ignored);
    (findings, origins)
}

// The worklist loop reads better as one function: every branch touches the same queues
// and seed map, and splitting it would pass eight mutable locals through a helper.
#[allow(clippy::too_many_lines)]
fn run_pass<F>(
    pass: &Pass<'_>,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
    mut sink: Option<&mut F>,
    collected: &mut BTreeMap<String, TaintValue>,
) -> Vec<Finding>
where
    F: FnMut(&FileCtx<'_>, &Node<'_>, &State, bool, &BTreeSet<usize>) -> Vec<Finding>,
{
    let mut out = Vec::new();

    while let Some(work) = queue.pop_front() {
        let Some(item) = pass.data.get(work.key.file).and_then(Option::as_ref) else {
            continue;
        };

        let ctx = FileCtx {
            file: &item.source,
            parsed: &item.parsed,
            dependencies: &pass.project.dependencies,
        };
        let mut state = work.state;
        if let Some(summaries) = pass.summaries {
            state.set_summaries(summaries.clone());
        }
        let cfg = Cfg::build_with_player(work.body.block(), state.player().cloned());
        let states = cfg.analyze(state);

        if let Some(name) = &work.name {
            let returned = return_taint(&cfg, &states);
            collected
                .entry(name.clone())
                .and_modify(|value| *value = value.join(returned))
                .or_insert(returned);
        }

        for (id, state) in states.iter().enumerate() {
            let Some(state) = state else {
                continue;
            };

            if let Some(sink) = sink.as_mut() {
                let sink = &mut **sink;
                out.extend(sink(&ctx, cfg.node(id), state, work.guarded, &work.origins));
            }

            for call in calls_in_node(cfg.node(id)) {
                for argument in call_arguments(&call) {
                    if let Expression::Function(function) = argument {
                        let body = function.body().clone();
                        let guarded = work.guarded
                            || pass.body_ownership.is_some_and(|sanitizers| {
                                crate::guard::has_ownership_check(&body, sanitizers)
                            });
                        enqueue_closure(
                            work.key.file,
                            body,
                            state.clone(),
                            guarded,
                            work.origins.clone(),
                            seeds,
                            queue,
                        );
                    }
                }

                let Some(info) = cross::call_info(&call, &[]) else {
                    continue;
                };
                let Some((target, function)) =
                    cross::resolve_call(pass.data, pass.fields, work.key.file, &info)
                else {
                    continue;
                };

                let mut next = if function.closure {
                    let mut captured = state.clone();
                    for parameter in &function.params {
                        captured.clear(&Binding::new(parameter.clone()));
                    }
                    captured
                } else {
                    State::default()
                };
                let mut seeded = function.closure;

                for (position, argument) in call_arguments(&call).iter().enumerate() {
                    let taint = transfer::expression(argument, state);
                    if !taint.is_tainted() {
                        continue;
                    }

                    // A method call receives the receiver as the implicit first parameter.
                    let slot = if info.method.is_some() {
                        position + 1
                    } else {
                        position
                    };

                    if let Some(name) = function.params.get(slot) {
                        let parameter = Binding::new(name.clone());
                        next.assign(&parameter, TaintValue::tainted(taint.tags));

                        // A check in the caller still protects the callee parameter.
                        if let Some(binding) = condition::binding_of(argument) {
                            next.copy_sanitizers_from(state, &binding, &parameter);
                        }

                        seeded = true;
                    }
                }

                if !seeded {
                    continue;
                }

                let key = Key {
                    file: target,
                    start: start(&function.body),
                };
                let guarded = is_guarded(
                    work.guarded,
                    &work.body,
                    function,
                    pass.body_ownership,
                    &call,
                );
                let changed = if let Some(existing) = seeds.get_mut(&key) {
                    let state_changed = existing.state.join(&next);
                    let guard_changed = existing.guarded && !guarded;
                    existing.guarded &= guarded;
                    let before = existing.origins.len();
                    existing.origins.extend(work.origins.iter().copied());
                    let origin_changed = existing.origins.len() != before;
                    state_changed || guard_changed || origin_changed
                } else {
                    seeds.insert(
                        key,
                        Seed {
                            state: next.clone(),
                            guarded,
                            origins: work.origins.clone(),
                        },
                    );
                    true
                };

                if changed {
                    let seed = &seeds[&key];
                    queue.push_back(Work {
                        key,
                        name: Some(function.name.clone()),
                        body: function.body.clone(),
                        state: seed.state.clone(),
                        guarded: seed.guarded,
                        origins: seed.origins.clone(),
                    });
                }
            }
        }
    }

    out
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

/// The taint of every `return` in one function, joined into one summary.
fn return_taint(cfg: &Cfg<'_>, states: &[Option<State>]) -> TaintValue {
    let mut value = TaintValue::CLEAN;
    for (id, state) in states.iter().enumerate() {
        let Some(state) = state else {
            continue;
        };
        if let Node::Last(LastStmt::Return(ret)) = cfg.node(id) {
            for expression in ret.returns() {
                value = value.join(transfer::expression(expression, state));
            }
        }
    }
    value
}

fn without_owner(sanitizers: &[String]) -> Vec<String> {
    sanitizers
        .iter()
        .filter(|name| !name.eq_ignore_ascii_case("owner"))
        .cloned()
        .collect()
}

fn is_guarded(
    already: bool,
    body: &FunctionBody,
    function: &cross::Function,
    body_ownership: Option<&[String]>,
    call: &FunctionCall,
) -> bool {
    let callee_body = body_ownership
        .is_some_and(|sanitizers| crate::guard::has_ownership_check(&function.body, sanitizers));
    let caller = body_ownership.is_some_and(|sanitizers| {
        let span = call.start_position().map_or(usize::MAX, Position::bytes);
        crate::guard::has_ownership_check_before(body, span, sanitizers)
    });
    already || callee_body || caller
}

fn call_arguments(call: &FunctionCall) -> Vec<&Expression> {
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
