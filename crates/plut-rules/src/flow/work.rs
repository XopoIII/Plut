//! The worklist that walks a project's handlers and seeds callees.
//!
//! `run_pass` owns the queue loop; each helper below makes one decision, so no single
//! function carries the whole traversal.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use plut_core::{Finding, TraceStep};
use plut_syntax::full_moon::ast::{Expression, FunctionBody, FunctionCall};
use plut_taint::{
    Binding, CallModel, Cfg, Node, ReturnSummary, State, TaintValue, condition, transfer,
};

use super::seed::{enqueue_closure, start};
use super::{Key, Pass, Seed, Summary, Work, call_arguments, calls_in_node, is_guarded};
use crate::FileCtx;
use crate::gb113::cross;

pub(super) fn run_pass<F>(
    pass: &Pass<'_>,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
    mut sink: Option<&mut F>,
    collected: &mut BTreeMap<Key, Summary>,
) -> Vec<Finding>
where
    F: FnMut(&FileCtx<'_>, &Node<'_>, &State, bool, &BTreeSet<usize>) -> Vec<Finding>,
{
    let mut out = Vec::new();

    while let Some(work) = queue.pop_front() {
        let Work {
            key,
            name,
            body,
            mut state,
            guarded,
            origins,
            path,
        } = work;
        let Some(item) = pass.data.get(key.file).and_then(Option::as_ref) else {
            continue;
        };

        let ctx = FileCtx {
            file: &item.source,
            parsed: &item.parsed,
            dependencies: &pass.project.dependencies,
            call_model: pass.call_model,
        };
        if let Some(summaries) = pass.summaries {
            state.set_summaries(summaries.for_file(key.file));
        }
        let player = state.player().cloned();
        let cfg = Cfg::build_with_player(body.block(), player.clone());
        let states = cfg.analyze_with(state, pass.call_model);

        if let Some(name) = &name {
            collect_return(
                collected,
                key,
                name,
                &body,
                player.as_ref(),
                &cfg,
                &states,
                pass.call_model,
            );
        }

        for (id, state) in states.iter().enumerate() {
            let Some(state) = state else {
                continue;
            };
            let cursor = Cursor {
                file: key.file,
                guarded,
                body: &body,
                origins: &origins,
                state,
                path: &path,
                model: pass.call_model,
            };

            out.extend(emit_findings(sink.as_deref_mut(), &ctx, &cfg, id, &cursor));

            for call in calls_in_node(cfg.node(id)) {
                for argument in call_arguments(&call) {
                    enqueue_argument_closure(&cursor, argument, pass, seeds, queue);
                }

                seed_call(&cursor, &call, pass, seeds, queue);
            }
        }
    }

    out
}

/// The per-node context shared by the helpers below.
struct Cursor<'a> {
    file: usize,
    guarded: bool,
    body: &'a FunctionBody,
    origins: &'a BTreeSet<usize>,
    state: &'a State,
    /// The witness path from the handler to this body.
    path: &'a [TraceStep],
    /// The project call model.
    model: &'a CallModel,
}

/// Emit the findings for one CFG node, if a sink is installed.
fn emit_findings<F>(
    sink: Option<&mut F>,
    ctx: &FileCtx<'_>,
    cfg: &Cfg<'_>,
    id: usize,
    cursor: &Cursor<'_>,
) -> Vec<Finding>
where
    F: FnMut(&FileCtx<'_>, &Node<'_>, &State, bool, &BTreeSet<usize>) -> Vec<Finding>,
{
    let Some(sink) = sink else {
        return Vec::new();
    };
    let mut findings = sink(
        ctx,
        cfg.node(id),
        cursor.state,
        cursor.guarded,
        cursor.origins,
    );

    for finding in &mut findings {
        if finding.trace.is_empty() {
            finding.trace = cursor.path.to_vec();
            let sink_step = super::trace::sink(finding);
            super::trace::append(&mut finding.trace, sink_step);
        }
    }

    findings
}

/// Join one function's return taint into its summary.
#[expect(
    clippy::too_many_arguments,
    reason = "the summary needs the body, its player, the analysis and the call model"
)]
fn collect_return(
    collected: &mut BTreeMap<Key, Summary>,
    key: Key,
    name: &str,
    body: &FunctionBody,
    player: Option<&Binding>,
    cfg: &Cfg<'_>,
    states: &[Option<State>],
    model: &CallModel,
) {
    let returned = super::summary::build(body, player, cfg, states, model);
    match collected.entry(key) {
        std::collections::btree_map::Entry::Occupied(mut entry) => {
            let old = std::mem::replace(
                &mut entry.get_mut().value,
                ReturnSummary::fixed(TaintValue::CLEAN),
            );
            entry.get_mut().value = old.join(returned);
        }
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(Summary {
                name: name.to_owned(),
                value: returned,
            });
        }
    }
}

/// A closure argument captures the caller's state, so it is queued even without a call target.
fn enqueue_argument_closure(
    cursor: &Cursor<'_>,
    argument: &Expression,
    pass: &Pass<'_>,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
) {
    let Expression::Function(function) = argument else {
        return;
    };
    let body = function.body().clone();
    let guarded = cursor.guarded
        || pass
            .body_ownership
            .is_some_and(|sanitizers| crate::guard::has_ownership_check(&body, sanitizers));
    let mut path = cursor.path.to_vec();
    if let Some(item) = pass.data[cursor.file].as_ref()
        && let Some(step) = super::trace::closure(&item.source, &item.parsed, argument)
    {
        super::trace::append(&mut path, step);
    }
    enqueue_closure(
        cursor.file,
        body,
        cursor.state.clone(),
        guarded,
        cursor.origins.clone(),
        path,
        seeds,
        queue,
    );
}

/// Resolve one call and seed the callee's parameters from the caller's state.
fn seed_call(
    cursor: &Cursor<'_>,
    call: &FunctionCall,
    pass: &Pass<'_>,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
) {
    let Some(info) = cross::call_info(call, &[]) else {
        return;
    };
    let Some((target, function)) = cross::resolve_call(pass.data, pass.fields, cursor.file, &info)
    else {
        return;
    };

    let (mut next, mut seeded) = callee_state(function, cursor.state);
    for (position, argument) in call_arguments(call).iter().enumerate() {
        seed_parameter(
            &mut next,
            &mut seeded,
            function,
            &info,
            position,
            argument,
            cursor,
        );
    }
    if !seeded {
        return;
    }

    let key = Key {
        file: target,
        start: start(&function.body),
    };
    let guarded = is_guarded(
        cursor.guarded,
        cursor.body,
        function,
        pass.body_ownership,
        call,
    );
    let mut path = cursor.path.to_vec();
    if let Some(item) = pass.data[cursor.file].as_ref()
        && let Some(step) = super::trace::call(&item.source, &item.parsed, call, &function.name)
    {
        super::trace::append(&mut path, step);
    }
    record_seed(seeds, queue, key, &next, guarded, cursor, function, path);
}

/// The initial state for a callee: closures keep the caller's locals, named functions start clean.
fn callee_state(function: &cross::Function, state: &State) -> (State, bool) {
    if function.closure {
        let mut captured = state.clone();
        for parameter in &function.params {
            captured.clear(&Binding::new(parameter.clone()));
        }
        (captured, true)
    } else {
        (State::default(), false)
    }
}

/// Bind one tainted argument to the matching callee parameter.
fn seed_parameter(
    next: &mut State,
    seeded: &mut bool,
    function: &cross::Function,
    info: &cross::Call,
    position: usize,
    argument: &Expression,
    cursor: &Cursor<'_>,
) {
    let taint = transfer::expression_with(argument, cursor.state, cursor.model);
    if !taint.is_tainted() {
        return;
    }

    // A method call receives the receiver as the implicit first parameter.
    let slot = if info.method.is_some() {
        position + 1
    } else {
        position
    };
    // An argument past the named parameters lands in `...` when the callee is variadic.
    let name = function.params.get(slot).or_else(|| {
        function
            .params
            .last()
            .filter(|last| last.as_str() == plut_taint::VARARG && slot >= function.params.len())
    });
    let Some(name) = name else {
        return;
    };

    let parameter = Binding::new(name.clone());
    next.assign(&parameter, TaintValue::tainted(taint.tags));

    // A check in the caller still protects the callee parameter.
    if let Some(binding) = condition::binding_of(argument) {
        next.copy_sanitizers_from(cursor.state, &binding, &parameter);
    }

    *seeded = true;
}

/// Merge a new callee state into the seed map and queue the callee when anything changed.
#[expect(
    clippy::too_many_arguments,
    reason = "one seed needs the queue, the state, the guard, the cursor and the witness"
)]
fn record_seed(
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
    key: Key,
    next: &State,
    guarded: bool,
    cursor: &Cursor<'_>,
    function: &cross::Function,
    path: Vec<TraceStep>,
) {
    let changed = if let Some(existing) = seeds.get_mut(&key) {
        let state_changed = existing.state.join(next);
        let guard_changed = existing.guarded && !guarded;
        existing.guarded &= guarded;
        let before = existing.origins.len();
        existing.origins.extend(cursor.origins.iter().copied());
        let origin_changed = existing.origins.len() != before;
        let path_changed = super::trace::merge(&mut existing.path, path);
        state_changed || guard_changed || origin_changed || path_changed
    } else {
        seeds.insert(
            key,
            Seed {
                state: next.clone(),
                guarded,
                origins: cursor.origins.clone(),
                path: path.clone(),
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
            path: seed.path.clone(),
        });
    }
}
