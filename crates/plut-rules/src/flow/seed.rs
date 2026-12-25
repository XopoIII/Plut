//! Seed the call-graph worklist from remote handlers.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use plut_core::TraceStep;
use plut_syntax::full_moon::ast::FunctionBody;
use plut_syntax::full_moon::node::Node as _;
use plut_syntax::full_moon::tokenizer::Position;
use plut_taint::{CallModel, State};

use crate::HandlerSeed;
use crate::gb113::cross;
use crate::seeded::ast_handlers;

use super::{Key, Origin, Seed, Work};

#[expect(
    clippy::too_many_arguments,
    reason = "seeding needs the data, fields, queue, origins, guard list, model and seeds"
)]
pub(super) fn seed_handlers(
    data: &[Option<cross::FileData>],
    fields: &BTreeMap<String, usize>,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
    origins: &mut Vec<Origin>,
    body_ownership: Option<&[String]>,
    model: &CallModel,
    handler_seeds: &[Vec<HandlerSeed>],
) {
    let mut seen: BTreeSet<Key> = BTreeSet::new();

    for (file, item) in data.iter().enumerate() {
        let Some(item) = item else {
            continue;
        };

        for handler in plut_taint::handlers_with(&item.parsed.ast, model) {
            let guarded = body_ownership.is_some_and(|sanitizers| {
                crate::guard::has_ownership_check(&handler.body, sanitizers)
            });
            let key = Key {
                file,
                start: start(&handler.body),
            };
            let origins = if seen.insert(key) {
                let origin = origins.len();
                origins.push(Origin {
                    client_argument: !handler.params.is_empty(),
                });
                BTreeSet::from([origin])
            } else {
                BTreeSet::new()
            };
            let path = super::trace::sources(&item.source, &item.parsed, &handler);
            enqueue(file, handler, guarded, origins, path, seeds, queue);
        }

        for path in plut_taint::handler_paths_with(&item.parsed.ast, model) {
            let Some((target, function)) = cross::resolve_handler(data, fields, file, &path) else {
                continue;
            };
            let Some(target_item) = data[target].as_ref() else {
                continue;
            };

            let shape = plut_taint::HandlerShape {
                callback: None,
                player: path.player(),
            };
            let (params, player) = shape.split_params(&function.params);
            let guarded = body_ownership.is_some_and(|sanitizers| {
                crate::guard::has_ownership_check(&function.body, sanitizers)
            });
            let handler = plut_taint::Handler {
                params,
                body: function.body.clone(),
                player,
            };
            let key = Key {
                file: target,
                start: start(&handler.body),
            };
            let origins = if seen.insert(key) {
                let origin = origins.len();
                origins.push(Origin {
                    client_argument: !handler.params.is_empty(),
                });
                BTreeSet::from([origin])
            } else {
                BTreeSet::new()
            };
            let path = super::trace::sources(&target_item.source, &target_item.parsed, &handler);
            enqueue(target, handler, guarded, origins, path, seeds, queue);
        }

        let file_seeds = handler_seeds.get(file).map_or(&[][..], Vec::as_slice);
        for handler in ast_handlers(&item.parsed, file_seeds) {
            let guarded = body_ownership.is_some_and(|sanitizers| {
                crate::guard::has_ownership_check(&handler.body, sanitizers)
            });
            let key = Key {
                file,
                start: start(&handler.body),
            };
            let origins = if seen.insert(key) {
                let origin = origins.len();
                origins.push(Origin {
                    client_argument: !handler.params.is_empty(),
                });
                BTreeSet::from([origin])
            } else {
                BTreeSet::new()
            };
            let path = super::trace::sources(&item.source, &item.parsed, &handler);
            enqueue(file, handler, guarded, origins, path, seeds, queue);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "a queue seed carries the state, the guard, the origins and the witness"
)]
pub(super) fn enqueue_closure(
    file: usize,
    body: FunctionBody,
    state: State,
    guarded: bool,
    origins: BTreeSet<usize>,
    path: Vec<TraceStep>,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
) {
    let key = Key {
        file,
        start: start(&body),
    };
    if let Some(existing) = seeds.get_mut(&key) {
        let state_changed = existing.state.join(&state);
        let guard_changed = existing.guarded && !guarded;
        existing.guarded &= guarded;
        let before = existing.origins.len();
        existing.origins.extend(origins);
        let origin_changed = existing.origins.len() != before;
        let path_changed = super::trace::merge(&mut existing.path, path);
        if state_changed || guard_changed || origin_changed || path_changed {
            queue.push_back(Work {
                key,
                name: None,
                body,
                state: existing.state.clone(),
                guarded: existing.guarded,
                origins: existing.origins.clone(),
                path: existing.path.clone(),
            });
        }
        return;
    }
    seeds.insert(
        key,
        Seed {
            state: state.clone(),
            guarded,
            origins: origins.clone(),
            path: path.clone(),
        },
    );
    queue.push_back(Work {
        key,
        name: None,
        body,
        state,
        guarded,
        origins,
        path,
    });
}

pub(super) fn enqueue(
    file: usize,
    handler: plut_taint::Handler,
    guarded: bool,
    origins: BTreeSet<usize>,
    path: Vec<TraceStep>,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
) {
    let key = Key {
        file,
        start: start(&handler.body),
    };
    if let Some(existing) = seeds.get_mut(&key) {
        let guard_changed = existing.guarded && !guarded;
        existing.guarded &= guarded;
        let before = existing.origins.len();
        existing.origins.extend(origins);
        let origin_changed = existing.origins.len() != before;
        let path_changed = super::trace::merge(&mut existing.path, path);
        if guard_changed || origin_changed || path_changed {
            queue.push_back(Work {
                key,
                name: None,
                body: handler.body,
                state: existing.state.clone(),
                guarded: existing.guarded,
                origins: existing.origins.clone(),
                path: existing.path.clone(),
            });
        }
        return;
    }

    let state = handler.initial_state();
    seeds.insert(
        key,
        Seed {
            state: state.clone(),
            guarded,
            origins: origins.clone(),
            path: path.clone(),
        },
    );
    queue.push_back(Work {
        key,
        name: None,
        body: handler.body,
        state,
        guarded,
        origins,
        path,
    });
}

pub(super) fn start(body: &FunctionBody) -> usize {
    body.block().start_position().map_or(0, Position::bytes)
}
