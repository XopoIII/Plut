//! Seed the call-graph worklist from remote handlers.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use plut_syntax::full_moon::ast::FunctionBody;
use plut_syntax::full_moon::node::Node as _;
use plut_syntax::full_moon::tokenizer::Position;
use plut_taint::State;

use crate::gb113::cross;

use super::{Key, Origin, Seed, Work};

pub(super) fn seed_handlers(
    data: &[Option<cross::FileData>],
    fields: &BTreeMap<String, usize>,
    seeds: &mut BTreeMap<Key, Seed>,
    queue: &mut VecDeque<Work>,
    origins: &mut Vec<Origin>,
    body_ownership: Option<&[String]>,
) {
    let mut seen: BTreeSet<Key> = BTreeSet::new();

    for (file, item) in data.iter().enumerate() {
        let Some(item) = item else {
            continue;
        };

        for handler in plut_taint::handlers(&item.parsed.ast) {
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
            enqueue(file, handler, guarded, origins, seeds, queue);
        }

        for path in plut_taint::handler_paths(&item.parsed.ast) {
            let Some((target, function)) = cross::resolve_handler(data, fields, file, &path) else {
                continue;
            };

            // A handler's first parameter is the player, and a method also receives
            // `self` before that.
            let skip = if function.params.first().is_some_and(|name| name == "self") {
                2
            } else {
                1
            };
            let guarded = body_ownership.is_some_and(|sanitizers| {
                crate::guard::has_ownership_check(&function.body, sanitizers)
            });
            let handler = plut_taint::Handler {
                params: function.params.iter().skip(skip).cloned().collect(),
                body: function.body.clone(),
                player: skip
                    .checked_sub(1)
                    .and_then(|index| function.params.get(index))
                    .cloned(),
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
            enqueue(target, handler, guarded, origins, seeds, queue);
        }
    }
}

pub(super) fn enqueue_closure(
    file: usize,
    body: FunctionBody,
    state: State,
    guarded: bool,
    origins: BTreeSet<usize>,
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
        if state_changed || guard_changed || origin_changed {
            queue.push_back(Work {
                key,
                name: None,
                body,
                state: existing.state.clone(),
                guarded: existing.guarded,
                origins: existing.origins.clone(),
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
        },
    );
    queue.push_back(Work {
        key,
        name: None,
        body,
        state,
        guarded,
        origins,
    });
}

pub(super) fn enqueue(
    file: usize,
    handler: plut_taint::Handler,
    guarded: bool,
    origins: BTreeSet<usize>,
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
        if guard_changed || origin_changed {
            queue.push_back(Work {
                key,
                name: None,
                body: handler.body,
                state: existing.state.clone(),
                guarded: existing.guarded,
                origins: existing.origins.clone(),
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
        },
    );
    queue.push_back(Work {
        key,
        name: None,
        body: handler.body,
        state,
        guarded,
        origins,
    });
}

pub(super) fn start(body: &FunctionBody) -> usize {
    body.block().start_position().map_or(0, Position::bytes)
}
