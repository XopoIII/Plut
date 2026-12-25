//! Infer a wrapper function that registers the callback it receives as a remote handler.
//!
//! The patterns are deliberately narrow: a module function parameter must be passed to
//! `OnServerEvent:Connect` / `:Once` / `OnServerInvoke =` directly, or forwarded from an
//! anonymous handler closure with a single callback call whose player argument is clear.
//! A `...` argument in that call is left alone: in a closure such as
//! `function(player, ...) callback(player, ...) end` it forwards client arguments after the
//! player, so the callback shape matches a direct `Connect(callback)`. Anything more
//! dynamic stays with `[taint] handlers` or a custom rule.

use std::collections::BTreeMap;

use plut_syntax::full_moon::tokenizer::Symbol;
use plut_taint::HandlerShape;

use crate::gb101::handler::{block_end, parameters};
use crate::gb101::scan::call_at;
use crate::gb103::modules;
use crate::tokens::Significant;

/// How calls to an inferred wrapper pass the callback and the player.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Wrapper {
    /// Zero-based argument position of the callback in calls to the wrapper.
    pub callback: usize,
    /// The shape of the callback registered by the wrapper.
    pub shape: HandlerShape,
}

/// Infer wrappers exported by each module. The result is indexed like `significant`.
pub(crate) fn infer_wrappers(
    significant: &[Significant<'_>],
    exports: &[BTreeMap<String, modules::FnDef>],
) -> Vec<BTreeMap<String, Wrapper>> {
    let mut out = vec![BTreeMap::new(); significant.len()];

    for (file, tokens) in significant.iter().enumerate() {
        for (name, definition) in &exports[file] {
            if let Some(wrapper) = infer_wrapper(tokens, definition) {
                out[file].insert(name.clone(), wrapper);
            }
        }
    }

    out
}

fn infer_wrapper(tokens: &Significant<'_>, definition: &modules::FnDef) -> Option<Wrapper> {
    let mut found: Option<(usize, HandlerShape)> = None;

    for index in definition.start..definition.end {
        let candidate = if tokens.identifier(index, "OnServerInvoke")
            && tokens.symbol(index + 1, Symbol::Equal)
        {
            let from = index + 2;
            let to = tokens.statement_end(index);
            if from <= to {
                argument_shape(tokens, from, to, definition)
            } else {
                None
            }
        } else if tokens.identifier(index, "OnServerEvent") {
            connect_argument(tokens, index, definition)
                .and_then(|(from, to)| argument_shape(tokens, from, to, definition))
        } else {
            None
        };

        let Some((position, shape)) = candidate else {
            continue;
        };
        match found {
            None => found = Some((position, shape)),
            Some((known, known_shape)) if known == position && known_shape == shape => {}
            Some(_) => return None,
        }
    }

    let (callback, shape) = found?;
    Some(Wrapper { callback, shape })
}

fn parameter_position(definition: &modules::FnDef, name: &str) -> Option<usize> {
    definition.params.iter().position(|param| param == name)
}

fn connect_argument(
    tokens: &Significant<'_>,
    event: usize,
    definition: &modules::FnDef,
) -> Option<(usize, usize)> {
    let limit = (event + 9).min(definition.end);
    let connect = (event + 1..limit)
        .find(|index| tokens.identifier(*index, "Connect") || tokens.identifier(*index, "Once"))?;
    if !tokens.symbol(connect + 1, Symbol::LeftParen) {
        return None;
    }
    let open = connect + 1;
    let end = tokens.first_argument_end(open)?;
    let from = open + 1;
    let to = end.checked_sub(1)?;
    (from <= to).then_some((from, to))
}

fn argument_shape(
    tokens: &Significant<'_>,
    from: usize,
    to: usize,
    definition: &modules::FnDef,
) -> Option<(usize, HandlerShape)> {
    if from == to
        && let Some(name) = tokens.identifier_at(from)
    {
        let position = parameter_position(definition, name)?;
        return Some((
            position,
            HandlerShape {
                callback: None,
                player: Some(1),
            },
        ));
    }

    if !tokens.symbol(from, Symbol::Function) || !tokens.symbol(from + 1, Symbol::LeftParen) {
        return None;
    }
    let open = from + 1;
    let close = tokens.closing_paren(open)?;
    let inner = parameters(tokens, open, close, false);
    let player_name = inner.first()?;
    let start = close + 1;
    let end = block_end(tokens, start)?;

    let mut found: Option<(usize, HandlerShape)> = None;
    for index in start..end {
        let Some(name) = tokens.identifier_at(index) else {
            continue;
        };
        if index > 0
            && (tokens.symbol(index - 1, Symbol::Dot) || tokens.symbol(index - 1, Symbol::Colon))
        {
            continue;
        }
        let Some(position) = parameter_position(definition, name) else {
            continue;
        };
        let Some(call) = call_at(tokens, index) else {
            continue;
        };
        let player = call
            .args
            .iter()
            .position(|(arg_from, arg_to)| {
                arg_from == arg_to && tokens.identifier_at(*arg_from) == Some(player_name)
            })
            .map(|index| index + 1);
        let player_used = call.args.iter().any(|(arg_from, arg_to)| {
            (*arg_from..=*arg_to).any(|token| tokens.identifier_at(token) == Some(player_name))
        });
        if player_used && player.is_none() {
            return None;
        }
        let shape = HandlerShape {
            callback: None,
            player,
        };
        match found {
            None => found = Some((position, shape)),
            Some((known, known_shape)) if known == position && known_shape == shape => {}
            Some(_) => return None,
        }
    }

    found
}
