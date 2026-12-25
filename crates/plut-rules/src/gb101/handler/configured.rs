//! Handler shapes that come from configuration or from the project layer.

use std::collections::HashSet;

use plut_syntax::full_moon::tokenizer::Symbol;
use plut_taint::CallModel;

use super::{Handler, block_end, definition, is_handler, parameters};
use crate::HandlerSeed;
use crate::gb101::scan::call_at;
use crate::tokens::Significant;

/// Every server handler in this file: the direct shapes, calls declared in `[taint]`
/// handlers, and bodies the project layer resolved from another module's `Connect`.
pub(crate) fn handlers_for(
    tokens: &Significant<'_>,
    model: &CallModel,
    seeds: &[HandlerSeed],
) -> Vec<Handler> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |handler: Handler| {
        if seen.insert((handler.start, handler.end)) {
            out.push(handler);
        }
    };

    for index in 0..tokens.len() {
        if is_handler(tokens, index)
            && let Some(handler) = Handler::parse(tokens, index)
        {
            push(handler);
        }
    }

    if !model.is_empty() {
        for index in 0..tokens.len() {
            let Some(call) = call_at(tokens, index) else {
                continue;
            };
            if !model.matches_handler(&call.path) {
                continue;
            }
            let Some(&(from, to)) = call.args.last() else {
                continue;
            };
            if let Some(handler) = parse_callback(tokens, from, to) {
                push(handler);
            }
        }
    }

    for seed in seeds {
        push(Handler::from_parts(
            seed.params.clone(),
            seed.start,
            seed.end,
        ));
    }

    out
}

/// A callback passed to a configured handler registration call, such as
/// `Net.Register("buy", function(player, amount) ... end)`.
fn parse_callback(tokens: &Significant<'_>, from: usize, to: usize) -> Option<Handler> {
    if from == to
        && let Some(name) = tokens.identifier_at(from)
        && let Some(open) = definition(tokens, name)
    {
        return from_callback_definition(tokens, open);
    }

    for index in from..=to {
        if tokens.symbol(index, Symbol::Function) && tokens.symbol(index + 1, Symbol::LeftParen) {
            return from_callback_definition(tokens, index + 1);
        }
    }

    None
}

/// A configured handler's callback always skips its first parameter as the player,
/// regardless of the parameter name.
fn from_callback_definition(tokens: &Significant<'_>, open: usize) -> Option<Handler> {
    let close = tokens.closing_paren(open)?;
    let all = parameters(tokens, open, close, false);
    let (_player, params) = all.split_first()?;
    let start = close + 1;
    let end = block_end(tokens, start)?;

    Some(Handler::from_parts(params.to_vec(), start, end))
}
