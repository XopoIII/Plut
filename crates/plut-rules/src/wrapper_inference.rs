//! Infer a wrapper function that registers the callback it receives as a remote handler.
//!
//! The patterns are deliberately narrow: a module function parameter must be passed to
//! `OnServerEvent:Connect` / `:Once` / `OnServerInvoke =` directly, or forwarded from an
//! anonymous handler closure with a single callback call whose player argument is clear.
//! A `...` argument in that call is left alone: in a closure such as
//! `function(player, ...) callback(player, ...) end` it forwards client arguments after the
//! player, so the callback shape matches a direct `Connect(callback)`. A callback call
//! through `task.spawn`, `task.defer`, `task.delay` or `pcall`, or through a simple local
//! alias, has the same argument shape. Anything more dynamic stays with `[taint] handlers`
//! or a custom rule.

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

/// A callback-forwarding function body and the name of its player parameter.
struct Closure {
    start: usize,
    end: usize,
    player: String,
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
    let connect = (event + 1..limit).find(|index| {
        tokens.identifier(*index, "Connect")
            || tokens.identifier(*index, "Once")
            || tokens.identifier(*index, "ConnectParallel")
    })?;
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
        if let Some(position) = parameter_position(definition, name) {
            return Some((position, HandlerShape::default()));
        }
        if let Some(closure) = local_closure(tokens, definition, name) {
            return closure_shape(tokens, &closure, definition);
        }
        return alias_position(tokens, definition, name, from)
            .map(|position| (position, HandlerShape::default()));
    }

    let closure = function_literal(tokens, from)?;
    closure_shape(tokens, &closure, definition)
}

/// The function literal at `from`, if it is `function (...)`.
fn function_literal(tokens: &Significant<'_>, from: usize) -> Option<Closure> {
    if !tokens.symbol(from, Symbol::Function) || !tokens.symbol(from + 1, Symbol::LeftParen) {
        return None;
    }
    closure_from_header(tokens, from + 1)
}

/// The closure for a function whose parameter list starts at `open`.
fn closure_from_header(tokens: &Significant<'_>, open: usize) -> Option<Closure> {
    let close = tokens.closing_paren(open)?;
    let params = parameters(tokens, open, close, false);
    let player = params.first()?.clone();
    let start = close + 1;
    let end = block_end(tokens, start)?;
    Some(Closure { start, end, player })
}

/// Resolve `local function forward(...)` or `local forward = function(...)` in a wrapper.
fn local_closure(
    tokens: &Significant<'_>,
    definition: &modules::FnDef,
    name: &str,
) -> Option<Closure> {
    for index in definition.start..definition.end {
        if !tokens.symbol(index, Symbol::Local) {
            continue;
        }
        if tokens.symbol(index + 1, Symbol::Function)
            && tokens.identifier(index + 2, name)
            && tokens.symbol(index + 3, Symbol::LeftParen)
        {
            return closure_from_header(tokens, index + 3);
        }
        if tokens.identifier(index + 1, name)
            && tokens.symbol(index + 2, Symbol::Equal)
            && tokens.symbol(index + 3, Symbol::Function)
            && tokens.symbol(index + 4, Symbol::LeftParen)
        {
            return closure_from_header(tokens, index + 4);
        }
    }
    None
}

/// Resolve `local cb = callback` before the `Connect` argument at `from`.
fn alias_position(
    tokens: &Significant<'_>,
    definition: &modules::FnDef,
    name: &str,
    from: usize,
) -> Option<usize> {
    let mut aliases = BTreeMap::new();
    for index in definition.start..from {
        update_aliases(tokens, index, definition, &mut aliases);
    }
    aliases.get(name).copied()
}

fn update_aliases(
    tokens: &Significant<'_>,
    index: usize,
    definition: &modules::FnDef,
    aliases: &mut BTreeMap<String, usize>,
) {
    if tokens.symbol(index, Symbol::Local) {
        let Some(alias) = tokens.identifier_at(index + 1) else {
            return;
        };
        if !tokens.symbol(index + 2, Symbol::Equal) && !tokens.symbol(index + 2, Symbol::Colon) {
            return;
        }
        let end = tokens.statement_end(index);
        let Some(equal) = (index + 2..=end).find(|token| tokens.symbol(*token, Symbol::Equal))
        else {
            return;
        };
        let Some(source) = tokens.identifier_at(equal + 1) else {
            return;
        };
        if equal + 1 != end {
            return;
        }
        let chained = aliases.get(source).copied();
        if let Some(position) = parameter_position(definition, source).or(chained) {
            aliases.insert(alias.to_owned(), position);
        }
        return;
    }

    let Some(name) = tokens.identifier_at(index) else {
        return;
    };
    if !tokens.symbol(index + 1, Symbol::Equal) {
        return;
    }
    if index > 0
        && (tokens.symbol(index - 1, Symbol::Local)
            || tokens.symbol(index - 1, Symbol::Dot)
            || tokens.symbol(index - 1, Symbol::Colon))
    {
        return;
    }
    aliases.remove(name);
}

fn closure_shape(
    tokens: &Significant<'_>,
    closure: &Closure,
    definition: &modules::FnDef,
) -> Option<(usize, HandlerShape)> {
    let mut aliases = BTreeMap::new();
    let mut found: Option<(usize, HandlerShape)> = None;

    for index in closure.start..closure.end {
        update_aliases(tokens, index, definition, &mut aliases);
        let Some((position, shape)) = forwarded_shape(tokens, index, closure, definition, &aliases)
        else {
            continue;
        };
        match found {
            None => found = Some((position, shape)),
            Some((known, known_shape)) if known == position && known_shape == shape => {}
            Some(_) => return None,
        }
    }

    found
}

fn forwarded_shape(
    tokens: &Significant<'_>,
    index: usize,
    closure: &Closure,
    definition: &modules::FnDef,
    aliases: &BTreeMap<String, usize>,
) -> Option<(usize, HandlerShape)> {
    if index > 0
        && (tokens.symbol(index - 1, Symbol::Dot) || tokens.symbol(index - 1, Symbol::Colon))
    {
        return None;
    }
    let call = call_at(tokens, index)?;
    if call.method {
        return None;
    }

    if let Some(offset) = scheduler_callback_index(&call.path) {
        let &(from, to) = call.args.get(offset)?;
        if from != to {
            return None;
        }
        let name = tokens.identifier_at(from)?;
        let position = callback_position(name, definition, aliases)?;
        let forwarded = call.args.get(offset + 1..).unwrap_or(&[]);
        return shape_from_args(tokens, forwarded, &closure.player, position);
    }

    if call.path.len() == 1 {
        let name = tokens.identifier_at(index)?;
        let position = callback_position(name, definition, aliases)?;
        return shape_from_args(tokens, &call.args, &closure.player, position);
    }

    None
}

/// The argument position at which a known scheduler invokes its callback.
fn scheduler_callback_index(path: &[String]) -> Option<usize> {
    match path {
        [task, action] if task == "task" && matches!(action.as_str(), "spawn" | "defer") => Some(0),
        [task, action] if task == "task" && action == "delay" => Some(1),
        [function] if function == "pcall" => Some(0),
        _ => None,
    }
}

fn callback_position(
    name: &str,
    definition: &modules::FnDef,
    aliases: &BTreeMap<String, usize>,
) -> Option<usize> {
    if let Some(position) = parameter_position(definition, name) {
        return Some(position);
    }
    aliases.get(name).copied()
}

fn shape_from_args(
    tokens: &Significant<'_>,
    args: &[(usize, usize)],
    player_name: &str,
    callback: usize,
) -> Option<(usize, HandlerShape)> {
    let player = args
        .iter()
        .position(|(from, to)| from == to && tokens.identifier_at(*from) == Some(player_name))
        .map(|index| index + 1);
    let player_used = args.iter().any(|(from, to)| {
        (*from..=*to).any(|token| tokens.identifier_at(token) == Some(player_name))
    });
    if player_used && player.is_none() {
        return None;
    }
    Some((
        callback,
        HandlerShape {
            callback: None,
            player,
        },
    ))
}
