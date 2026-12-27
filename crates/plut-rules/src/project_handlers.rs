//! Resolve the remote handlers a single file cannot see.
//!
//! The token rules (`GB101`, `GB103`, `GB105`, `GB107`, `GB109`, `GB905`, `GB906`) work
//! on one file's tokens. Two handler shapes cross that boundary:
//!
//! - a callback passed to a `[taint] handlers` wrapper call, and
//! - a named handler target such as `Connect(Handlers.onValue)` whose body lives in a
//!   required module.
//!
//! This module finds both, in the token indices of the target file, so those rules can
//! start from the same handler bodies the taint engine already walks. It works on tokens
//! through `modules::exports` and `resolve::Index`, so it does not parse the project a
//! second time.

use std::collections::BTreeMap;

use plut_core::{Project, SourceFile};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::tokenizer::Symbol;
use plut_taint::{CallModel, HandlerShape};

use crate::HandlerSeed;
use crate::gb101::handler::{block_end, definition, is_handler, parameters};
use crate::gb101::scan::{call_at, open_paren_before};
use crate::gb103::{modules, resolve};
use crate::tokens::Significant;
use crate::wrapper_inference::{self, Wrapper};

/// Project-resolved handler bodies, indexed like `sources`.
#[must_use]
pub fn project_handler_seeds(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    model: &CallModel,
) -> Vec<Vec<HandlerSeed>> {
    let files: Vec<&SourceFile> = sources.iter().map(|(file, _)| file).collect();
    let index = resolve::Index::build(project, &files);
    let significant: Vec<Significant<'_>> = sources
        .iter()
        .map(|(_, lexed)| Significant::from_lexed(lexed))
        .collect();
    let exports: Vec<BTreeMap<String, modules::FnDef>> =
        significant.iter().map(modules::exports).collect();
    let requires: Vec<BTreeMap<String, usize>> = significant
        .iter()
        .enumerate()
        .map(|(position, tokens)| requires(tokens, &index, position))
        .collect();
    let wrappers = wrapper_inference::infer_wrappers(&significant, &exports);
    let mut seeds: Vec<Vec<HandlerSeed>> = vec![Vec::new(); sources.len()];

    for (file, tokens) in significant.iter().enumerate() {
        for position in 0..tokens.len() {
            if is_handler(tokens, position)
                && let Some((from, to)) = handler_argument(tokens, position)
            {
                seed_callback(
                    &mut seeds,
                    &significant,
                    &index,
                    &requires,
                    &exports,
                    file,
                    tokens,
                    from,
                    to,
                    HandlerShape::default(),
                );
            }

            let Some(call) = call_at(tokens, position) else {
                continue;
            };
            let configured = model.handler_shape(&call.path);
            let inferred = if configured.is_none() {
                inferred_wrapper(&wrappers, &requires[file], &call.path)
            } else {
                None
            };
            let Some((shape, argument)) = configured
                .map(|shape| {
                    let argument = shape
                        .callback
                        .map_or(call.args.len().saturating_sub(1), |index| index - 1);
                    (shape, argument)
                })
                .or_else(|| inferred.map(|wrapper| (wrapper.shape, wrapper.callback)))
            else {
                continue;
            };
            let Some(&(from, to)) = call.args.get(argument) else {
                continue;
            };
            seed_callback(
                &mut seeds,
                &significant,
                &index,
                &requires,
                &exports,
                file,
                tokens,
                from,
                to,
                shape,
            );
        }
    }

    seeds
}

fn inferred_wrapper<'a>(
    wrappers: &'a [BTreeMap<String, Wrapper>],
    requires: &BTreeMap<String, usize>,
    path: &[String],
) -> Option<&'a Wrapper> {
    if !(2..=3).contains(&path.len()) {
        return None;
    }
    let target = *requires.get(path.first()?)?;
    wrappers.get(target)?.get(path.last()?)
}

#[expect(
    clippy::too_many_arguments,
    reason = "a callback seed needs both files' tokens, resolution tables and the call shape"
)]
fn seed_callback(
    seeds: &mut [Vec<HandlerSeed>],
    significant: &[Significant<'_>],
    index: &resolve::Index<'_>,
    requires: &[BTreeMap<String, usize>],
    exports: &[BTreeMap<String, modules::FnDef>],
    file: usize,
    tokens: &Significant<'_>,
    from: usize,
    to: usize,
    shape: HandlerShape,
) {
    if let Some(seed) = local_callback_seed(tokens, from, to, shape) {
        push_seed(&mut seeds[file], seed);
        return;
    }
    if let Some((target, name)) = resolve_path(index, requires, file, tokens, from, to) {
        add_seed(
            &mut seeds[target],
            &significant[target],
            exports,
            target,
            &name,
            shape,
        );
    }
}

fn local_callback_seed(
    tokens: &Significant<'_>,
    from: usize,
    to: usize,
    shape: HandlerShape,
) -> Option<HandlerSeed> {
    let open = if from == to
        && let Some(name) = tokens.identifier_at(from)
        && let Some(open) = definition(tokens, name)
    {
        open
    } else {
        let function = (from..=to).find(|index| {
            tokens.symbol(*index, Symbol::Function) && tokens.symbol(*index + 1, Symbol::LeftParen)
        })?;
        function + 1
    };
    let close = tokens.closing_paren(open)?;
    let all = parameters(tokens, open, close, false);
    let (params, player) = shape.split_params(&all);
    let start = close + 1;
    let end = block_end(tokens, start)?;
    let open_byte = tokens.token(open)?.start_position().bytes();
    Some(HandlerSeed {
        params,
        player,
        start,
        end,
        open_byte,
    })
}

fn requires(
    tokens: &Significant<'_>,
    index: &resolve::Index<'_>,
    current: usize,
) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();

    for position in 0..tokens.len() {
        let Some((alias, from, to)) = modules::require_at(tokens, position) else {
            continue;
        };
        if let Some(target) = index.resolve(current, tokens, from, to) {
            out.insert(alias, target);
        }
    }

    out
}

/// The token range of the callback argument for a handler connection at `position`.
fn handler_argument(tokens: &Significant<'_>, position: usize) -> Option<(usize, usize)> {
    if tokens.identifier(position, "OnServerInvoke") && tokens.symbol(position + 1, Symbol::Equal) {
        let from = position + 2;
        let to = tokens.statement_end(position);
        return (from <= to).then_some((from, to));
    }

    let connect = (position..tokens.len()).take(16).find(|token| {
        tokens.identifier(*token, "Connect")
            || tokens.identifier(*token, "Once")
            || tokens.identifier(*token, "ConnectParallel")
            || tokens.identifier(*token, "On")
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

/// Resolve a callback expression such as `Handlers.onValue` or
/// `require(script.Parent.Handlers).onValue` to the module file and export name.
fn resolve_path(
    index: &resolve::Index<'_>,
    requires: &[BTreeMap<String, usize>],
    current: usize,
    tokens: &Significant<'_>,
    mut from: usize,
    mut to: usize,
) -> Option<(usize, String)> {
    while from < to
        && tokens.symbol(from, Symbol::LeftParen)
        && tokens.closing_paren(from) == Some(to)
    {
        from += 1;
        to -= 1;
    }

    if tokens.identifier(from, "require") && tokens.symbol(from + 1, Symbol::LeftParen) {
        let close = tokens.closing_paren(from + 1)?;
        if close <= from + 1 {
            return None;
        }
        let target = index.resolve(current, tokens, from + 2, close - 1)?;
        let mut cursor = close + 1;
        let mut name = None;
        while cursor < to && tokens.symbol(cursor, Symbol::Dot) {
            name = Some(tokens.identifier_at(cursor + 1)?.to_owned());
            cursor += 2;
        }
        return name.map(|name| (target, name));
    }

    let mut parts = Vec::new();
    let mut cursor = from;
    loop {
        parts.push(tokens.identifier_at(cursor)?.to_owned());
        if cursor == to {
            break;
        }
        if cursor + 1 >= to
            || !(tokens.symbol(cursor + 1, Symbol::Dot) || tokens.symbol(cursor + 1, Symbol::Colon))
        {
            return None;
        }
        cursor += 2;
    }

    let (first, name) = (parts.first()?, parts.last()?);
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let target = *requires.get(current)?.get(first)?;
    Some((target, name.clone()))
}

fn add_seed(
    seeds: &mut Vec<HandlerSeed>,
    tokens: &Significant<'_>,
    exports: &[BTreeMap<String, modules::FnDef>],
    target: usize,
    name: &str,
    shape: HandlerShape,
) {
    let Some(definition) = exports.get(target).and_then(|module| module.get(name)) else {
        return;
    };
    let Some(close) = definition.start.checked_sub(1) else {
        return;
    };
    let Some(open) = open_paren_before(tokens, close) else {
        return;
    };
    let Some(open_byte) = tokens
        .token(open)
        .map(|token| token.start_position().bytes())
    else {
        return;
    };
    let (params, player) = shape.split_params(&definition.params);
    push_seed(
        seeds,
        HandlerSeed {
            params,
            player,
            start: definition.start,
            end: definition.end,
            open_byte,
        },
    );
}

fn push_seed(seeds: &mut Vec<HandlerSeed>, seed: HandlerSeed) {
    if seeds
        .iter()
        .any(|existing| existing.start == seed.start && existing.end == seed.end)
    {
        return;
    }
    seeds.push(seed);
}
