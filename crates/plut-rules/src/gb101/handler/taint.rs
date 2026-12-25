//! Taint collection for one handler: locals, sanitizer shadows and table round trips.

use plut_syntax::full_moon::tokenizer::Symbol;
use plut_taint::VARARG;

use super::{Handler, PLAYER_NAMES, block_end, is_assignment, parameters};
use crate::gb101::scan::{guarded_mask, sanitized, tainted_direct};
use crate::tokens::Significant;

pub(super) fn tainted(handler: &Handler, tokens: &Significant<'_>) -> Vec<String> {
    let validators = local_validators(tokens);
    tainted_range(
        tokens,
        handler.start,
        handler.end,
        &handler.params,
        &validators,
    )
}

/// Tainted names inside one body: the seeds plus locals assigned from them.
fn tainted_range(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
    seeds: &[String],
    validators: &[String],
) -> Vec<String> {
    let mut tainted = seeds.to_vec();

    // A local assigned from a tainted name is tainted too, unless the name only picks
    // an entry out of a server table (`catalog[choice]`): that lookup selects a value
    // the server owns, it does not carry the client's value forward.
    for _ in 0..3 {
        let before = tainted.len();

        for index in start..end {
            if tokens.symbol(index, Symbol::Local) {
                apply_local(tokens, index, start, end, &mut tainted, validators);
            }
        }

        // A table field written from a tainted value taints the table for the rest of
        // the body: `state.pending[player] = amount` followed by a read of
        // `state.pending[player]` is the same value coming back. This is name-based
        // and deliberately coarse; it closes the server-table hop that was silent.
        taint_written_tables(tokens, start, end, &mut tainted);

        if tainted.len() == before {
            break;
        }
    }

    tainted
}

/// Propagate one `local` statement: a sanitized shadow cleans the name, an assignment
/// from a tainted value taints every declared name.
fn apply_local(
    tokens: &Significant<'_>,
    index: usize,
    body_start: usize,
    body_end: usize,
    tainted: &mut Vec<String>,
    validators: &[String],
) {
    let end = tokens.statement_end(index).min(body_end);
    let names = local_names(tokens, index, end);
    if names.is_empty() {
        return;
    }

    // `local amount = math.clamp(amount, 1, 100)` bounds the value: the write below it
    // is no longer the client's number. The same is true of a named validator, so the
    // name stops being tainted when it is shadowed.
    //
    // Only a top-level shadow bounds the whole body. A sanitizer inside an `if`, a loop
    // or a local function shadows one branch, not the value used after it.
    if sanitized(tokens, index, end, validators) {
        if top_level(tokens, body_start, index) {
            tainted.retain(|known| !names.contains(&known.as_str()));
        }
        return;
    }

    if !tainted_direct(tokens, index, end, tainted) || server_lookup(tokens, index, end, tainted) {
        return;
    }

    // `local action, index = ...` binds every name from the varargs, not only the first
    // one.
    for name in names {
        add_tainted(tainted, name);
    }
}

fn add_tainted(tainted: &mut Vec<String>, name: &str) {
    if !tainted.iter().any(|known| known == name) {
        tainted.push(name.to_owned());
    }
}

fn taint_written_tables(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
    tainted: &mut Vec<String>,
) {
    for index in start..end {
        if !is_assignment(tokens, index)
            || tokens.symbol(tokens.statement_start(index), Symbol::Local)
        {
            continue;
        }
        let Some(base) = assignment_base(tokens, index) else {
            continue;
        };
        if PLAYER_NAMES.contains(&base) || tainted.iter().any(|known| known == base) {
            continue;
        }
        let statement_end = tokens.statement_end(index).min(end);
        if tainted_direct(tokens, index + 1, statement_end, tainted) {
            tainted.push(base.to_owned());
        }
    }
}

/// Local functions whose return value is safe to use: every returned value either
/// carries no client taint or comes after a guard that validated it. `readAmount`
/// and `validateAim` in a real game are such validators, whatever they are named.
fn local_validators(tokens: &Significant<'_>) -> Vec<String> {
    let mut validators = Vec::new();

    for index in 0..tokens.len() {
        if !tokens.symbol(index, Symbol::Local) || !tokens.symbol(index + 1, Symbol::Function) {
            continue;
        }
        let Some(name) = tokens.identifier_at(index + 2) else {
            continue;
        };
        if !tokens.symbol(index + 3, Symbol::LeftParen) {
            continue;
        }
        let Some(close) = tokens.closing_paren(index + 3) else {
            continue;
        };
        let start = close + 1;
        let Some(end) = block_end(tokens, start) else {
            continue;
        };

        // A validator takes one client value. For a multi-parameter helper a guard on one
        // parameter says nothing about a value derived from another, so it stays opaque.
        let params = parameters(tokens, index + 3, close, false);
        if params.len() != 1 {
            continue;
        }
        let tainted = tainted_range(tokens, start, end, &params, &[]);
        let guarded = guarded_mask(tokens, start, end, &tainted);
        if returns_are_clean(tokens, start, end, &tainted, &guarded) {
            validators.push(name.to_owned());
        }
    }

    validators.sort();
    validators.dedup();
    validators
}

/// Whether every `return` in the body returns a value that is either clean or checked.
fn returns_are_clean(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
    tainted: &[String],
    guarded: &[bool],
) -> bool {
    let mut index = start;

    while index < end {
        // A nested function's returns belong to that function, not this one.
        if tokens.symbol(index, Symbol::Function)
            && let Some(nested_end) = block_end(tokens, index + 1)
        {
            index = nested_end + 1;
            continue;
        }
        if tokens.symbol(index, Symbol::Return) {
            let statement_end = tokens.statement_end(index).min(end);
            let returns_tainted = (index + 1..=statement_end).any(|token| {
                tokens
                    .identifier_at(token)
                    .is_some_and(|name| tainted.iter().any(|known| known == name))
                    || (tokens.symbol(token, Symbol::Ellipsis)
                        && tainted.iter().any(|known| known == VARARG))
            });
            if returns_tainted && !guarded[index - start] {
                return false;
            }
        }
        index += 1;
    }

    true
}

/// The names declared by the `local` statement at `local`, including a list such as
/// `local action, index = ...`. A `local function` declares a name that the body scan
/// treats separately, so it yields nothing here.
fn local_names<'a>(tokens: &'a Significant<'_>, local: usize, end: usize) -> Vec<&'a str> {
    let mut names = Vec::new();
    if tokens.symbol(local + 1, Symbol::Function) {
        return names;
    }

    let mut index = local + 1;
    let mut expect_name = true;
    let mut annotation_depth = 0usize;

    while index <= end {
        if annotation_depth == 0 && tokens.symbol(index, Symbol::Equal) {
            break;
        }
        if tokens.symbol(index, Symbol::LeftParen)
            || tokens.symbol(index, Symbol::LeftBrace)
            || tokens.symbol(index, Symbol::LeftBracket)
        {
            annotation_depth += 1;
        } else if tokens.symbol(index, Symbol::RightParen)
            || tokens.symbol(index, Symbol::RightBrace)
            || tokens.symbol(index, Symbol::RightBracket)
        {
            annotation_depth = annotation_depth.saturating_sub(1);
        }

        if annotation_depth == 0 && tokens.symbol(index, Symbol::Comma) {
            expect_name = true;
            index += 1;
            continue;
        }
        if annotation_depth == 0 && tokens.symbol(index, Symbol::Colon) {
            expect_name = false;
            index += 1;
            continue;
        }
        if expect_name
            && annotation_depth == 0
            && let Some(name) = tokens.identifier_at(index)
        {
            names.push(name);
            expect_name = false;
        }
        index += 1;
    }

    names
}

/// The base name of a field or index assignment, such as `state` in
/// `state.pending[player] = amount`.
fn assignment_base<'a>(tokens: &'a Significant<'_>, assignment: usize) -> Option<&'a str> {
    let mut cursor = assignment.checked_sub(1)?;

    if tokens.symbol(cursor, Symbol::RightBracket) {
        let mut depth = 0usize;
        while cursor > 0 {
            if tokens.symbol(cursor, Symbol::RightBracket) {
                depth += 1;
            } else if tokens.symbol(cursor, Symbol::LeftBracket) {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    cursor = cursor.checked_sub(1)?;
                    break;
                }
            }
            cursor -= 1;
        }
    }

    let mut base = tokens.identifier_at(cursor)?;
    while cursor >= 2
        && tokens.symbol(cursor - 1, Symbol::Dot)
        && let Some(name) = tokens.identifier_at(cursor - 2)
    {
        cursor -= 2;
        base = name;
    }

    Some(base)
}

/// Whether `index` sits at the top level of the body that starts at `from`.
///
/// A sanitizer inside an `if`, a loop or a local function shadows one branch, not the
/// value used after it. Walking the openers is enough: the body is small and the scan is
/// linear per sanitizer.
fn top_level(tokens: &Significant<'_>, from: usize, index: usize) -> bool {
    for open in from..index {
        if !opens_block(tokens, open) {
            continue;
        }
        if block_end(tokens, open).is_some_and(|end| end > index) {
            return false;
        }
    }

    true
}

fn opens_block(tokens: &Significant<'_>, index: usize) -> bool {
    if tokens.symbol(index, Symbol::If) && tokens.expression_token(index) {
        return false;
    }

    tokens.symbol(index, Symbol::If)
        || tokens.symbol(index, Symbol::Function)
        || tokens.symbol(index, Symbol::While)
        || tokens.symbol(index, Symbol::For)
        || tokens.symbol(index, Symbol::Do)
        || tokens.symbol(index, Symbol::Repeat)
}

/// Whether the only tainted names in this assignment are keys to a lookup on a
/// server-owned object. `checkpoints:FindFirstChild(area)` selects a server child; the
/// result is not the client's value. A lookup on a receiver that is itself tainted is not
/// exempt: a child of a client instance keeps the client's identity.
fn server_lookup(tokens: &Significant<'_>, from: usize, to: usize, tainted: &[String]) -> bool {
    for index in from..=to {
        let Some(name) = tokens.identifier_at(index) else {
            continue;
        };
        if !matches!(
            name,
            "FindFirstChild" | "FindFirstChildOfClass" | "FindFirstChildWhichIsA"
        ) {
            continue;
        }

        let Some(open) = (index + 1..=to).find(|token| tokens.symbol(*token, Symbol::LeftParen))
        else {
            continue;
        };
        let Some(close) = tokens.closing_paren(open) else {
            continue;
        };

        let receiver = index.checked_sub(2).and_then(|at| tokens.identifier_at(at));
        if receiver.is_some_and(|name| tainted.iter().any(|known| known == name)) {
            continue;
        }

        let outside = (from..=to).any(|token| {
            !(index..=close).contains(&token)
                && tokens
                    .identifier_at(token)
                    .is_some_and(|name| tainted.iter().any(|known| known == name))
        });

        if !outside {
            return true;
        }
    }

    false
}
