//! Token helpers shared by the handler model: parameter lists and block ends.

use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;

pub(crate) fn parameters(
    tokens: &Significant<'_>,
    open: usize,
    close: usize,
    skip_first: bool,
) -> Vec<String> {
    let mut params = Vec::new();
    let mut index = open + 1;
    let mut first = true;

    while index < close {
        if tokens.symbol(index, Symbol::Comma) {
            index += 1;
            continue;
        }

        // `...` is a client-controlled parameter too, kept under a name no Luau
        // identifier can collide with so the token rules can follow it.
        if tokens.symbol(index, Symbol::Ellipsis) {
            if !(first && skip_first) {
                params.push(plut_taint::VARARG.to_owned());
            }
            first = false;
            index += 1;
            continue;
        }

        let Some(name) = tokens.identifier_at(index) else {
            index += 1;
            continue;
        };

        // A handler's first parameter is the player, which the server owns.
        if !(first && skip_first) {
            params.push(name.to_owned());
        }
        first = false;

        while index < close && !tokens.symbol(index, Symbol::Comma) {
            index += 1;
        }
    }

    params
}

pub(crate) fn block_end(tokens: &Significant<'_>, from: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut pending_do = false;

    // `from` is the first token of the body, so it can itself open a block. Scanning from
    // there (not from `from + 1`) is what makes `function f() if ... end end` end at the
    // right `end`.
    for index in from..tokens.len() {
        // `local x = if c then a else b` is an expression: it has no `end` and must not
        // increment the block depth.
        if tokens.symbol(index, Symbol::If) && tokens.expression_token(index) {
            continue;
        }

        if tokens.symbol(index, Symbol::While) || tokens.symbol(index, Symbol::For) {
            depth += 1;
            pending_do = true;
        } else if tokens.symbol(index, Symbol::Do) {
            if pending_do {
                pending_do = false;
            } else {
                depth += 1;
            }
        } else if tokens.symbol(index, Symbol::If)
            || tokens.symbol(index, Symbol::Function)
            || tokens.symbol(index, Symbol::Repeat)
        {
            depth += 1;
        } else if tokens.symbol(index, Symbol::End) || tokens.symbol(index, Symbol::Until) {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
    }

    None
}
