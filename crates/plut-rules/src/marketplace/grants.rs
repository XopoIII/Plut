//! Grant detection, purchase-flag checks and remote-name resolution for marketplace rules.

use std::collections::{BTreeMap, BTreeSet};

use plut_syntax::full_moon::tokenizer::Symbol;

use super::{Callback, Function, ServerHandler, callback_from_expression};
use crate::gb101::handler::{block_end, is_assignment};
use crate::gb101::scan::open_paren_before;
use crate::tokens::Significant;

/// Every local or global named function in the file, by name.
pub(crate) fn local_functions(tokens: &Significant<'_>) -> BTreeMap<String, Function> {
    let mut out = BTreeMap::new();

    for index in 0..tokens.len() {
        let (name, open) = if tokens.symbol(index, Symbol::Local)
            && tokens.symbol(index + 1, Symbol::Function)
            && let Some(name) = tokens.identifier_at(index + 2)
            && tokens.symbol(index + 3, Symbol::LeftParen)
        {
            (name, index + 3)
        } else if tokens.symbol(index, Symbol::Local)
            && let Some(name) = tokens.identifier_at(index + 1)
            && tokens.symbol(index + 2, Symbol::Equal)
            && tokens.symbol(index + 3, Symbol::Function)
            && tokens.symbol(index + 4, Symbol::LeftParen)
        {
            (name, index + 4)
        } else if tokens.symbol(index, Symbol::Function)
            && let Some(name) = tokens.identifier_at(index + 1)
            && tokens.symbol(index + 2, Symbol::LeftParen)
        {
            (name, index + 2)
        } else {
            continue;
        };
        if let Some(function) = function_at(tokens, open) {
            out.insert(name.to_owned(), function);
        }
    }

    out
}

fn function_at(tokens: &Significant<'_>, open: usize) -> Option<Function> {
    let close = tokens.closing_paren(open)?;
    let start = close + 1;
    let end = block_end(tokens, start)?;
    Some(Function { start, end })
}

/// Whether the callback, or a local helper it calls, grants authoritative state.
pub(crate) fn grants(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
    functions: &BTreeMap<String, Function>,
    visited: &mut BTreeSet<String>,
) -> bool {
    let item_grant = (start..end).any(|index| {
        tokens.identifier(index, "Backpack") || tokens.identifier(index, "StarterGear")
    });
    let mut index = start;

    while index < end {
        if tokens.symbol(index, Symbol::Function)
            && let Some(function_end) = function_end(tokens, index)
        {
            index = function_end + 1;
            continue;
        }
        if is_grant(tokens, index, item_grant) {
            return true;
        }
        if let Some(name) = local_call(tokens, index)
            && let Some(function) = functions.get(name)
            && visited.insert(name.to_owned())
            && grants(tokens, function.start, function.end, functions, visited)
        {
            return true;
        }
        index += 1;
    }

    false
}

fn is_grant(tokens: &Significant<'_>, index: usize, item_grant: bool) -> bool {
    if tokens.symbol(index, Symbol::Dot)
        && tokens.identifier(index + 1, "Value")
        && is_assignment(tokens, index + 2)
    {
        return true;
    }
    let Some(name) = tokens.identifier_at(index) else {
        return false;
    };
    if !tokens.symbol(index + 1, Symbol::LeftParen) {
        return false;
    }
    matches!(
        name,
        "SetAttribute" | "SetAsync" | "UpdateAsync" | "IncrementAsync" | "RemoveAsync"
    ) || (name == "Clone" && item_grant)
}

/// The name of a local function called at `index`, if the token starts such a call.
fn local_call<'a>(tokens: &'a Significant<'_>, index: usize) -> Option<&'a str> {
    let name = tokens.identifier_at(index)?;
    if !tokens.symbol(index + 1, Symbol::LeftParen) {
        return None;
    }
    if index == 0
        || tokens.symbol(index - 1, Symbol::Dot)
        || tokens.symbol(index - 1, Symbol::Colon)
    {
        return None;
    }
    Some(name)
}

/// The token index of the `end` closing the function literal at `index`.
fn function_end(tokens: &Significant<'_>, index: usize) -> Option<usize> {
    let open = (index + 1..tokens.len())
        .take(6)
        .find(|at| tokens.symbol(*at, Symbol::LeftParen))?;
    function_at(tokens, open).map(|function| function.end)
}

/// Token indices of `FireServer` / `InvokeServer` calls inside a callback or its helpers.
pub(crate) fn remote_sends(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
    functions: &BTreeMap<String, Function>,
    visited: &mut BTreeSet<String>,
) -> BTreeSet<usize> {
    let mut sends = BTreeSet::new();
    let mut index = start;

    while index < end {
        if let Some(name) = tokens.identifier_at(index)
            && (name == "FireServer" || name == "InvokeServer")
            && tokens.symbol(index + 1, Symbol::LeftParen)
        {
            sends.insert(index);
        }
        if let Some(name) = local_call(tokens, index)
            && let Some(function) = functions.get(name)
            && visited.insert(name.to_owned())
        {
            sends.extend(remote_sends(
                tokens,
                function.start,
                function.end,
                functions,
                visited,
            ));
        }
        index += 1;
    }

    sends
}

/// Whether the callback checks its purchase flag (`wasPurchased` / `isPurchased`) in an
/// `if` or `while` condition.
pub(crate) fn checks_purchase_flag(tokens: &Significant<'_>, callback: &Callback) -> bool {
    let named = callback
        .params
        .get(2)
        .filter(|name| name.as_str() != plut_taint::VARARG)
        .cloned();
    let mut names: BTreeSet<String> = named.into_iter().collect();
    names.insert("wasPurchased".to_owned());
    names.insert("isPurchased".to_owned());
    // A local alias of the flag, such as `local ok = wasPurchased`, keeps the check.
    for index in callback.start..callback.end {
        if tokens.symbol(index, Symbol::Local)
            && let Some(alias) = tokens.identifier_at(index + 1)
            && tokens.symbol(index + 2, Symbol::Equal)
            && tokens
                .identifier_at(index + 3)
                .is_some_and(|value| names.contains(value))
        {
            names.insert(alias.to_owned());
        }
    }

    for index in callback.start..callback.end {
        let opens_condition = (tokens.symbol(index, Symbol::If) && !tokens.expression_token(index))
            || tokens.symbol(index, Symbol::While);
        if !opens_condition {
            continue;
        }
        let mut cursor = index + 1;
        let mut depth = 0usize;
        while cursor < callback.end {
            if tokens.symbol(cursor, Symbol::LeftParen)
                || tokens.symbol(cursor, Symbol::LeftBrace)
                || tokens.symbol(cursor, Symbol::LeftBracket)
            {
                depth += 1;
            } else if tokens.symbol(cursor, Symbol::RightParen)
                || tokens.symbol(cursor, Symbol::RightBrace)
                || tokens.symbol(cursor, Symbol::RightBracket)
            {
                depth = depth.saturating_sub(1);
            }
            if depth == 0
                && (tokens.symbol(cursor, Symbol::Then) || tokens.symbol(cursor, Symbol::Do))
            {
                break;
            }
            if tokens
                .identifier_at(cursor)
                .is_some_and(|value| names.contains(value))
            {
                return true;
            }
            cursor += 1;
        }
    }

    false
}

/// Whether the file names a server-side purchase confirmation.
pub(crate) fn has_server_verification(tokens: &Significant<'_>) -> bool {
    const NAMES: &[&str] = &[
        "UserOwnsGamePassAsync",
        "PlayerOwnsAssetAsync",
        "PlayerOwnsAsset",
        "PlayerOwnsBundleAsync",
        "GetUserSubscriptionStatusAsync",
        "GetRobloxSubscriptionDetailsAsync",
        "HasRobloxSubscription",
        "ProcessReceipt",
        "BindReceiptHandler",
        "PurchaseId",
        "TransferRequestId",
        "ReceiptId",
    ];
    (0..tokens.len()).any(|index| {
        tokens
            .identifier_at(index)
            .is_some_and(|name| NAMES.iter().any(|known| name.eq_ignore_ascii_case(known)))
    })
}

/// Local aliases of remote instances, with their resolved remote name.
pub(crate) fn remote_aliases(tokens: &Significant<'_>) -> BTreeMap<String, String> {
    let mut assignments: Vec<(String, usize, usize)> = Vec::new();

    for index in 0..tokens.len() {
        if tokens.symbol(index, Symbol::Local) && !tokens.symbol(index + 1, Symbol::Function) {
            let Some(name) = tokens.identifier_at(index + 1) else {
                continue;
            };
            let end = tokens.statement_end(index);
            if let Some(equal) = (index + 2..=end).find(|at| tokens.symbol(*at, Symbol::Equal)) {
                assignments.push((name.to_owned(), equal + 1, end));
            }
        } else if tokens.symbol(index, Symbol::Equal)
            && tokens.statement_start(index) != index
            && !tokens.symbol(tokens.statement_start(index), Symbol::Local)
            && let Some(name) = index
                .checked_sub(1)
                .and_then(|previous| tokens.identifier_at(previous))
        {
            assignments.push((name.to_owned(), index + 1, tokens.statement_end(index)));
        }
    }

    let mut aliases = BTreeMap::new();
    for (name, from, to) in &assignments {
        if let Some(key) = expression_key(tokens, *from, *to) {
            aliases.insert(name.clone(), key);
        }
    }
    for _ in 0..3 {
        let snapshot = aliases.clone();
        for (name, from, to) in &assignments {
            if aliases.contains_key(name) {
                continue;
            }
            let single = (*from..=*to)
                .filter(|at| tokens.identifier_at(*at).is_some())
                .map(|at| tokens.identifier_at(at).unwrap_or_default())
                .collect::<Vec<_>>();
            if let [only] = single.as_slice()
                && let Some(key) = snapshot.get(*only)
            {
                aliases.insert(name.clone(), key.clone());
            }
        }
    }

    aliases
}

/// The remote name visible in an expression: `WaitForChild("Name")` or a dotted `.Name`.
fn expression_key(tokens: &Significant<'_>, from: usize, to: usize) -> Option<String> {
    for index in from..to {
        if (tokens.identifier(index, "WaitForChild") || tokens.identifier(index, "FindFirstChild"))
            && tokens.symbol(index + 1, Symbol::LeftParen)
            && let Some(name) = tokens.string_literal_text(index + 2)
        {
            return Some(name.to_owned());
        }
    }
    let last = to;
    let name = tokens.identifier_at(last)?;
    (last > from && tokens.symbol(last - 1, Symbol::Dot)).then(|| name.to_owned())
}

/// The remote name from the receiver ending at `end`, resolved through local aliases.
pub(crate) fn receiver_key(
    tokens: &Significant<'_>,
    end: usize,
    aliases: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(name) = tokens.identifier_at(end) {
        if let Some(key) = aliases.get(name) {
            return Some(key.clone());
        }
        return (end > 0 && tokens.symbol(end - 1, Symbol::Dot)).then(|| name.to_owned());
    }
    if !tokens.symbol(end, Symbol::RightParen) {
        return None;
    }
    let open = open_paren_before(tokens, end)?;
    (open >= 1
        && (tokens.identifier(open - 1, "WaitForChild")
            || tokens.identifier(open - 1, "FindFirstChild")))
    .then(|| tokens.string_literal_text(open + 1).map(ToOwned::to_owned))
    .flatten()
}

/// The remote name of a `:FireServer` or `:InvokeServer` call at `send`.
pub(crate) fn send_key(
    tokens: &Significant<'_>,
    send: usize,
    aliases: &BTreeMap<String, String>,
) -> Option<String> {
    if send < 2 || !(tokens.symbol(send - 1, Symbol::Colon) || tokens.symbol(send - 1, Symbol::Dot))
    {
        return None;
    }
    receiver_key(tokens, send - 2, aliases)
}

/// The server handlers that listen on `OnServerEvent` or `OnServerInvoke`.
pub(crate) fn server_handlers(
    tokens: &Significant<'_>,
    aliases: &BTreeMap<String, String>,
) -> Vec<ServerHandler> {
    let mut out = Vec::new();

    for index in 0..tokens.len() {
        let is_event = tokens.identifier(index, "OnServerEvent")
            && index >= 2
            && tokens.symbol(index - 1, Symbol::Dot);
        let is_invoke = tokens.identifier(index, "OnServerInvoke")
            && index >= 2
            && tokens.symbol(index - 1, Symbol::Dot);
        if !is_event && !is_invoke {
            continue;
        }
        let receiver_end = index - 2;
        let key = receiver_key(tokens, receiver_end, aliases);
        let callback = if is_event {
            if !(tokens.symbol(index + 1, Symbol::Colon) || tokens.symbol(index + 1, Symbol::Dot))
                || !(tokens.identifier(index + 2, "Connect")
                    || tokens.identifier(index + 2, "Once"))
                || !tokens.symbol(index + 3, Symbol::LeftParen)
            {
                continue;
            }
            callback_from_expression(tokens, index + 4)
        } else {
            if !tokens.symbol(index + 1, Symbol::Equal) {
                continue;
            }
            callback_from_expression(tokens, index + 2)
        };
        let Some(callback) = callback else {
            continue;
        };
        out.push(ServerHandler {
            key,
            callback,
            span_start: index,
        });
    }

    out
}
