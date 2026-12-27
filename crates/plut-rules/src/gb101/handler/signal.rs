//! Detecting the statements that open a remote handler.

use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;

pub(crate) fn is_handler(tokens: &Significant<'_>, index: usize) -> bool {
    let event = tokens.identifier(index, "OnServerEvent")
        && tokens.symbol(index + 1, Symbol::Colon)
        && (tokens.identifier(index + 2, "Connect")
            || tokens.identifier(index + 2, "Once")
            || tokens.identifier(index + 2, "ConnectParallel"));

    let invoke =
        tokens.identifier(index, "OnServerInvoke") && tokens.symbol(index + 1, Symbol::Equal);

    // A networking library such as BlinkBlox connects with `Net.Event.On(function(player, ..))`.
    let on = tokens.identifier(index, "On") && tokens.symbol(index + 1, Symbol::LeftParen);

    event || invoke || on || aliased_server_event(tokens, index)
}

/// Whether `index` is a `Connect` on a local that holds a server event:
/// `local signal = Remote.OnServerEvent` then `signal:Connect(...)`.
///
/// Scoping is ignored on purpose: the scan is per file and a name reused for a
/// non-remote later is rare enough that a missed alias is worse than a false one.
fn aliased_server_event(tokens: &Significant<'_>, index: usize) -> bool {
    let Some(name) = tokens.identifier_at(index) else {
        return false;
    };
    if !tokens.symbol(index + 1, Symbol::Colon)
        || !(tokens.identifier(index + 2, "Connect")
            || tokens.identifier(index + 2, "Once")
            || tokens.identifier(index + 2, "ConnectParallel"))
    {
        return false;
    }

    (0..index).any(|at| {
        tokens.symbol(at, Symbol::Local)
            && tokens.identifier_at(at + 1) == Some(name)
            && tokens.symbol(at + 2, Symbol::Equal)
            && {
                let end = tokens.statement_end(at);
                (at + 3..=end).any(|token| tokens.identifier(token, "OnServerEvent"))
            }
    })
}
