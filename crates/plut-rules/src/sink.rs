//! Authoritative calls shared by `trace` and the coverage summary.
//!
//! The list is deliberately small: it is the set of calls a static analyzer can justify
//! calling a trust-boundary sink without knowing the game.

use plut_syntax::full_moon::ast::{Call, FunctionCall, Suffix};
use plut_taint::condition;

/// Whether a call is an authoritative sink.
#[must_use]
pub fn is_modeled_sink(call: &FunctionCall) -> bool {
    is_modeled_sink_with(call, &[])
}

/// Whether a call is an authoritative sink, including the configured names.
///
/// A configured entry matches the full call path (`Asked.route`), the method (`route`)
/// or the path alone (`Asked`), case-insensitively.
#[must_use]
pub fn is_modeled_sink_with(call: &FunctionCall, extra: &[String]) -> bool {
    let path = condition::call_path(call);
    let method = call
        .suffixes()
        .find_map(|suffix| match suffix {
            Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
            _ => None,
        })
        .or_else(|| path.last().cloned())
        .unwrap_or_default();
    let path_text = path.join(".").to_ascii_lowercase();

    let fixed = matches!(
        method.as_str(),
        "SetAsync"
            | "UpdateAsync"
            | "IncrementAsync"
            | "RemoveAsync"
            | "Destroy"
            | "ClearAllChildren"
            | "AddItem"
            | "FilterStringAsync"
            | "Fire"
            | "FireClient"
            | "FireAllClients"
            | "InvokeClient"
            | "PublishAsync"
            | "RequestAsync"
            | "TakeDamage"
            | "Kick"
            | "BanAsync"
            | "UnbanAsync"
            | "SetAttribute"
            | "MoveTo"
            | "PivotTo"
            | "SetNetworkOwner"
    ) || method.starts_with("Teleport")
        || method.starts_with("Prompt")
        || path_text.contains("datastore");

    if fixed {
        return true;
    }

    let method = method.to_ascii_lowercase();
    let full = if path_text.is_empty() {
        method.clone()
    } else if method.is_empty() {
        path_text.clone()
    } else {
        format!("{path_text}.{method}")
    };
    extra.iter().any(|name| {
        let name = name.to_ascii_lowercase();
        !name.is_empty() && (name == full || name == path_text || name == method)
    })
}
