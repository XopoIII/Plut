//! Authoritative calls shared by `trace` and the coverage summary.
//!
//! The list is deliberately small: it is the set of calls a static analyzer can justify
//! calling a trust-boundary sink without knowing the game.

use plut_syntax::full_moon::ast::{Call, FunctionCall, Suffix};
use plut_taint::condition;

/// Whether a call is an authoritative sink.
#[must_use]
pub fn is_modeled_sink(call: &FunctionCall) -> bool {
    let method = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
        _ => None,
    });
    let method = method.unwrap_or_default();
    let path = condition::call_path(call).join(".").to_ascii_lowercase();

    matches!(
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
            | "SetAttribute"
            | "MoveTo"
            | "PivotTo"
            | "SetNetworkOwner"
    ) || method.starts_with("Teleport")
        || method.starts_with("Prompt")
        || path.contains("datastore")
}
