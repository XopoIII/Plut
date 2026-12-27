//! Sanitizers and the four ways they can take effect.
//!
//! A sanitizer is not just a function call. In Luau the common cases are:
//!
//! - `if typeof(x) == "number" then ... end` — the check is true on one branch.
//! - `if x ~= x then return end` — the check is false after the guard clause.
//! - `local safe = tonumber(x)` — the result of the call is sanitized.
//! - `validate(x)` — the call changes the binding by side effect.
//!
//! The branch cases are edge facts in the flow graph. The call cases are
//! `SanitizerUse` values applied by the transfer function. Keeping the four cases
//! separate is what prevents the classic false positive where a sanitizer is
//! called but its result is ignored.

use std::ops::{BitAnd, BitOr};

use crate::state::Binding;

/// One check that a value has passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sanitizer {
    /// `typeof(x) == "number"`.
    TypeNumber,
    /// `typeof(x) == "string"`.
    TypeString,
    /// `typeof(x) == "Instance"`.
    TypeInstance,
    /// `typeof(x) == "table"`.
    TypeTable,
    /// `x == x` or `x ~= x` with the right branch.
    NotNan,
    /// A finite-number check such as `math.abs(x) ~= math.huge`.
    Finite,
    /// `utf8.len(x) ~= nil`.
    Utf8,
    /// A byte-length bound such as `#x <= 64`.
    BoundedLength,
    /// `x:IsA("ClassName")`.
    IsA,
    /// `x:IsDescendantOf(root)` or an equivalent parent check.
    IsDescendantOf,
    /// A distance or magnitude check against a server-owned root.
    Distance,
    /// `x.Owner.Value == player` or an equivalent ownership comparison. The fact is
    /// attached to `x`, the object, and only on the branch where the check holds.
    Owner,
    /// The key that selected an object has been ownership-checked. The fact lives on
    /// the key binding, so it crosses a call when the caller passes the key instead of
    /// the object (`if item.Owner... then Handlers.destroy(player, id) end`).
    OwnerKey,
    /// Text that has passed the platform filter, such as the result of
    /// `TextFilterResult:GetNonChatStringForBroadcastAsync()`. The raw result of
    /// `TextService:FilterStringAsync` is not filtered text; only the methods that
    /// extract a string from it are.
    FilteredText,
    /// A positive lower bound such as `x > 0`, `x >= 1`, or `math.clamp(x, 1, max)`.
    PositiveBound,
    /// An integer check such as `x % 1 == 0` or `math.floor(x) == x`.
    Integer,
    /// A server-side authorization check on the player, such as `player.UserId == ...`,
    /// `player:GetRankInGroup(...) >= ...`, or an admin lookup.
    Authorized,
    /// A URL allowlist or host check before an outbound HTTP request.
    UrlAllowlist,
}

/// Whether the call returns text that has passed the platform filter.
///
/// `TextService:FilterStringAsync` returns a `TextFilterResult`, not a string, so it is
/// deliberately absent. The legacy `Chat:FilterStringAsync` does return a filtered
/// string and is included.
#[must_use]
pub fn filters_text(call: &plut_syntax::full_moon::ast::FunctionCall) -> bool {
    use plut_syntax::full_moon::ast::{Call, Suffix};

    let method = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
        _ => None,
    });

    match method.as_deref() {
        Some(
            "GetNonChatStringForBroadcastAsync"
            | "GetChatForUserAsync"
            | "GetNonChatStringForUserAsync"
            | "FilterStringForBroadcast",
        ) => true,
        Some("FilterStringAsync") => crate::condition::call_path(call)
            .iter()
            .any(|part| part == "Chat"),
        _ => false,
    }
}

/// Whether the expression is a call that returns filtered text.
#[must_use]
pub fn filters_text_expression(expression: &plut_syntax::full_moon::ast::Expression) -> bool {
    use plut_syntax::full_moon::ast::Expression;

    match expression {
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => filters_text_expression(expression),
        Expression::FunctionCall(call) => filters_text(call),
        _ => false,
    }
}

/// A set of sanitizer checks. This is a must-analysis set: a binding is sanitized
/// on a merged path only when every incoming path sanitized it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct SanitizerSet(u32);

impl SanitizerSet {
    /// No checks.
    pub const EMPTY: Self = Self(0);

    const fn bit(sanitizer: Sanitizer) -> Self {
        Self(1 << (sanitizer as u32))
    }

    /// Add one check.
    pub fn insert(&mut self, sanitizer: Sanitizer) {
        *self = self.union(Self::bit(sanitizer));
    }

    /// The union of two sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The intersection of two sets.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether one check is present.
    #[must_use]
    pub const fn contains(self, sanitizer: Sanitizer) -> bool {
        self.union(Self::bit(sanitizer)).0 == self.0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for SanitizerSet {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitAnd for SanitizerSet {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

/// One sanitizer applied to one binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizerFact {
    /// The binding the sanitizer applies to.
    pub binding: Binding,
    /// The sanitizer that was applied.
    pub sanitizer: Sanitizer,
}

impl SanitizerFact {
    /// Build a fact.
    #[must_use]
    pub const fn new(binding: Binding, sanitizer: Sanitizer) -> Self {
        Self { binding, sanitizer }
    }
}

/// How a sanitizer takes effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanitizerUse {
    /// The result of a call is sanitized: `local safe = sanitize(input)`.
    FlowThrough {
        /// The value before the call.
        input: Binding,
        /// The value the call returns.
        output: Binding,
        /// The sanitizer that was applied.
        sanitizer: Sanitizer,
    },
    /// The check is true on the branch that follows.
    IfTrue {
        /// The checked binding.
        binding: Binding,
        /// The sanitizer that was applied.
        sanitizer: Sanitizer,
    },
    /// The check is false after a guard clause.
    IfFalse {
        /// The checked binding.
        binding: Binding,
        /// The sanitizer that was applied.
        sanitizer: Sanitizer,
    },
    /// The call sanitizes its argument by side effect.
    SideEffect {
        /// The binding the call sanitized.
        binding: Binding,
        /// The sanitizer that was applied.
        sanitizer: Sanitizer,
    },
}

#[cfg(test)]
mod tests {
    use super::{Sanitizer, SanitizerSet};

    #[test]
    fn insertion_and_lookup_are_symmetric() {
        let mut set = SanitizerSet::EMPTY;
        set.insert(Sanitizer::NotNan);
        assert!(set.contains(Sanitizer::NotNan));
        assert!(!set.contains(Sanitizer::Finite));
    }

    #[test]
    fn intersection_is_a_must_analysis() {
        let mut left = SanitizerSet::EMPTY;
        left.insert(Sanitizer::NotNan);
        left.insert(Sanitizer::Finite);

        let mut right = SanitizerSet::EMPTY;
        right.insert(Sanitizer::NotNan);

        let both = left & right;
        assert!(both.contains(Sanitizer::NotNan));
        assert!(!both.contains(Sanitizer::Finite));
    }
}
