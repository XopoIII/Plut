//! Ownership comparison facts (`x.Owner.Value == player`, `x:GetAttribute("Owner") == player`).

use plut_syntax::full_moon::ast::{BinOp, Call, Expression, FunctionArgs, Prefix, Suffix, UnOp};

use super::{binding_of, string_literal};
use crate::state::Binding;

/// The object side of `x.Owner.Value`, `x.Owner`, `x.OwnerUserId`, or
/// `x:GetAttribute("Owner")`.
pub(super) fn owner_of(expression: &Expression) -> Option<Binding> {
    owner_binding(expression).or_else(|| owner_attribute(expression))
}

fn owner_binding(expression: &Expression) -> Option<Binding> {
    let binding = binding_of(expression)?;
    let text = binding.as_str();
    let without_value = text.strip_suffix(".Value").unwrap_or(text);
    let object = [
        ".OwnerUserId",
        ".ownerUserId",
        ".OwnerId",
        ".ownerId",
        ".Owner",
        ".owner",
    ]
    .into_iter()
    .find_map(|suffix| without_value.strip_suffix(suffix))?;
    (!object.is_empty()).then(|| Binding::new(object.to_owned()))
}

/// `x:GetAttribute("Owner")`, `"OwnerUserId"`, or `"OwnerId"`.
fn owner_attribute(expression: &Expression) -> Option<Binding> {
    let Expression::FunctionCall(call) = expression else {
        return None;
    };
    let mut method = None;
    let mut arguments = None;
    for suffix in call.suffixes() {
        if let Suffix::Call(Call::MethodCall(call)) = suffix {
            method = Some(call.name().token().to_string());
            arguments = Some(call.args());
        }
    }
    if method.as_deref() != Some("GetAttribute") {
        return None;
    }
    let FunctionArgs::Parentheses { arguments, .. } = arguments? else {
        return None;
    };
    let first = arguments.first()?;
    let owner = string_literal(first.value()).is_some_and(|name| {
        name.eq_ignore_ascii_case("owner")
            || name.eq_ignore_ascii_case("owneruserid")
            || name.eq_ignore_ascii_case("ownerid")
    });
    if !owner {
        return None;
    }
    match call.prefix() {
        Prefix::Name(token) => Some(Binding::new(token.token().to_string())),
        Prefix::Expression(inner) => binding_of(inner),
        _ => None,
    }
}

pub(super) fn is_player(binding: &Binding, player: Option<&Binding>) -> bool {
    player.is_some_and(|player| {
        binding == player
            || binding
                .as_str()
                .strip_prefix(player.as_str())
                .is_some_and(|rest| rest.starts_with('.'))
    }) || binding.as_str().eq_ignore_ascii_case("player")
        || binding.as_str().to_ascii_lowercase().starts_with("player.")
}

/// The direction of a simple ownership comparison.
///
/// `x.Owner == player` is `true` (the true branch means the object is owned);
/// `x.Owner ~= player` is `false`. `None` for a compound condition or a comparison that
/// does not put an ownership field against the player.
#[must_use]
pub fn ownership_direction(expression: &Expression, player: Option<&Binding>) -> Option<bool> {
    match expression {
        Expression::Parentheses { expression, .. } => ownership_direction(expression, player),
        Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => ownership_direction(expression, player).map(|owned| !owned),
        Expression::BinaryOperator { lhs, binop, rhs } => {
            let owned = owner_of(lhs).is_some()
                && binding_of(rhs).is_some_and(|binding| is_player(&binding, player))
                || owner_of(rhs).is_some()
                    && binding_of(lhs).is_some_and(|binding| is_player(&binding, player));
            if !owned {
                return None;
            }
            match binop {
                BinOp::TwoEqual(_) => Some(true),
                BinOp::TildeEqual(_) => Some(false),
                _ => None,
            }
        }
        _ => None,
    }
}
