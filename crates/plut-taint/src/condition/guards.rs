//! Additional branch guards: positive numeric bounds, integer checks,
//! server-side authorization checks and URL allowlist checks.

use plut_syntax::full_moon::ast::{
    BinOp, Call, Expression, FunctionArgs, FunctionCall, Prefix, Suffix,
};

use super::{ConditionFacts, binding_of, call_path, first_argument, is_player, string_literal};
use crate::sanitizer::Sanitizer;
use crate::state::Binding;

/// Positive lower-bound facts from a numeric comparison (`x > 0`, `x >= 1`, `x <= 0`).
pub(super) fn positive_bound(
    lhs: &Expression,
    binop: &BinOp,
    rhs: &Expression,
) -> Option<ConditionFacts> {
    let left_binding = binding_of(lhs);
    let right_binding = binding_of(rhs);
    let left_num = number_literal(lhs);
    let right_num = number_literal(rhs);

    match binop {
        BinOp::GreaterThan(_) => {
            if let (Some(binding), Some(n)) = (left_binding, right_num)
                && n >= 0.0
            {
                return Some(ConditionFacts::true_only(binding, Sanitizer::PositiveBound));
            }
            if let (Some(binding), Some(n)) = (right_binding, left_num)
                && n <= 0.0
            {
                return Some(ConditionFacts::false_only(
                    binding,
                    Sanitizer::PositiveBound,
                ));
            }
        }
        BinOp::GreaterThanEqual(_) => {
            if let (Some(binding), Some(n)) = (left_binding, right_num)
                && n > 0.0
            {
                return Some(ConditionFacts::true_only(binding, Sanitizer::PositiveBound));
            }
            if let (Some(binding), Some(n)) = (right_binding, left_num)
                && n < 0.0
            {
                return Some(ConditionFacts::false_only(
                    binding,
                    Sanitizer::PositiveBound,
                ));
            }
        }
        BinOp::LessThan(_) => {
            if let (Some(binding), Some(n)) = (left_binding, right_num)
                && n > 0.0
            {
                return Some(ConditionFacts::false_only(
                    binding,
                    Sanitizer::PositiveBound,
                ));
            }
            if let (Some(binding), Some(n)) = (right_binding, left_num)
                && n >= 0.0
            {
                return Some(ConditionFacts::true_only(binding, Sanitizer::PositiveBound));
            }
        }
        BinOp::LessThanEqual(_) => {
            if let (Some(binding), Some(n)) = (left_binding, right_num)
                && n >= 0.0
            {
                return Some(ConditionFacts::false_only(
                    binding,
                    Sanitizer::PositiveBound,
                ));
            }
            if let (Some(binding), Some(n)) = (right_binding, left_num)
                && n > 0.0
            {
                return Some(ConditionFacts::true_only(binding, Sanitizer::PositiveBound));
            }
        }
        _ => {}
    }

    None
}

/// Integer check facts from equality comparisons such as `math.floor(x) == x` or `x % 1 == 0`.
pub(super) fn integer_check(lhs: &Expression, rhs: &Expression) -> Option<ConditionFacts> {
    if let Some(binding) = modulo_one_binding(lhs)
        && number_literal(rhs) == Some(0.0)
    {
        return Some(ConditionFacts::true_only(binding, Sanitizer::Integer));
    }
    if let Some(binding) = modulo_one_binding(rhs)
        && number_literal(lhs) == Some(0.0)
    {
        return Some(ConditionFacts::true_only(binding, Sanitizer::Integer));
    }
    if let (Some(floored), Some(other)) = (integer_call_binding(lhs), binding_of(rhs))
        && floored == other
    {
        return Some(ConditionFacts::true_only(floored, Sanitizer::Integer));
    }
    if let (Some(floored), Some(other)) = (integer_call_binding(rhs), binding_of(lhs))
        && floored == other
    {
        return Some(ConditionFacts::true_only(floored, Sanitizer::Integer));
    }
    None
}

/// Authorization facts from comparisons such as `player.UserId == ...`,
/// `player:GetRankInGroup(id) >= 100`, or `player:GetRoleInGroup(id) == "Admin"`.
pub(super) fn auth_binary_facts(
    lhs: &Expression,
    binop: &BinOp,
    rhs: &Expression,
    player: Option<&Binding>,
) -> Option<ConditionFacts> {
    let target = player.cloned()?;
    let left_auth = is_auth_expr(lhs, player);
    let right_auth = is_auth_expr(rhs, player);
    if !left_auth && !right_auth {
        return None;
    }
    match binop {
        BinOp::LessThan(_) | BinOp::LessThanEqual(_) if left_auth => {
            Some(ConditionFacts::false_only(target, Sanitizer::Authorized))
        }
        BinOp::GreaterThan(_) | BinOp::GreaterThanEqual(_) if right_auth => {
            Some(ConditionFacts::false_only(target, Sanitizer::Authorized))
        }
        _ => Some(ConditionFacts::true_only(target, Sanitizer::Authorized)),
    }
}

/// Authorization or URL allowlist facts from standalone calls or table lookups in a condition.
pub(super) fn call_or_lookup_facts(
    expression: &Expression,
    player: Option<&Binding>,
) -> Option<ConditionFacts> {
    match expression {
        Expression::FunctionCall(call) => {
            if let Some(target) = player
                && is_auth_call(call, Some(target))
            {
                return Some(ConditionFacts::true_only(
                    target.clone(),
                    Sanitizer::Authorized,
                ));
            }
            if let Some(binding) = url_allowlist_call(call) {
                return Some(ConditionFacts::true_only(binding, Sanitizer::UrlAllowlist));
            }
            None
        }
        Expression::Var(_) => {
            let target = player?;
            if is_auth_lookup(expression, target) {
                return Some(ConditionFacts::true_only(
                    target.clone(),
                    Sanitizer::Authorized,
                ));
            }
            if let Some(binding) = url_allowlist_lookup(expression) {
                return Some(ConditionFacts::true_only(binding, Sanitizer::UrlAllowlist));
            }
            None
        }
        _ => None,
    }
}

/// Merge two `ConditionFacts`, combining their true and false edges.
pub(super) fn combine(mut left: ConditionFacts, right: ConditionFacts) -> ConditionFacts {
    for fact in right.when_true {
        if !left.when_true.contains(&fact) {
            left.when_true.push(fact);
        }
    }
    for fact in right.when_false {
        if !left.when_false.contains(&fact) {
            left.when_false.push(fact);
        }
    }
    left
}

fn number_literal(expression: &Expression) -> Option<f64> {
    match expression {
        Expression::Parentheses { expression, .. } => number_literal(expression),
        Expression::Number(token) => token
            .token()
            .to_string()
            .replace('_', "")
            .parse::<f64>()
            .ok(),
        Expression::UnaryOperator {
            unop: plut_syntax::full_moon::ast::UnOp::Minus(_),
            expression,
        } => number_literal(expression).map(|value| -value),
        _ => None,
    }
}

fn modulo_one_binding(expression: &Expression) -> Option<Binding> {
    let Expression::BinaryOperator {
        lhs,
        binop: BinOp::Percent(_),
        rhs,
    } = expression
    else {
        return None;
    };
    if number_literal(rhs) == Some(1.0) {
        binding_of(lhs)
    } else {
        None
    }
}

fn integer_call_binding(expression: &Expression) -> Option<Binding> {
    let Expression::FunctionCall(call) = expression else {
        return None;
    };
    let path = call_path(call);
    let is_int = matches!(
        path.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["math", "floor" | "ceil" | "round"]
    );
    if !is_int {
        return None;
    }
    binding_of(first_argument(call)?)
}

fn is_auth_expr(expression: &Expression, player: Option<&Binding>) -> bool {
    match expression {
        Expression::Parentheses { expression, .. } => is_auth_expr(expression, player),
        Expression::Var(_) => binding_of(expression).is_some_and(|binding| {
            let lower = binding.as_str().to_ascii_lowercase();
            (lower.ends_with(".userid") && is_player(&binding, player))
                || lower == "game.creatorid"
                || lower.ends_with(".creatorid")
                || lower.contains("admin")
                || lower.contains("moderator")
                || lower.contains("staff")
                || lower.contains("permission")
                || lower.contains("authorized")
        }),
        Expression::FunctionCall(call) => is_auth_call(call, player),
        _ => false,
    }
}

fn is_auth_call(call: &FunctionCall, player: Option<&Binding>) -> bool {
    let method = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
        _ => None,
    });
    if let Some(method) = method.as_deref()
        && matches!(
            method,
            "GetRankInGroup" | "GetRoleInGroup" | "IsInGroup" | "HasTag" | "GetAttribute"
        )
    {
        return true;
    }

    let path = call_path(call);
    let name = method
        .as_deref()
        .or_else(|| path.last().map(String::as_str));
    if let Some(name) = name {
        let lower = name.to_ascii_lowercase();
        if lower.contains("admin")
            || lower.contains("auth")
            || lower.contains("perm")
            || lower.contains("staff")
            || lower.contains("mod")
            || lower.contains("rank")
            || lower.contains("role")
            || lower.contains("whitelist")
            || lower.contains("allowed")
        {
            return true;
        }
    }

    if path.as_slice() == ["table", "find"] {
        let text = call.to_string().to_ascii_lowercase();
        if text.contains("userid")
            || player.is_some_and(|p| text.contains(&p.as_str().to_ascii_lowercase()))
        {
            return true;
        }
    }

    false
}

fn is_auth_lookup(expression: &Expression, player: &Binding) -> bool {
    let text = expression.to_string();
    let lower = text.to_ascii_lowercase();
    let p = player.as_str().to_ascii_lowercase();
    (lower.contains(&format!("[{p}")) || lower.contains("userid"))
        && (lower.contains("admin")
            || lower.contains("mod")
            || lower.contains("staff")
            || lower.contains("owner")
            || lower.contains("allow")
            || lower.contains("perm")
            || lower.contains("whitelist"))
}

fn url_allowlist_call(call: &FunctionCall) -> Option<Binding> {
    let path = call_path(call);
    let is_prefix = matches!(
        path.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["string", "sub" | "find" | "match"]
    );
    if is_prefix {
        return binding_of(first_argument(call)?);
    }
    if path.as_slice() == ["table", "find"] {
        let args = call.suffixes().find_map(|suffix| match suffix {
            Suffix::Call(Call::AnonymousCall(args)) => Some(args.as_ref()),
            _ => None,
        })?;
        let FunctionArgs::Parentheses { arguments, .. } = args else {
            return None;
        };
        let second = arguments.iter().nth(1)?;
        return binding_of(second);
    }
    let last = path.last()?;
    let lower = last.to_ascii_lowercase();
    if lower.contains("allow") || lower.contains("whitelist") || lower.contains("validurl") {
        return binding_of(first_argument(call)?);
    }
    None
}

fn url_allowlist_lookup(expression: &Expression) -> Option<Binding> {
    let Expression::Var(plut_syntax::full_moon::ast::Var::Expression(var)) = expression else {
        return None;
    };
    let Prefix::Name(table) = var.prefix() else {
        return None;
    };
    let lower = table.token().to_string().to_ascii_lowercase();
    if !(lower.contains("allow")
        || lower.contains("whitelist")
        || lower.contains("host")
        || lower.contains("url"))
    {
        return None;
    }
    for suffix in var.suffixes() {
        if let Suffix::Index(plut_syntax::full_moon::ast::Index::Brackets { expression, .. }) =
            suffix
            && string_literal(expression).is_none()
        {
            return binding_of(expression);
        }
    }
    None
}
