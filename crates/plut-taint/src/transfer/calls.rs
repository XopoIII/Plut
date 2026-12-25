//! Call evaluation: known helpers, `select`, summaries and argument lists.

use plut_syntax::full_moon::ast::{
    Call, Expression, Field, FunctionArgs, Suffix, TableConstructor,
};
use plut_syntax::full_moon::tokenizer::TokenType;

use super::effects::{source_value, summary_arguments};
use super::ops::{join_with, maybe_payload, path_eq, retag, with_tag};
use super::{children, expression_with, lookup};
use crate::condition;
use crate::lattice::TaintValue;
use crate::model::CallModel;
use crate::state::{Binding, State};
use crate::tags::Tags;

fn string_literal(expression: &Expression) -> Option<String> {
    let Expression::String(token) = expression else {
        return None;
    };
    match token.token().token_type() {
        TokenType::StringLiteral { literal, .. } => Some(literal.to_string()),
        _ => None,
    }
}
pub(super) fn call_value(
    call: &plut_syntax::full_moon::ast::FunctionCall,
    state: &State,
    model: &CallModel,
) -> TaintValue {
    let path = condition::call_path(call);
    let arguments = arguments_value_from_call(call, state, model);

    // `select("#", ...)` returns the argument count, not the values. A guard on the
    // count says nothing about the content, so the count stays clean and only the
    // values selected after the index carry the vararg taint.
    if path_eq(&path, &["select"]) {
        return select_value(call, state, model);
    }

    if path_eq(&path, &["typeof"]) || path_eq(&path, &["type"]) || path_eq(&path, &["utf8", "len"])
    {
        return TaintValue::CLEAN;
    }
    if path_eq(&path, &["tostring"]) || path_eq(&path, &["string", "format"]) {
        return retag(arguments, Tags::STRING);
    }
    if path_eq(&path, &["tonumber"]) {
        return retag(arguments, Tags::NUMBER);
    }
    if path_eq(&path, &["math", "abs"])
        || path_eq(&path, &["math", "floor"])
        || path_eq(&path, &["math", "ceil"])
        || path_eq(&path, &["math", "round"])
        || path_eq(&path, &["math", "clamp"])
    {
        return retag(arguments, Tags::NUMBER);
    }

    if model.is_sanitizer(call) {
        return TaintValue::CLEAN;
    }
    if model.is_source(call) {
        return source_value();
    }
    if model.propagates_result(call) && arguments.is_tainted() {
        return arguments;
    }

    // A helper called with the player (or a key under the player) returns a value
    // about that player: `Plots.get(player)`, `Vehicles.getVehicle(player)`,
    // `Players:GetPlayerByUserId(player.UserId)`. A helper called with a client id
    // (`Plots.getById(plotId)`) does not.
    if call_has_self_argument(call, state, model) {
        return TaintValue::tagged(Tags::INSTANCE | Tags::SELF);
    }

    // A resolved helper that returns a client-selected value makes its call site
    // selected too: `local item = getItem(id); item:Destroy()`. A parametric summary
    // joins only the dependences whose argument is tainted; a fixed one keeps the old
    // any-tainted-argument rule.
    if std::env::var_os("PLUT_DEBUG_SUMMARY").is_some() && call_key(call).as_deref() == Some("pick")
    {
        eprintln!(
            "callval pick summary={:?} args={:?}",
            call_key(call).and_then(|name| state.summary(&name).cloned()),
            arguments
        );
    }
    if let Some(summary) = call_key(call).and_then(|name| state.summary(&name))
        && (summary.is_parametric() || arguments.is_tainted())
    {
        let values = summary_arguments(call, state, model);
        let applied = summary.apply(&values);
        if std::env::var_os("PLUT_DEBUG_SUMMARY").is_some() {
            eprintln!(
                "call {:?} args={values:?} summary={summary:?} -> {applied:?}",
                call_key(call)
            );
        }
        return applied;
    }

    // An unknown call is not a proof of sanitization. Keep its result as
    // `Maybe` so a rule can decide whether the call is a known helper. A clean
    // ownership tag is preserved: it is a fact about the receiver, not taint.
    if arguments.tags.contains(Tags::SELF_OWNED_MUST) {
        arguments
    } else {
        maybe_payload(arguments)
    }
}

/// The value of `select(selector, ...)`: the count form `select("#", ...)` is a number
/// and clean; any other form joins the values after the selector.
fn select_value(
    call: &plut_syntax::full_moon::ast::FunctionCall,
    state: &State,
    model: &CallModel,
) -> TaintValue {
    let Some(FunctionArgs::Parentheses { arguments, .. }) =
        call.suffixes().find_map(|suffix| match suffix {
            Suffix::Call(Call::AnonymousCall(args)) => Some(args.as_ref()),
            _ => None,
        })
    else {
        return TaintValue::CLEAN;
    };

    let mut arguments = arguments.iter();
    let Some(selector) = arguments.next() else {
        return TaintValue::CLEAN;
    };
    if string_literal(selector).as_deref() == Some("#") {
        return TaintValue::tagged(Tags::NUMBER);
    }

    let mut value = TaintValue::CLEAN;
    for argument in arguments {
        value = value.join(expression_with(argument, state, model));
    }
    value
}

fn call_key(call: &plut_syntax::full_moon::ast::FunctionCall) -> Option<String> {
    if let Some(method) = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
        _ => None,
    }) {
        return Some(method);
    }
    condition::call_path(call).last().cloned()
}

fn call_has_self_argument(
    call: &plut_syntax::full_moon::ast::FunctionCall,
    state: &State,
    model: &CallModel,
) -> bool {
    let arguments = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        Suffix::Call(Call::AnonymousCall(args)) => Some(args.as_ref()),
        _ => None,
    });
    let Some(FunctionArgs::Parentheses { arguments, .. }) = arguments else {
        return false;
    };
    arguments.first().is_some_and(|argument| {
        expression_with(argument.value(), state, model)
            .tags
            .contains(Tags::SELF_OWNED_MUST)
    })
}

pub(super) fn if_value(
    input: &plut_syntax::full_moon::ast::luau::IfExpression,
    state: &State,
    model: &CallModel,
) -> TaintValue {
    let mut value = expression_with(input.if_expression(), state, model);
    if let Some(branches) = input.else_if_expressions() {
        for branch in branches {
            value = value.join(expression_with(branch.expression(), state, model));
        }
    }
    value.join(expression_with(input.else_expression(), state, model))
}

pub(super) fn table_value(
    table: &TableConstructor,
    state: &State,
    model: &CallModel,
) -> TaintValue {
    let mut value = TaintValue::CLEAN;
    for field in table.fields() {
        let field_value = match field {
            Field::NameKey { value, .. } | Field::ExpressionKey { value, .. } => {
                expression_with(value, state, model)
            }
            Field::NoKey(value) => expression_with(value, state, model),
            _ => TaintValue::CLEAN,
        };
        value = value.join(field_value);
    }
    with_tag(value, Tags::TABLE)
}

fn arguments_value_from_call(
    call: &plut_syntax::full_moon::ast::FunctionCall,
    state: &State,
    model: &CallModel,
) -> TaintValue {
    let mut value = match call.prefix() {
        plut_syntax::full_moon::ast::Prefix::Name(token) => {
            state.get(&Binding::new(token.token().to_string()))
        }
        plut_syntax::full_moon::ast::Prefix::Expression(inner) => {
            expression_with(inner, state, model)
        }
        _ => TaintValue::CLEAN,
    };

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Call(Call::AnonymousCall(args)) => {
                value = join_with(value, arguments_value_with(args, state, model));
            }
            Suffix::Call(Call::MethodCall(call)) => {
                let name = call.name().token().to_string();

                if matches!(
                    name.as_str(),
                    "FindFirstChild"
                        | "FindFirstChildOfClass"
                        | "FindFirstChildWhichIsA"
                        | "WaitForChild"
                ) {
                    let key = arguments_value_with(call.args(), state, model);
                    value = lookup(value, key);
                } else if matches!(name.as_str(), "GetChildren" | "GetDescendants") {
                    value = children(value);
                } else if name == "Clone" {
                    value = TaintValue::tainted(Tags::INSTANCE);
                } else {
                    value = join_with(value, arguments_value_with(call.args(), state, model));
                }
            }
            _ => {}
        }
    }
    value
}

/// The joined value of a call's arguments.
#[must_use]
pub fn arguments_value(arguments: &FunctionArgs, state: &State) -> TaintValue {
    arguments_value_with(arguments, state, &CallModel::EMPTY)
}

pub(super) fn arguments_value_with(
    arguments: &FunctionArgs,
    state: &State,
    model: &CallModel,
) -> TaintValue {
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return TaintValue::CLEAN;
    };
    let mut values = arguments.iter();
    let Some(first) = values.next() else {
        return TaintValue::CLEAN;
    };
    let mut value = expression_with(first, state, model);
    for argument in values {
        value = value.join(expression_with(argument, state, model));
    }
    value
}
