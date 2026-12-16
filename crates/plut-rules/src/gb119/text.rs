//! Text classification and filter detection for `GB119`.

use plut_syntax::full_moon::ast::{
    Call, Expression, Field, FunctionArgs, FunctionCall, Suffix, TableConstructor,
};
use plut_taint::{
    Sanitizer, State, Tags, TaintValue, condition, filters_text_expression, transfer,
};

/// Whether a tainted value can be arbitrary client text.
///
/// A remote parameter is untyped and carries every tag. In that case only a binding name
/// that says text or string is treated as text; an ambiguous name is left to a rule with
/// a typed source.
#[must_use]
pub(crate) fn is_text(taint: TaintValue, name: &str) -> bool {
    if !taint.is_tainted() {
        return false;
    }

    let all = Tags::NUMBER | Tags::STRING | Tags::TABLE | Tags::INSTANCE;
    if taint.tags.contains(all) {
        return crate::text::ambiguous_kind(name) == Some("string");
    }

    taint.tags.contains(Tags::STRING)
}

/// Whether the value has passed the platform text filter on every path.
#[must_use]
pub(crate) fn is_filtered(expression: &Expression, state: &State) -> bool {
    if filters_text_expression(expression) {
        return true;
    }
    if !transfer::expression(expression, state).is_tainted() {
        return true;
    }

    match expression {
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => is_filtered(expression, state),
        Expression::Var(_) => condition::binding_of(expression)
            .is_some_and(|binding| state.is_sanitized(&binding, Sanitizer::FilteredText)),
        Expression::BinaryOperator { lhs, rhs, .. } => {
            is_filtered(lhs, state) && is_filtered(rhs, state)
        }
        Expression::FunctionCall(call) => call_arguments(call)
            .is_some_and(|arguments| arguments.iter().all(|item| is_filtered(item, state))),
        Expression::TableConstructor(table) => table_is_filtered(table, state),
        _ => false,
    }
}

/// Whether a `string.format` call only produces numbers.
#[must_use]
pub(crate) fn is_numeric_format(expression: &Expression) -> bool {
    let Expression::FunctionCall(call) = expression else {
        return false;
    };
    if condition::call_path(call).join(".") != "string.format" {
        return false;
    }
    let Some(Expression::String(token)) =
        call_arguments(call).and_then(|items| items.first().copied())
    else {
        return false;
    };
    let plut_syntax::full_moon::tokenizer::TokenType::StringLiteral { literal, .. } =
        token.token().token_type()
    else {
        return false;
    };

    let format = literal.to_string();
    format.contains('%') && !format.contains("%s") && !format.contains("%q")
}

fn table_is_filtered(table: &TableConstructor, state: &State) -> bool {
    table.fields().iter().all(|field| match field {
        Field::NameKey { value, .. } | Field::ExpressionKey { value, .. } => {
            is_filtered(value, state)
        }
        Field::NoKey(value) => is_filtered(value, state),
        _ => true,
    })
}

fn call_arguments(call: &FunctionCall) -> Option<Vec<&Expression>> {
    let arguments = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        _ => None,
    })?;
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return None;
    };
    Some(arguments.iter().collect())
}
