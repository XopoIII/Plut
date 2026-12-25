//! Luau transfer functions for the taint state.
//!
//! The transfer is deliberately small and field-sensitive only through dotted
//! paths. It models the parts that matter for the trust boundary: assignment,
//! arithmetic and concatenation, tables, `and`/`or`, and the known
//! sanitizer/predicate calls. Unknown calls are joined conservatively as
//! `Maybe`, so a helper cannot silently hide a client value.
//!
//! Project calls from `[taint]` are applied by the `_with` functions; the
//! functions without a model use the empty one and behave exactly as before.

use plut_syntax::full_moon::ast::{
    Call, Expression, Field, FunctionArgs, Index, LastStmt, Stmt, Suffix, TableConstructor, Var,
};
use plut_syntax::full_moon::tokenizer::{Symbol, TokenType};

use crate::condition;
use crate::lattice::TaintValue;
use crate::model::CallModel;
use crate::state::{Binding, State};
use crate::tags::Tags;

mod assign;
mod effects;
mod lookup;
mod ops;

use assign::{assign_names, assign_variable, expands};
use effects::{apply_statement_effects, source_value, summary_arguments};
use ops::{add_tag, binary, join_with, maybe_payload, path_eq, retag, unary, with_tag};

/// Apply one regular statement.
pub fn statement(statement: &Stmt, state: &mut State) {
    statement_with(statement, state, &CallModel::EMPTY);
}

/// Apply one regular statement with the project call model.
pub fn statement_with(statement: &Stmt, state: &mut State, model: &CallModel) {
    match statement {
        Stmt::LocalAssignment(statement) => {
            assign_names(
                statement.names().iter(),
                statement.expressions().iter(),
                state,
                model,
            );
        }
        Stmt::ConstAssignment(statement) => {
            assign_names(
                statement.names().iter(),
                statement.expressions().iter(),
                state,
                model,
            );
        }
        Stmt::Assignment(statement) => {
            let expressions: Vec<&Expression> = statement.expressions().iter().collect();
            let tail = expressions
                .last()
                .copied()
                .filter(|expression| expands(expression));
            for (index, variable) in statement.variables().iter().enumerate() {
                let source = expressions
                    .get(index)
                    .copied()
                    .or_else(|| tail.filter(|_| index >= expressions.len()));
                assign_variable(variable, source, state, model);
            }
        }
        Stmt::CompoundAssignment(statement) => {
            assign::assign_compound(
                statement.lhs(),
                statement.compound_operator(),
                statement.rhs(),
                state,
                model,
            );
        }
        Stmt::FunctionCall(call) => {
            let _ = call_value(call, state, model);
            apply_statement_effects(call, state, model);
        }
        _ => {}
    }
}

/// Apply one final statement. Only `return` has an expression to evaluate.
pub fn last(statement: &LastStmt, state: &mut State) {
    last_with(statement, state, &CallModel::EMPTY);
}

/// Apply one final statement with the project call model.
pub fn last_with(statement: &LastStmt, state: &mut State, model: &CallModel) {
    if let LastStmt::Return(statement) = statement {
        for item in statement.returns() {
            let _ = expression_with(item, state, model);
        }
    }
}

/// Evaluate one expression against the current state.
pub fn expression(input: &Expression, state: &State) -> TaintValue {
    expression_with(input, state, &CallModel::EMPTY)
}

/// Evaluate one expression with the project call model.
pub fn expression_with(input: &Expression, state: &State, model: &CallModel) -> TaintValue {
    match input {
        Expression::Parentheses {
            expression: inner, ..
        }
        | Expression::TypeAssertion {
            expression: inner, ..
        } => expression_with(inner, state, model),
        Expression::Var(variable) => variable_value(variable, state, model),
        Expression::BinaryOperator { lhs, binop, rhs } => binary(
            expression_with(lhs, state, model),
            binop,
            expression_with(rhs, state, model),
        ),
        Expression::UnaryOperator {
            unop,
            expression: inner,
        } => unary(unop, expression_with(inner, state, model)),
        Expression::FunctionCall(call) => call_value(call, state, model),
        Expression::IfExpression(if_expression) => if_value(if_expression, state, model),
        Expression::TableConstructor(table) => table_value(table, state, model),
        Expression::Symbol(token) if is_ellipsis(token) => {
            state.get(&Binding::new(crate::handler::VARARG))
        }
        _ => TaintValue::CLEAN,
    }
}

fn is_ellipsis(token: &plut_syntax::full_moon::tokenizer::TokenReference) -> bool {
    matches!(
        token.token().token_type(),
        TokenType::Symbol {
            symbol: Symbol::Ellipsis
        }
    )
}

fn string_literal(expression: &Expression) -> Option<String> {
    let Expression::String(token) = expression else {
        return None;
    };
    match token.token().token_type() {
        TokenType::StringLiteral { literal, .. } => Some(literal.to_string()),
        _ => None,
    }
}

fn variable_value(variable: &Var, state: &State, model: &CallModel) -> TaintValue {
    if let Some(binding) = condition::binding_of_var(variable) {
        let value = state.get(&binding);
        if state.self_owned(&binding) {
            return add_tag(value, Tags::SELF);
        }
        return value;
    }

    let Var::Expression(variable) = variable else {
        return TaintValue::CLEAN;
    };

    let mut container = match variable.prefix() {
        plut_syntax::full_moon::ast::Prefix::Name(token) => {
            Some(Binding::new(token.token().to_string()))
        }
        _ => None,
    };
    let mut value = match variable.prefix() {
        plut_syntax::full_moon::ast::Prefix::Name(token) => {
            state.get(&Binding::new(token.token().to_string()))
        }
        plut_syntax::full_moon::ast::Prefix::Expression(inner) => {
            expression_with(inner, state, model)
        }
        _ => TaintValue::CLEAN,
    };

    for suffix in variable.suffixes() {
        match suffix {
            Suffix::Call(Call::AnonymousCall(args)) => {
                value = join_with(value, arguments_value_with(args, state, model));
                container = None;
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
                    // A lookup on a server-owned object returns server data even when the
                    // key came from the client. A lookup on a client-owned object returns
                    // a child whose identity the client chose.
                    let key = arguments_value_with(call.args(), state, model);
                    value = lookup(value, key);
                } else if matches!(name.as_str(), "GetChildren" | "GetDescendants") {
                    value = children(value);
                } else if name == "Clone" {
                    // The server made a new instance; its identity is not client-chosen.
                    value = TaintValue::tainted(Tags::INSTANCE);
                } else {
                    value = join_with(value, arguments_value_with(call.args(), state, model));
                }
                container = None;
            }
            Suffix::Index(Index::Dot { name, .. }) => {
                if let Some(current) = &container {
                    container = Some(current.field(name.token().to_string().as_str()));
                }
            }
            Suffix::Index(Index::Brackets {
                expression: key_expression,
                ..
            }) => {
                let key = expression_with(key_expression, state, model);
                value = index(value, key);
                let literal = string_field_name(key_expression);
                if literal.is_none()
                    && let Some(current) = &container
                {
                    value = value.join(state.element(current));
                }
                container = match (container, literal) {
                    (Some(current), Some(field)) => Some(current.field(&field)),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    value
}

fn string_field_name(expression: &Expression) -> Option<String> {
    let Expression::String(token) = expression else {
        return None;
    };
    match token.token().token_type() {
        TokenType::StringLiteral { literal, .. } => Some(literal.to_string()),
        _ => None,
    }
}

/// A child lookup: `FindFirstChild`, `WaitForChild`, and their variants.
///
/// A lookup on a player-owned container stays player-owned: the client can pick one of
/// the player's own children, never another player's. A lookup on a shared server
/// container with a client key is the selected-instance case.
#[must_use]
pub fn lookup(receiver: TaintValue, key: TaintValue) -> TaintValue {
    if receiver.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::SELF)
    } else if receiver.is_tainted() {
        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_OWNED)
    } else if key.is_tainted() {
        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_SELECTED)
    } else if key.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::SELF)
    } else {
        TaintValue::CLEAN
    }
}

/// A child list: `GetChildren` or `GetDescendants`.
#[must_use]
pub fn children(receiver: TaintValue) -> TaintValue {
    if receiver.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::TABLE | Tags::SELF)
    } else if receiver.tags.contains(Tags::CLIENT_OWNED) {
        TaintValue::tainted(Tags::INSTANCE | Tags::TABLE | Tags::CLIENT_OWNED)
    } else {
        TaintValue::maybe(Tags::INSTANCE | Tags::TABLE | Tags::SERVER_CHILDREN)
    }
}

/// An index into a table or a child list.
#[must_use]
pub fn index(receiver: TaintValue, key: TaintValue) -> TaintValue {
    if receiver.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::SELF)
    } else if receiver.tags.contains(Tags::CLIENT_OWNED) {
        // The table itself is client-owned, so its element is `GB111` territory, not a
        // server instance the client selected.
        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_OWNED)
    } else if key.is_tainted() {
        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_SELECTED)
    } else if key.tags.contains(Tags::SELF_OWNED_MUST) {
        TaintValue::tagged(Tags::INSTANCE | Tags::SELF)
    } else if receiver.tags.contains(Tags::SERVER_CHILDREN) {
        TaintValue::tainted(Tags::INSTANCE)
    } else {
        TaintValue::CLEAN
    }
}

fn call_value(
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

fn if_value(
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

fn table_value(table: &TableConstructor, state: &State, model: &CallModel) -> TaintValue {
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

fn arguments_value_with(arguments: &FunctionArgs, state: &State, model: &CallModel) -> TaintValue {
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

#[cfg(test)]
mod tests;
