//! Assignment targets: dotted bindings, dynamic table keys and table constructors.

use plut_syntax::full_moon::ast::{
    Expression, Field, Index, Prefix, Suffix, TableConstructor, Var,
};
use plut_syntax::full_moon::tokenizer::TokenType;

use crate::condition;
use crate::lattice::TaintValue;
use crate::model::CallModel;
use crate::state::{Binding, State};

use super::effects::apply_statement_effects;
use super::expression_with;
use super::lookup::lookup_key;
use super::ops::compound;

/// Assign a list of local names from the matching expressions.
///
/// A trailing `...` or function call expands into every remaining name, so
/// `local action, index = ...` taints both names.
pub(super) fn assign_names<'a>(
    names: impl Iterator<Item = &'a plut_syntax::full_moon::tokenizer::TokenReference>,
    values: impl Iterator<Item = &'a Expression>,
    state: &mut State,
    model: &CallModel,
) {
    let expressions: Vec<&Expression> = values.collect();
    let tail = expressions
        .last()
        .copied()
        .filter(|expression| expands(expression));

    for (index, name) in names.enumerate() {
        let binding = Binding::new(name.token().to_string());
        let source = expressions
            .get(index)
            .copied()
            .or_else(|| tail.filter(|_| index >= expressions.len()));
        assign_expression(&binding, source, state, model);
    }
}

/// Whether a Lua expression in the last position can produce several values.
pub(super) fn expands(expression: &Expression) -> bool {
    match expression {
        Expression::Symbol(token) => matches!(
            token.token().token_type(),
            TokenType::Symbol {
                symbol: plut_syntax::full_moon::tokenizer::Symbol::Ellipsis
            }
        ),
        Expression::FunctionCall(_) => true,
        Expression::Parentheses {
            expression: inner, ..
        } => expands(inner),
        _ => false,
    }
}

/// Assign one variable target, including `table[key] = value`.
pub(super) fn assign_variable(
    variable: &Var,
    source_expr: Option<&Expression>,
    state: &mut State,
    model: &CallModel,
) {
    if let Some(binding) = condition::binding_of_var(variable) {
        assign_expression(&binding, source_expr, state, model);
        return;
    }
    let Some(container) = dynamic_container(variable) else {
        return;
    };
    let value = source_expr.map_or(TaintValue::CLEAN, |item| {
        expression_with(item, state, model)
    });
    state.add_element(&container, value);
}

/// Apply `target op= rhs`, including a dynamic table key.
pub(super) fn assign_compound(
    variable: &Var,
    operator: &plut_syntax::full_moon::ast::CompoundOp,
    rhs: &Expression,
    state: &mut State,
    model: &CallModel,
) {
    let right = expression_with(rhs, state, model);
    if let Some(binding) = condition::binding_of_var(variable) {
        let current = state.get(&binding);
        state.assign(&binding, compound(current, right, operator));
        return;
    }
    if let Some(container) = dynamic_container(variable) {
        let current = state.element(&container);
        state.add_element(&container, compound(current, right, operator));
    }
}

fn assign_expression(
    target: &Binding,
    source_expr: Option<&Expression>,
    state: &mut State,
    model: &CallModel,
) {
    let value = source_expr.map_or(TaintValue::CLEAN, |item| {
        expression_with(item, state, model)
    });
    state.assign(target, value);

    if let Some(Expression::TableConstructor(table)) = source_expr {
        let joint = assign_table_fields(target, table, state, model);
        state.add_element(target, joint);
    }

    // Remember which key selected the object, so an ownership check on the object can
    // protect a callee that only receives the key.
    if let Some(key) = source_expr.and_then(lookup_key) {
        state.set_selected_key(target, &key);
        if state.is_sanitized(&key, crate::sanitizer::Sanitizer::OwnerKey) {
            state.sanitize(target, crate::sanitizer::Sanitizer::Owner);
        }
    }

    if let Some(source) = source_expr.and_then(condition::binding_of) {
        state.copy_sanitizers(&source, target);
    }

    if source_expr.is_some_and(crate::sanitizer::filters_text_expression) {
        state.sanitize(target, crate::sanitizer::Sanitizer::FilteredText);
    }

    if let Some(Expression::FunctionCall(call)) = source_expr {
        apply_numeric_call_sanitizers(target, call, state);
        apply_statement_effects(call, state, model);
    }
}

/// Propagate `PositiveBound`, `Finite`, and `Integer` sanitizers from `math.clamp`,
/// `math.floor`, `math.ceil`, and `math.round`.
fn apply_numeric_call_sanitizers(
    target: &Binding,
    call: &plut_syntax::full_moon::ast::FunctionCall,
    state: &mut State,
) {
    let path = condition::call_path(call);
    let parts: Vec<&str> = path.iter().map(String::as_str).collect();
    match parts.as_slice() {
        ["math", "floor" | "ceil" | "round"] => {
            state.sanitize(target, crate::sanitizer::Sanitizer::Integer);
        }
        ["math", "clamp"] => {
            let args = call.suffixes().find_map(|suffix| match suffix {
                Suffix::Call(plut_syntax::full_moon::ast::Call::AnonymousCall(args)) => {
                    Some(args.as_ref())
                }
                _ => None,
            });
            if let Some(plut_syntax::full_moon::ast::FunctionArgs::Parentheses {
                arguments, ..
            }) = args
            {
                let mut iter = arguments.iter();
                let _val = iter.next();
                let min_arg = iter.next();
                let max_arg = iter.next();
                if min_arg.is_some() && max_arg.is_some() {
                    state.sanitize(target, crate::sanitizer::Sanitizer::Finite);
                }
                if let Some(Expression::Number(token)) = min_arg
                    && token
                        .token()
                        .to_string()
                        .replace('_', "")
                        .parse::<f64>()
                        .is_ok_and(|value| value > 0.0)
                {
                    state.sanitize(target, crate::sanitizer::Sanitizer::PositiveBound);
                }
            }
        }
        _ => {}
    }
}

/// Bind literal constructor fields on the target and return their joined value.
fn assign_table_fields(
    target: &Binding,
    table: &TableConstructor,
    state: &mut State,
    model: &CallModel,
) -> TaintValue {
    let mut joint = TaintValue::CLEAN;
    for field in table.fields() {
        match field {
            Field::NameKey { key, value, .. } => {
                let item = expression_with(value, state, model);
                state.assign(&target.field(&key.token().to_string()), item);
                joint = joint.join(item);
            }
            Field::ExpressionKey { key, value, .. } => {
                let item = expression_with(value, state, model);
                joint = joint.join(item);
                if let Some(name) = string_literal(key) {
                    state.assign(&target.field(&name), item);
                }
            }
            Field::NoKey(value) => {
                joint = joint.join(expression_with(value, state, model));
            }
            _ => {}
        }
    }
    joint
}

/// The container binding before a non-literal bracket key: `profile.Data[id]`.
fn dynamic_container(variable: &Var) -> Option<Binding> {
    let Var::Expression(variable) = variable else {
        return None;
    };
    let mut binding = match variable.prefix() {
        Prefix::Name(token) => Binding::new(token.token().to_string()),
        _ => return None,
    };
    for suffix in variable.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => {
                binding = binding.field(name.token().to_string().as_str());
            }
            Suffix::Index(Index::Brackets { expression, .. }) => {
                if let Some(field) = string_literal(expression) {
                    binding = binding.field(&field);
                } else {
                    return Some(binding);
                }
            }
            _ => return None,
        }
    }
    None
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
