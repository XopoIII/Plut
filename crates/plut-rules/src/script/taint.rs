//! Source, sanitizer and taint helpers shared by the script checks.

use plut_syntax::full_moon::ast::{Expression, Field, Var};
use plut_syntax::full_moon::visitors::{Visit, Visitor};
use plut_taint::{Binding, State, transfer};

use super::Semantics;
use super::resolver::{Resolver, arguments};

pub(super) fn expression_tainted(
    expression: &Expression,
    state: &State,
    resolver: &Resolver,
    semantics: &Semantics,
) -> bool {
    if is_sanitizer(expression, resolver, semantics) {
        return false;
    }
    if is_source(expression, resolver, semantics)
        || transfer::expression(expression, state).is_tainted()
    {
        return true;
    }
    let mut visitor = Tainted {
        state,
        resolver,
        found: false,
    };
    expression.visit(&mut visitor);
    visitor.found
}

struct Tainted<'a> {
    state: &'a State,
    resolver: &'a Resolver,
    found: bool,
}

impl Visitor for Tainted<'_> {
    fn visit_var(&mut self, variable: &Var) {
        if self.found {
            return;
        }
        let path = self.resolver.var_path(variable);
        if path.is_empty() {
            return;
        }
        if self.state.get(&Binding::new(path.as_str())).is_tainted() {
            self.found = true;
            return;
        }
        if let Some(root) = path.split('.').next()
            && self.state.get(&Binding::new(root)).is_tainted()
        {
            self.found = true;
        }
    }
}

pub(super) fn is_source(
    expression: &Expression,
    resolver: &Resolver,
    semantics: &Semantics,
) -> bool {
    match expression {
        Expression::Var(variable) => has(&semantics.source_vars, &resolver.var_path(variable)),
        Expression::FunctionCall(call) => {
            if is_sanitizer(expression, resolver, semantics) {
                return false;
            }
            has(&semantics.source_calls, &resolver.call_path(call))
                || arguments(call)
                    .into_iter()
                    .any(|argument| is_source(argument, resolver, semantics))
        }
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => {
            is_source(expression, resolver, semantics)
        }
        Expression::BinaryOperator { lhs, rhs, .. } => {
            is_source(lhs, resolver, semantics) || is_source(rhs, resolver, semantics)
        }
        Expression::TableConstructor(table) => table.fields().iter().any(|field| {
            let value = match field {
                Field::NameKey { value, .. } | Field::ExpressionKey { value, .. } => {
                    Some(value.as_ref())
                }
                Field::NoKey(value) => Some(value),
                _ => None,
            };
            value.is_some_and(|value| is_source(value, resolver, semantics))
        }),
        _ => false,
    }
}

pub(super) fn is_sanitizer(
    expression: &Expression,
    resolver: &Resolver,
    semantics: &Semantics,
) -> bool {
    match expression {
        Expression::FunctionCall(call) => has(&semantics.sanitizers, &resolver.call_path(call)),
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => {
            is_sanitizer(expression, resolver, semantics)
        }
        _ => false,
    }
}

pub(super) fn has(values: &[String], value: &str) -> bool {
    values.iter().any(|entry| entry == value)
}
