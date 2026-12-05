//! The key of a lookup expression.
//!
//! `GB118` records `local item = items[id]` as a relation between the object and the
//! key that selected it, so an ownership check on the object can protect a callee that
//! only receives the key. This module extracts that key from the source expression.

use plut_syntax::full_moon::ast::{Call, Expression, FunctionArgs, Index, Suffix, Var};

use crate::condition;
use crate::state::Binding;

/// The key of the last lookup in an expression: `A:FindFirstChild(id)`, `A[id]`.
pub(super) fn lookup_key(input: &Expression) -> Option<Binding> {
    let expression = match input {
        Expression::Parentheses {
            expression: inner, ..
        }
        | Expression::TypeAssertion {
            expression: inner, ..
        } => inner,
        _ => input,
    };

    match expression {
        Expression::Var(Var::Expression(variable)) => key_from_suffixes(variable.suffixes()),
        Expression::FunctionCall(call) => key_from_suffixes(call.suffixes()),
        _ => None,
    }
}

fn key_from_suffixes<'a>(suffixes: impl Iterator<Item = &'a Suffix>) -> Option<Binding> {
    let mut key = None;
    for suffix in suffixes {
        match suffix {
            Suffix::Call(Call::MethodCall(call)) => {
                let name = call.name().token().to_string();
                if matches!(
                    name.as_str(),
                    "FindFirstChild"
                        | "FindFirstChildOfClass"
                        | "FindFirstChildWhichIsA"
                        | "WaitForChild"
                ) {
                    key = first_argument(call.args());
                }
            }
            Suffix::Index(Index::Brackets {
                expression: selector,
                ..
            }) => {
                key = condition::binding_of(selector);
            }
            _ => {}
        }
    }
    key
}

fn first_argument(arguments: &FunctionArgs) -> Option<Binding> {
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return None;
    };
    condition::binding_of(arguments.first()?.value())
}
