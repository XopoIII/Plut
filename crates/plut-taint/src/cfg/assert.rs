//! `assert(condition)` facts for the control-flow graph.

use plut_syntax::full_moon::ast::{Call, Expression, FunctionArgs, FunctionCall, Prefix, Suffix};

/// The first argument of `assert(...)`, when the call is an assertion.
pub(super) fn assert_condition(call: &FunctionCall) -> Option<&Expression> {
    if !matches!(
        call.prefix(),
        Prefix::Name(token) if token.token().to_string() == "assert"
    ) {
        return None;
    }
    let arguments = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        _ => None,
    })?;
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return None;
    };
    arguments
        .first()
        .map(plut_syntax::full_moon::ast::punctuated::Pair::value)
}
