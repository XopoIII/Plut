//! Project-defined call effects: side-effect propagators and source results.

use plut_syntax::full_moon::ast::{Call, FunctionArgs, FunctionCall, Prefix, Suffix};

use crate::condition;
use crate::lattice::TaintValue;
use crate::model::{CallModel, call_arguments, receiver_binding};
use crate::state::{Binding, State};
use crate::tags::Tags;

use super::expression_with;

/// The value a configured source call returns: an untrusted client value of any kind.
pub(super) fn source_value() -> TaintValue {
    TaintValue::tainted(
        Tags::NUMBER | Tags::STRING | Tags::INSTANCE | Tags::TABLE | Tags::CLIENT_OWNED,
    )
}

/// Apply side-effect propagators for one call statement.
pub(super) fn apply_statement_effects(call: &FunctionCall, state: &mut State, model: &CallModel) {
    if model.is_empty() {
        return;
    }

    if model.propagates_receiver(call)
        && let Some(receiver) = receiver_binding(call)
    {
        let got = joined_arguments(call, state, model, None);
        let value = state.get(&receiver).join(got);
        state.assign(&receiver, value);
    }

    for index in model.argument_targets(call) {
        let arguments = call_arguments(call);
        let Some(argument) = arguments.get(index) else {
            continue;
        };
        let Some(target) = condition::binding_of(argument) else {
            continue;
        };
        let got = joined_arguments(call, state, model, Some(index));
        let value = state.get(&target).join(got);
        state.assign(&target, value);
    }
}

/// All arguments except `skip`, plus the receiver for a method call.
fn joined_arguments(
    call: &FunctionCall,
    state: &State,
    model: &CallModel,
    skip: Option<usize>,
) -> TaintValue {
    let mut value = call_receiver_value(call, state, model);
    for (index, argument) in call_arguments(call).into_iter().enumerate() {
        if skip == Some(index) {
            continue;
        }
        value = value.join(expression_with(argument, state, model));
    }
    value
}

fn call_receiver_value(call: &FunctionCall, state: &State, model: &CallModel) -> TaintValue {
    match call.prefix() {
        Prefix::Name(token) => state.get(&Binding::new(token.token().to_string())),
        Prefix::Expression(inner) => expression_with(inner, state, model),
        _ => TaintValue::CLEAN,
    }
}

/// The values passed to a callee, with the method receiver as the first parameter.
pub(super) fn summary_arguments(
    call: &FunctionCall,
    state: &State,
    model: &CallModel,
) -> Vec<TaintValue> {
    let mut last = None;
    for suffix in call.suffixes() {
        if let Suffix::Call(call) = suffix {
            last = Some(call);
        }
    }
    let mut values = Vec::new();
    if let Some(Call::MethodCall(method)) = last {
        let receiver = match call.prefix() {
            Prefix::Name(token) => state.get(&Binding::new(token.token().to_string())),
            Prefix::Expression(inner) => expression_with(inner, state, model),
            _ => TaintValue::CLEAN,
        };
        values.push(receiver);
        if let FunctionArgs::Parentheses { arguments, .. } = method.args() {
            for argument in arguments {
                values.push(expression_with(argument, state, model));
            }
        }
        return values;
    }
    for argument in call_arguments(call) {
        values.push(expression_with(argument, state, model));
    }
    values
}
