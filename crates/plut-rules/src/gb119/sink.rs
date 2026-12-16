//! Sink recognition for `GB119`: broadcast, chat and server-visible text.

use plut_core::Span;
use plut_syntax::full_moon::ast::{
    Assignment, Call, Expression, FunctionArgs, FunctionCall, Index, Suffix, Var,
};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::{State, Tags, condition, transfer};

use super::text;

/// One place where client text reaches another player.
#[derive(Debug)]
pub(crate) struct Hit {
    /// The byte range of the offending value.
    pub span: Span,
    /// The sink as it appears in the message.
    pub sink: String,
    /// The binding or expression that carries the text.
    pub value: String,
}

/// A call that shows text to another player.
pub(crate) fn call_sink(call: &FunctionCall, state: &State) -> Option<Hit> {
    let method = last_method(call)?;
    let arguments = arguments(call);

    match method.as_str() {
        "FireAllClients" => arguments
            .iter()
            .find_map(|argument| text_hit(argument, state, "FireAllClients")),
        "FireClient" => {
            let receiver = arguments.first()?;
            if is_source_player(receiver, state) {
                return None;
            }
            arguments
                .iter()
                .skip(1)
                .find_map(|argument| text_hit(argument, state, "FireClient"))
        }
        "Chat" if is_chat(call) => {
            let message = arguments.get(1)?;
            text_hit(message, state, "Chat:Chat")
        }
        _ => None,
    }
}

/// A `.Text` write on a server-visible UI element.
pub(crate) fn assignment_sink(assignment: &Assignment, state: &State) -> Option<Hit> {
    for (index, variable) in assignment.variables().iter().enumerate() {
        let Some(value) = assignment.expressions().iter().nth(index) else {
            continue;
        };
        let Some((base, property)) = property_path(variable) else {
            continue;
        };
        if property != "Text" || !is_server_ui(&base) {
            continue;
        }

        let taint = transfer::expression(value, state);
        let name = describe(value);
        if !text::is_text(taint, &name)
            || text::is_filtered(value, state)
            || text::is_numeric_format(value)
        {
            continue;
        }

        return Some(Hit {
            span: span_of(variable)?,
            sink: format!("{base}.Text"),
            value: name,
        });
    }
    None
}

fn text_hit(expression: &Expression, state: &State, sink: &str) -> Option<Hit> {
    let taint = transfer::expression(expression, state);
    let name = describe(expression);
    if !text::is_text(taint, &name)
        || text::is_filtered(expression, state)
        || text::is_numeric_format(expression)
    {
        return None;
    }

    Some(Hit {
        span: span_of(expression)?,
        sink: sink.to_owned(),
        value: name,
    })
}

fn is_source_player(expression: &Expression, state: &State) -> bool {
    transfer::expression(expression, state)
        .tags
        .contains(Tags::SELF)
        || state.player().is_some_and(|player| {
            condition::binding_of(expression).is_some_and(|binding| &binding == player)
        })
}

fn is_chat(call: &FunctionCall) -> bool {
    condition::call_path(call)
        .iter()
        .any(|part| part.eq_ignore_ascii_case("Chat"))
}

fn is_server_ui(base: &str) -> bool {
    let base = base.to_ascii_lowercase();
    if base.contains("playergui") {
        return false;
    }
    ["surfacegui", "billboardgui", "workspace"]
        .iter()
        .any(|marker| base.contains(marker))
}

fn property_path(variable: &Var) -> Option<(String, String)> {
    let Var::Expression(variable) = variable else {
        return None;
    };
    let mut path = match variable.prefix() {
        plut_syntax::full_moon::ast::Prefix::Name(token) => vec![token.token().to_string()],
        _ => return None,
    };
    for suffix in variable.suffixes() {
        let Suffix::Index(Index::Dot { name, .. }) = suffix else {
            return None;
        };
        path.push(name.token().to_string());
    }

    let property = path.pop()?;
    Some((path.join("."), property))
}

fn last_method(call: &FunctionCall) -> Option<String> {
    call.suffixes()
        .filter_map(|suffix| match suffix {
            Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
            _ => None,
        })
        .last()
}

fn arguments(call: &FunctionCall) -> Vec<&Expression> {
    let Some(arguments) = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.as_ref()),
        Suffix::Call(Call::MethodCall(method)) => Some(method.args()),
        _ => None,
    }) else {
        return Vec::new();
    };
    let FunctionArgs::Parentheses { arguments, .. } = arguments else {
        return Vec::new();
    };
    arguments.iter().collect()
}

fn describe(expression: &Expression) -> String {
    condition::binding_of(expression).map_or_else(
        || expression.to_string().trim().to_owned(),
        |binding| binding.as_str().to_owned(),
    )
}

fn span_of(node: &impl NodeTrait) -> Option<Span> {
    let start = node.start_position()?.bytes();
    let end = node.end_position()?.bytes();
    Some(Span::new(start, end))
}
