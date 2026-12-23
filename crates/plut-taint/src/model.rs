//! Project calls: extra sources, propagators and handler registrations.
//!
//! The models come from `[taint]` in `plut.toml`. The parser and validator live in
//! `plut-core`; this module holds the compiled lookup tables the engine consults.
//! The empty model is the default and reproduces the built-in behavior exactly.

use plut_syntax::full_moon::ast::{
    Call, Expression, FunctionArgs, FunctionCall, Index, Prefix, Suffix, Var,
};

use crate::condition;
use crate::state::Binding;

/// A compiled project taint model.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallModel {
    handlers: Vec<String>,
    sources: Vec<String>,
    result_propagators: Vec<String>,
    argument_propagators: Vec<(String, usize)>,
    receiver_propagators: Vec<String>,
    sanitizers: Vec<String>,
}

impl CallModel {
    /// The empty model, for references that outlive one call.
    pub const EMPTY: Self = Self::empty();

    /// The empty model: no project-defined effects.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            handlers: Vec::new(),
            sources: Vec::new(),
            result_propagators: Vec::new(),
            argument_propagators: Vec::new(),
            receiver_propagators: Vec::new(),
            sanitizers: Vec::new(),
        }
    }

    /// Whether every list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
            && self.sources.is_empty()
            && self.result_propagators.is_empty()
            && self.argument_propagators.is_empty()
            && self.receiver_propagators.is_empty()
            && self.sanitizers.is_empty()
    }

    /// Add a handler registration call path.
    #[must_use]
    pub fn with_handler(mut self, path: impl Into<String>) -> Self {
        self.handlers.push(path.into().to_ascii_lowercase());
        self
    }

    /// Add a source call path.
    #[must_use]
    pub fn with_source(mut self, path: impl Into<String>) -> Self {
        self.sources.push(path.into().to_ascii_lowercase());
        self
    }

    /// Add a propagator whose result carries taint from its arguments.
    #[must_use]
    pub fn with_result_propagator(mut self, path: impl Into<String>) -> Self {
        self.result_propagators
            .push(path.into().to_ascii_lowercase());
        self
    }

    /// Add a propagator that writes into a one-based argument position.
    #[must_use]
    pub fn with_argument_propagator(mut self, path: impl Into<String>, argument: usize) -> Self {
        self.argument_propagators
            .push((path.into().to_ascii_lowercase(), argument));
        self
    }

    /// Add a propagator that writes into a method receiver.
    #[must_use]
    pub fn with_receiver_propagator(mut self, path: impl Into<String>) -> Self {
        self.receiver_propagators
            .push(path.into().to_ascii_lowercase());
        self
    }

    /// Add a sanitizer call path.
    #[must_use]
    pub fn with_sanitizer(mut self, path: impl Into<String>) -> Self {
        self.sanitizers.push(path.into().to_ascii_lowercase());
        self
    }

    /// Whether the call registers a configured handler.
    #[must_use]
    pub fn matches_handler(&self, path: &[String]) -> bool {
        self.handlers
            .iter()
            .any(|selector| matches_path(selector, path))
    }

    /// Whether a call is a configured sanitizer.
    #[must_use]
    pub fn is_sanitizer(&self, call: &FunctionCall) -> bool {
        let path = call_name(call);
        self.sanitizers
            .iter()
            .any(|selector| matches_path(selector, &path))
    }

    /// Whether a call is a configured source.
    #[must_use]
    pub fn is_source(&self, call: &FunctionCall) -> bool {
        let path = call_name(call);
        self.sources
            .iter()
            .any(|selector| matches_path(selector, &path))
    }

    /// Whether a call's result carries taint from its arguments.
    #[must_use]
    pub fn propagates_result(&self, call: &FunctionCall) -> bool {
        let path = call_name(call);
        self.result_propagators
            .iter()
            .any(|selector| matches_path(selector, &path))
    }

    /// Whether a call writes into its method receiver.
    #[must_use]
    pub fn propagates_receiver(&self, call: &FunctionCall) -> bool {
        let path = call_name(call);
        self.receiver_propagators
            .iter()
            .any(|selector| matches_path(selector, &path))
    }

    /// The zero-based argument positions a call writes into.
    #[must_use]
    pub fn argument_targets(&self, call: &FunctionCall) -> Vec<usize> {
        let path = call_name(call);
        self.argument_propagators
            .iter()
            .filter(|(selector, _)| matches_path(selector, &path))
            .filter_map(|(_, index)| index.checked_sub(1))
            .collect()
    }
}

/// The dotted path of a call, including a method name: `table.insert`, `obj:set` ->
/// `["obj", "set"]`.
pub(crate) fn call_name(call: &FunctionCall) -> Vec<String> {
    let mut path = match call.prefix() {
        Prefix::Name(token) => vec![token.token().to_string()],
        Prefix::Expression(_) => Vec::new(),
        _ => return Vec::new(),
    };

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => {
                path.push(name.token().to_string());
            }
            Suffix::Call(Call::MethodCall(method)) => {
                path.push(method.name().token().to_string());
            }
            _ => {}
        }
    }

    path
}

/// The shared path matching: full path, first segment or last segment.
fn matches_path(selector: &str, path: &[String]) -> bool {
    if selector.is_empty() {
        return false;
    }
    let parts: Vec<String> = path.iter().map(|part| part.to_ascii_lowercase()).collect();
    selector == parts.join(".")
        || parts.first().is_some_and(|first| first == selector)
        || parts.last().is_some_and(|last| last == selector)
}

/// The expression arguments of the final call in a call expression.
pub(crate) fn call_arguments(call: &FunctionCall) -> Vec<&Expression> {
    let mut arguments = None;
    for suffix in call.suffixes() {
        match suffix {
            Suffix::Call(Call::AnonymousCall(args)) => arguments = Some(args.as_ref()),
            Suffix::Call(Call::MethodCall(method)) => arguments = Some(method.args()),
            _ => {}
        }
    }
    let Some(FunctionArgs::Parentheses { arguments, .. }) = arguments else {
        return Vec::new();
    };
    arguments.iter().collect()
}

/// The binding of the prefix and dotted fields before the method call: `player.stats:add`.
pub(crate) fn receiver_binding(call: &FunctionCall) -> Option<Binding> {
    let mut binding = match call.prefix() {
        Prefix::Name(token) => Binding::new(token.token().to_string()),
        Prefix::Expression(inner) => match inner.as_ref() {
            Expression::Var(Var::Name(token)) => Binding::new(token.token().to_string()),
            Expression::Var(Var::Expression(variable)) => prefix_binding(variable)?,
            Expression::Parentheses { expression, .. } => condition::binding_of(expression)?,
            _ => return None,
        },
        _ => return None,
    };

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => {
                binding = binding.field(name.token().to_string().as_str());
            }
            Suffix::Index(Index::Brackets { expression, .. }) => {
                let Expression::String(token) = expression.as_ref() else {
                    return Some(binding);
                };
                match token.token().token_type() {
                    plut_syntax::full_moon::tokenizer::TokenType::StringLiteral {
                        literal, ..
                    } => {
                        binding = binding.field(&literal.to_string());
                    }
                    _ => return Some(binding),
                }
            }
            Suffix::Call(_) => break,
            _ => {}
        }
    }

    Some(binding)
}

fn prefix_binding(variable: &plut_syntax::full_moon::ast::VarExpression) -> Option<Binding> {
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
                let Expression::String(token) = expression.as_ref() else {
                    return Some(binding);
                };
                match token.token().token_type() {
                    plut_syntax::full_moon::tokenizer::TokenType::StringLiteral {
                        literal, ..
                    } => {
                        binding = binding.field(&literal.to_string());
                    }
                    _ => return Some(binding),
                }
            }
            _ => {}
        }
    }
    Some(binding)
}

#[cfg(test)]
mod tests {
    use plut_syntax::ParsedFile;

    use super::CallModel;
    use super::call_name;

    use plut_syntax::full_moon::visitors::Visitor;

    #[derive(Default)]
    struct Find(Option<plut_syntax::full_moon::ast::FunctionCall>);

    impl Visitor for Find {
        fn visit_function_call(&mut self, call: &plut_syntax::full_moon::ast::FunctionCall) {
            if self.0.is_none() {
                self.0 = Some(call.clone());
            }
        }
    }

    fn first_call(source: &str) -> plut_syntax::full_moon::ast::FunctionCall {
        let parsed = ParsedFile::parse(source).expect("parse");
        let mut find = Find::default();
        find.visit_ast(&parsed.ast);
        find.0.expect("call")
    }

    #[test]
    fn names_a_dotted_call_and_a_method_call() {
        assert_eq!(
            call_name(&first_call("table.insert(t, x)")),
            ["table", "insert"]
        );
        assert_eq!(call_name(&first_call("obj:set(x)")), ["obj", "set"]);
    }

    #[test]
    fn path_matching_uses_full_first_and_last_segment() {
        let model = CallModel::empty()
            .with_source("Net.Read")
            .with_result_propagator("copy");
        assert!(model.is_source(&first_call("Net.Read()")));
        assert!(model.is_source(&first_call("Net.Read(1)")));
        assert!(!model.is_source(&first_call("Net.Write()")));
        assert!(model.propagates_result(&first_call("copy(x)")));
    }

    #[test]
    fn propagator_argument_and_receiver_shapes() {
        let model = CallModel::empty()
            .with_argument_propagator("table.insert", 1)
            .with_receiver_propagator("set");
        assert_eq!(
            model.argument_targets(&first_call("table.insert(t, x)")),
            [0]
        );
        assert!(model.propagates_receiver(&first_call("obj:set(x)")));
        assert!(!model.propagates_receiver(&first_call("obj:get(x)")));
    }
}
