//! Facts carried by one branch condition.
//!
//! A condition is not a sanitizer by itself. It produces two sets: the facts that
//! hold when it is true and the facts that hold when it is false. The CFG builder
//! attaches them to the matching edges, so a sanitizer only applies on the path
//! where the check actually succeeded.

use plut_syntax::full_moon::ast::{
    BinOp, Call, Expression, FunctionArgs, Index, Prefix, Suffix, UnOp, Var,
};

mod bounds;
mod guards;
mod owner;

pub use owner::ownership_direction;

use crate::sanitizer::{Sanitizer, SanitizerFact};
use crate::state::Binding;
use bounds::bounded_on_both_sides;
use owner::{is_player, owner_of};

/// The facts that hold on the two outcomes of a condition.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConditionFacts {
    /// The facts that hold when the condition is true.
    pub when_true: Vec<SanitizerFact>,
    /// The facts that hold when the condition is false.
    pub when_false: Vec<SanitizerFact>,
}

impl ConditionFacts {
    fn true_only(binding: Binding, sanitizer: Sanitizer) -> Self {
        Self {
            when_true: vec![SanitizerFact::new(binding, sanitizer)],
            when_false: Vec::new(),
        }
    }

    fn false_only(binding: Binding, sanitizer: Sanitizer) -> Self {
        Self {
            when_true: Vec::new(),
            when_false: vec![SanitizerFact::new(binding, sanitizer)],
        }
    }

    fn merge_true(mut self, other: Self) -> Self {
        self.when_true.extend(other.when_true);
        self
    }

    fn merge_false(mut self, other: Self) -> Self {
        self.when_false.extend(other.when_false);
        self
    }

    fn invert(self) -> Self {
        Self {
            when_true: self.when_false,
            when_false: self.when_true,
        }
    }
}

/// Read the sanitizer facts a condition implies.
#[must_use]
pub fn facts(expression: &Expression, player: Option<&Binding>) -> ConditionFacts {
    match expression {
        Expression::Parentheses { expression, .. } => facts(expression, player),
        Expression::UnaryOperator {
            unop: UnOp::Not(_),
            expression,
        } => facts(expression, player).invert(),
        Expression::BinaryOperator { lhs, binop, rhs } => {
            let mut facts = binary_facts(lhs, binop, rhs, player);

            // `x < A or x > B` on the false branch means `A <= x <= B`: both infinities
            // are excluded. A single bound is not enough, because `x < B` still admits
            // `-inf` and `x > A` still admits `+inf`.
            if matches!(binop, BinOp::Or(_)) {
                for binding in bounded_on_both_sides(expression) {
                    if !facts
                        .when_false
                        .iter()
                        .any(|fact| fact.binding == binding && fact.sanitizer == Sanitizer::Finite)
                    {
                        facts
                            .when_false
                            .push(SanitizerFact::new(binding, Sanitizer::Finite));
                    }
                }
            }

            facts
        }
        Expression::FunctionCall(call) => {
            let mut base = call_facts(call);
            if let Some(extra) = guards::call_or_lookup_facts(expression, player) {
                base = guards::combine(base, extra);
            }
            base
        }
        Expression::Var(_) => guards::call_or_lookup_facts(expression, player).unwrap_or_default(),
        _ => ConditionFacts::default(),
    }
}

fn binary_facts(
    lhs: &Expression,
    binop: &BinOp,
    rhs: &Expression,
    player: Option<&Binding>,
) -> ConditionFacts {
    match binop {
        BinOp::TwoEqual(_) => {
            let mut base = equal_facts(lhs, rhs, player);
            if let Some(extra) = guards::integer_check(lhs, rhs) {
                base = guards::combine(base, extra);
            }
            if let Some(extra) = guards::auth_binary_facts(lhs, binop, rhs, player) {
                base = guards::combine(base, extra);
            }
            base
        }
        BinOp::TildeEqual(_) => {
            let mut base = equal_facts(lhs, rhs, player);
            if let Some(extra) = guards::integer_check(lhs, rhs) {
                base = guards::combine(base, extra);
            }
            if let Some(extra) = guards::auth_binary_facts(lhs, binop, rhs, player) {
                base = guards::combine(base, extra);
            }
            base.invert()
        }
        BinOp::LessThan(_) | BinOp::LessThanEqual(_) => {
            let mut base = length_bound(lhs)
                .or_else(|| magnitude_bound(lhs))
                .unwrap_or_default();
            if let Some(extra) = guards::positive_bound(lhs, binop, rhs) {
                base = guards::combine(base, extra);
            }
            if let Some(extra) = guards::auth_binary_facts(lhs, binop, rhs, player) {
                base = guards::combine(base, extra);
            }
            base
        }
        BinOp::GreaterThan(_) | BinOp::GreaterThanEqual(_) => {
            let mut base = length_bound_false(lhs).unwrap_or_default();
            if let Some(extra) = guards::positive_bound(lhs, binop, rhs) {
                base = guards::combine(base, extra);
            }
            if let Some(extra) = guards::auth_binary_facts(lhs, binop, rhs, player) {
                base = guards::combine(base, extra);
            }
            base
        }
        BinOp::And(_) => facts(lhs, player).merge_true(facts(rhs, player)),
        BinOp::Or(_) => facts(lhs, player).merge_false(facts(rhs, player)),
        _ => ConditionFacts::default(),
    }
}

fn equal_facts(lhs: &Expression, rhs: &Expression, player: Option<&Binding>) -> ConditionFacts {
    if let (Some(object), Some(other)) = (owner_of(lhs), binding_of(rhs))
        && is_player(&other, player)
    {
        return ConditionFacts::true_only(object, Sanitizer::Owner);
    }
    if let (Some(object), Some(other)) = (owner_of(rhs), binding_of(lhs))
        && is_player(&other, player)
    {
        return ConditionFacts::true_only(object, Sanitizer::Owner);
    }

    if let (Some(binding), Some(name)) = (typeof_argument(lhs), string_literal(rhs)) {
        return match name.as_str() {
            "number" => ConditionFacts::true_only(binding, Sanitizer::TypeNumber),
            "string" => ConditionFacts::true_only(binding, Sanitizer::TypeString),
            "Instance" => ConditionFacts::true_only(binding, Sanitizer::TypeInstance),
            "table" => ConditionFacts::true_only(binding, Sanitizer::TypeTable),
            _ => ConditionFacts::default(),
        };
    }

    if let (Some(binding), Some(other)) = (binding_of(lhs), binding_of(rhs))
        && binding == other
    {
        return ConditionFacts::true_only(binding, Sanitizer::NotNan);
    }

    if let (Some(binding), Some(_)) = (parent_binding(lhs), binding_of(rhs)) {
        return ConditionFacts::true_only(binding, Sanitizer::IsDescendantOf);
    }

    if let (Some(binding), true) = (abs_argument(lhs), is_math_huge(rhs)) {
        return ConditionFacts::false_only(binding, Sanitizer::Finite);
    }

    if let (Some(binding), true) = (utf8_len_argument(lhs), is_nil(rhs)) {
        return ConditionFacts::false_only(binding, Sanitizer::Utf8);
    }

    ConditionFacts::default()
}

fn parent_binding(expression: &Expression) -> Option<Binding> {
    let binding = binding_of(expression)?;
    if binding.as_str().ends_with(".Parent") {
        binding.parent()
    } else {
        None
    }
}

fn length_bound(expression: &Expression) -> Option<ConditionFacts> {
    let binding = hash_binding(expression)?;
    Some(ConditionFacts::true_only(binding, Sanitizer::BoundedLength))
}

fn length_bound_false(expression: &Expression) -> Option<ConditionFacts> {
    let binding = hash_binding(expression)?;
    Some(ConditionFacts::false_only(
        binding,
        Sanitizer::BoundedLength,
    ))
}

fn hash_binding(expression: &Expression) -> Option<Binding> {
    let Expression::UnaryOperator { unop, expression } = expression else {
        return None;
    };
    if !matches!(unop, UnOp::Hash(_)) {
        return None;
    }
    binding_of(expression)
}

fn magnitude_bound(expression: &Expression) -> Option<ConditionFacts> {
    let binding = abs_argument(expression)?;
    Some(ConditionFacts {
        when_true: vec![
            SanitizerFact::new(binding.clone(), Sanitizer::Finite),
            SanitizerFact::new(binding, Sanitizer::Distance),
        ],
        when_false: Vec::new(),
    })
}

fn call_facts(call: &plut_syntax::full_moon::ast::FunctionCall) -> ConditionFacts {
    if let Some(binding) = method_argument(call, "IsA")
        && isa_names_a_class(call)
    {
        return ConditionFacts::true_only(binding, Sanitizer::IsA);
    }
    if let Some(binding) = method_argument(call, "IsDescendantOf") {
        return ConditionFacts::true_only(binding, Sanitizer::IsDescendantOf);
    }
    ConditionFacts::default()
}

/// The binding inside `typeof(x)`.
fn typeof_argument(expression: &Expression) -> Option<Binding> {
    call_argument(expression, &["typeof"])
}

/// The binding inside `math.abs(x)`.
fn abs_argument(expression: &Expression) -> Option<Binding> {
    call_argument(expression, &["math", "abs"])
}

/// The binding inside `utf8.len(x)`.
fn utf8_len_argument(expression: &Expression) -> Option<Binding> {
    call_argument(expression, &["utf8", "len"])
}

fn call_argument(expression: &Expression, path: &[&str]) -> Option<Binding> {
    let Expression::FunctionCall(call) = expression else {
        return None;
    };
    if call_path(call)
        != path
            .iter()
            .map(|part| (*part).to_owned())
            .collect::<Vec<_>>()
    {
        return None;
    }
    binding_of(first_argument(call)?)
}

/// Whether `x:IsA(...)` names a specific class rather than the trivial `Instance`.
fn isa_names_a_class(call: &plut_syntax::full_moon::ast::FunctionCall) -> bool {
    first_argument(call)
        .and_then(string_literal)
        .is_some_and(|name| !name.is_empty() && name != "Instance")
}

fn method_argument(
    call: &plut_syntax::full_moon::ast::FunctionCall,
    method: &str,
) -> Option<Binding> {
    let mut binding = match call.prefix() {
        Prefix::Name(token) => Some(Binding::new(token.token().to_string())),
        Prefix::Expression(expression) => binding_of(expression),
        _ => None,
    }?;

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => {
                binding = binding.field(name.token().to_string().as_str());
            }
            Suffix::Call(Call::MethodCall(call)) if call.name().token().to_string() == method => {
                return Some(binding);
            }
            _ => return None,
        }
    }
    None
}

/// The dotted path of a call, such as `fs.read`.
pub fn call_path(call: &plut_syntax::full_moon::ast::FunctionCall) -> Vec<String> {
    let mut path = match call.prefix() {
        Prefix::Name(token) => vec![token.token().to_string()],
        _ => return Vec::new(),
    };

    for suffix in call.suffixes() {
        match suffix {
            Suffix::Index(Index::Dot { name, .. }) => path.push(name.token().to_string()),
            _ => break,
        }
    }
    path
}

pub(crate) fn first_argument(
    call: &plut_syntax::full_moon::ast::FunctionCall,
) -> Option<&Expression> {
    let call = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(args)) => Some(args.as_ref()),
        Suffix::Call(Call::MethodCall(call)) => Some(call.args()),
        _ => None,
    })?;

    match call {
        FunctionArgs::Parentheses { arguments, .. } => arguments.iter().next(),
        _ => None,
    }
}

/// A binding for a variable or a dotted path.
#[must_use]
pub fn binding_of(expression: &Expression) -> Option<Binding> {
    match expression {
        Expression::Parentheses { expression, .. } => binding_of(expression),
        Expression::Var(variable) => binding_of_var(variable),
        _ => None,
    }
}

/// A binding for a variable or a dotted path.
#[must_use]
pub fn binding_of_var(variable: &Var) -> Option<Binding> {
    match variable {
        Var::Name(token) => Some(Binding::new(token.token().to_string())),
        Var::Expression(variable) => {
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
                        let field = string_literal(expression)?;
                        binding = binding.field(&field);
                    }
                    _ => return None,
                }
            }
            Some(binding)
        }
        _ => None,
    }
}

fn string_literal(expression: &Expression) -> Option<String> {
    let Expression::String(token) = expression else {
        return None;
    };
    match token.token().token_type() {
        plut_syntax::full_moon::tokenizer::TokenType::StringLiteral { literal, .. } => {
            Some(literal.to_string())
        }
        _ => None,
    }
}

fn is_nil(expression: &Expression) -> bool {
    let Expression::Symbol(token) = expression else {
        return false;
    };
    matches!(
        token.token().token_type(),
        plut_syntax::full_moon::tokenizer::TokenType::Symbol {
            symbol: plut_syntax::full_moon::tokenizer::Symbol::Nil
        }
    )
}

fn is_math_huge(expression: &Expression) -> bool {
    binding_of(expression)
        .is_some_and(|binding| binding.as_str() == "math.huge" || binding.as_str() == "-math.huge")
}

#[cfg(test)]
mod tests;
