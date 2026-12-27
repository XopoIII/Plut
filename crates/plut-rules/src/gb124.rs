//! `GB124`: a client-controlled numeric quantity is used in an economy subtraction or
//! currency multiplication without a positive lower-bound check (`> 0` / `>= 1` / `math.clamp`).
//!
//! A `typeof(qty) == "number"` check alone does not prevent an exploiter from passing
//! `-100000`, turning `coins -= price * qty` into an infinite currency generator.

use plut_core::{Finding, FixSafety, Severity, Span, TextEdit};
use plut_syntax::full_moon::ast::{CompoundOp, Expression, Stmt, Var};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::{Cfg, Handler, Node, Sanitizer, State, Tags, condition, transfer};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const ECONOMY_HINTS: &[&str] = &[
    "coin", "cash", "gold", "gem", "money", "balance", "currency", "credit", "point", "buck",
    "diamond", "token", "ticket", "mana", "energy", "ammo", "stock", "price", "cost",
];

static META: RuleMeta = RuleMeta {
    id: "GB124",
    name: "negative-quantity-economy-exploit",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(20),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client-controlled quantity subtracts from currency/state without a positive bound check",
    default_enabled: true,
};

/// Reports economy subtractions/transfers using a client number without a `> 0` guard.
#[derive(Debug)]
pub struct Gb124;

impl Rule for Gb124 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        for handler in plut_taint::handlers_with(&ctx.parsed.ast, ctx.call_model) {
            let cfg = Cfg::build_with_player(
                handler.body.block(),
                handler.player.clone().map(plut_taint::Binding::new),
            );
            let states = cfg.analyze_with(handler.initial_state(), ctx.call_model);

            for (id, state) in states.iter().enumerate() {
                let Some(state) = state.as_ref() else {
                    continue;
                };
                if let Some(hit) = inspect_node(ctx, cfg.node(id), state, &handler)
                    && !out.iter().any(|known: &Finding| known.span == hit.span)
                {
                    out.push(hit);
                }
            }
        }
        out
    }
}

fn inspect_node(
    ctx: &FileCtx<'_>,
    node: &Node<'_>,
    state: &State,
    handler: &Handler,
) -> Option<Finding> {
    let Node::Stmt(Stmt::CompoundAssignment(assign)) = node else {
        return None;
    };
    if !matches!(assign.compound_operator(), CompoundOp::MinusEqual(_)) {
        return None;
    }

    let lhs_text = assign.lhs().to_string();
    if !looks_like_economy_target(assign.lhs(), &lhs_text) {
        return None;
    }

    let rhs = assign.rhs();
    let taint = transfer::expression(rhs, state);
    if !taint.is_tainted() || !taint.tags.contains(Tags::NUMBER) {
        return None;
    }

    let (tainted_var, has_type_check) = find_unbounded_var(rhs, state)?;
    let is_dot_value = condition::binding_of_var(assign.lhs())
        .is_some_and(|binding| binding.as_str().ends_with(".Value"));
    let is_product = contains_multiplication(rhs);

    // Avoid duplicating `GB101` on raw unvalidated `.Value -= price`: `GB101` already owns
    // direct unguarded `.Value` writes. `GB124` covers the gap `GB101` misses: values that
    // passed `typeof == "number"` without `> 0`, `price * qty` expressions, or non-`.Value`
    // currency tables/profiles.
    if is_dot_value && !has_type_check && !is_product {
        return None;
    }

    let span = span_of(assign)?;

    let mut item = with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!(
                "client-controlled number '{tainted_var}' subtracts from '{}' without a \
                 positive bound (`> 0`)",
                lhs_text.trim()
            ),
            Some(format!(
                "Guard '{tainted_var}' with `if typeof({tainted_var}) ~= \"number\" or \
                 {tainted_var} ~= {tainted_var} or {tainted_var} <= 0 or \
                 math.floor({tainted_var}) ~= {tainted_var} then return end`."
            )),
        ),
        "Passing a negative number such as `-100000` turns `-= price * quantity` into an \
         addition and grants unlimited currency or items.",
        "Require `quantity > 0` (and `math.floor(quantity) == quantity` for discrete items) \
         plus an upper bound before modifying balances.",
    );

    if let Some(edit) = build_guard_edit(ctx, assign, &tainted_var, handler) {
        item.edits.push(edit);
        item.fix_safety = Some(FixSafety::ReviewRequired);
    }

    Some(item)
}

fn looks_like_economy_target(lhs: &Var, text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if ECONOMY_HINTS.iter().any(|hint| lower.contains(hint)) {
        return true;
    }
    condition::binding_of_var(lhs).is_some_and(|binding| {
        let s = binding.as_str();
        s.ends_with(".Value") || s.contains(".Data.")
    })
}

fn contains_multiplication(expr: &Expression) -> bool {
    match expr {
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => contains_multiplication(expression),
        Expression::BinaryOperator { lhs, binop, rhs } => {
            matches!(binop, plut_syntax::full_moon::ast::BinOp::Star(_))
                || contains_multiplication(lhs)
                || contains_multiplication(rhs)
        }
        _ => false,
    }
}

fn find_unbounded_var(expr: &Expression, state: &State) -> Option<(String, bool)> {
    match expr {
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => find_unbounded_var(expression, state),
        Expression::BinaryOperator { lhs, rhs, .. } => {
            find_unbounded_var(lhs, state).or_else(|| find_unbounded_var(rhs, state))
        }
        Expression::Var(_) => {
            let binding = condition::binding_of(expr)?;
            let taint = transfer::expression(expr, state);
            if !taint.is_tainted() {
                return None;
            }
            if state.is_sanitized_any(&binding, Sanitizer::PositiveBound) {
                return None;
            }
            let typed = state.is_sanitized_any(&binding, Sanitizer::TypeNumber);
            Some((binding.as_str().to_owned(), typed))
        }
        _ => None,
    }
}

fn build_guard_edit(
    ctx: &FileCtx<'_>,
    assign: &plut_syntax::full_moon::ast::CompoundAssignment,
    var: &str,
    handler: &Handler,
) -> Option<TextEdit> {
    if !handler.params.iter().any(|param| param == var) {
        return None;
    }
    let start = assign.start_position()?.bytes();
    let source = ctx.parsed.source();
    let line_start = source[..start].rfind('\n').map_or(0, |idx| idx + 1);
    let indent: String = source[line_start..start]
        .chars()
        .take_while(|ch| *ch == ' ' || *ch == '\t')
        .collect();
    Some(TextEdit {
        start: line_start,
        end: line_start,
        replacement: format!(
            "{indent}if typeof({var}) ~= \"number\" or {var} ~= {var} or math.abs({var}) == math.huge or {var} <= 0 then return end\n"
        ),
    })
}

fn span_of(node: &impl NodeTrait) -> Option<Span> {
    Some(Span::new(
        node.start_position()?.bytes(),
        node.end_position()?.bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb124;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Shop.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Shop.server.luau".into(),
            instance_path: "ServerScriptService/Shop".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb124.check(&ctx).len()
    }

    #[test]
    fn fires_when_typeof_only_without_positive_bound() {
        assert_eq!(
            check(
                "BuyRemote.OnServerEvent:Connect(function(player, qty)\n\
                 \tif typeof(qty) ~= \"number\" then return end\n\
                 \tplayer.leaderstats.Coins.Value -= 50 * qty\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_with_positive_bound_or_clamp() {
        assert_eq!(
            check(
                "BuyRemote.OnServerEvent:Connect(function(player, qty)\n\
                 \tif typeof(qty) ~= \"number\" or qty <= 0 then return end\n\
                 \tplayer.leaderstats.Coins.Value -= 50 * qty\n\
                 end)"
            ),
            0
        );
        assert_eq!(
            check(
                "BuyRemote.OnServerEvent:Connect(function(player, qty)\n\
                 \tlocal safeQty = math.clamp(qty, 1, 99)\n\
                 \tplayer.leaderstats.Coins.Value -= 50 * safeQty\n\
                 end)"
            ),
            0
        );
    }
}
