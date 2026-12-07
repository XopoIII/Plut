use std::collections::BTreeSet;

use plut_core::Finding;
use plut_syntax::full_moon::ast::{
    Assignment, Block, Expression, Field, FunctionBody, FunctionCall, LocalAssignment, Parameter,
    Stmt,
};
use plut_syntax::full_moon::node::Node as FullMoonNode;
use plut_syntax::full_moon::visitors::{Visit, Visitor};
use plut_taint::{Binding, Cfg, Node as CfgNode, State, TaintValue, condition};

use super::resolver::{Resolver, arguments};
use super::taint::{expression_tainted, has, is_source};
use super::{SOURCE_TAGS, ScriptKind, Semantics, push};
use crate::{FileCtx, RuleMeta};

pub(super) fn initial_state(semantics: &Semantics) -> State {
    let mut state = State::default();
    for path in &semantics.source_vars {
        state.seed(
            &Binding::new(path.as_str()),
            TaintValue::tainted(SOURCE_TAGS),
        );
    }
    state
}

pub(super) fn seed_parameter(state: &mut State, body: &FunctionBody) {
    if let Some(Parameter::Name(token)) = body.parameters().iter().next() {
        state.assign(
            &Binding::new(token.token().to_string()),
            TaintValue::tainted(SOURCE_TAGS),
        );
    }
}

/// The immutable context shared by the script checks.
#[derive(Clone, Copy)]
pub(super) struct ScriptCtx<'a> {
    pub(super) ctx: &'a FileCtx<'a>,
    pub(super) meta: &'static RuleMeta,
    pub(super) kind: ScriptKind,
    pub(super) semantics: &'a Semantics,
    pub(super) resolver: &'a Resolver,
}

impl<'a> ScriptCtx<'a> {
    pub(super) fn new(
        ctx: &'a FileCtx<'a>,
        meta: &'static RuleMeta,
        kind: ScriptKind,
        semantics: &'a Semantics,
        resolver: &'a Resolver,
    ) -> Self {
        Self {
            ctx,
            meta,
            kind,
            semantics,
            resolver,
        }
    }
}

pub(super) fn analyze(
    script: &ScriptCtx<'_>,
    block: &Block,
    initial: State,
    sources: &BTreeSet<String>,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    let cfg = Cfg::build(block);
    let states = cfg.analyze(initial);

    for (id, state) in states.iter().enumerate() {
        let Some(state) = state else {
            continue;
        };
        let mut state = state.clone();
        for name in sources {
            state.seed(
                &Binding::new(name.as_str()),
                TaintValue::tainted(SOURCE_TAGS),
            );
        }
        let state = &state;
        let stmt = match cfg.node(id) {
            CfgNode::Stmt(stmt) => *stmt,
            _ => continue,
        };

        match stmt {
            Stmt::FunctionCall(call) => {
                check_call(script, call, state, out, seen);
            }
            Stmt::LocalAssignment(assignment) => {
                for expression in assignment.expressions() {
                    check_expression(script, expression, state, out, seen);
                }
            }
            Stmt::Assignment(assignment) => {
                for expression in assignment.expressions() {
                    check_expression(script, expression, state, out, seen);
                }
            }
            Stmt::CompoundAssignment(assignment) => {
                check_expression(script, assignment.rhs(), state, out, seen);
            }
            _ => {}
        }
    }
}

fn check_expression(
    script: &ScriptCtx<'_>,
    expression: &Expression,
    state: &State,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    match expression {
        Expression::FunctionCall(call) => {
            check_call(script, call, state, out, seen);
        }
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. }
        | Expression::UnaryOperator { expression, .. } => {
            check_expression(script, expression, state, out, seen);
        }
        Expression::BinaryOperator { lhs, rhs, .. } => {
            check_expression(script, lhs, state, out, seen);
            check_expression(script, rhs, state, out, seen);
        }
        Expression::TableConstructor(table) => {
            for field in table.fields() {
                let value = match field {
                    Field::NameKey { value, .. } | Field::ExpressionKey { value, .. } => {
                        Some(value.as_ref())
                    }
                    Field::NoKey(value) => Some(value),
                    _ => None,
                };
                if let Some(value) = value {
                    check_expression(script, value, state, out, seen);
                }
            }
        }
        _ => {}
    }
}

fn check_call(
    script: &ScriptCtx<'_>,
    call: &FunctionCall,
    state: &State,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    let ScriptCtx {
        ctx,
        meta,
        kind,
        semantics,
        resolver,
    } = *script;
    let path = resolver.call_path(call);
    let arguments = arguments(call);
    let tainted = |index: usize| {
        arguments
            .get(index)
            .is_some_and(|argument| expression_tainted(argument, state, resolver, semantics))
    };

    let (matches, message) = match kind {
        ScriptKind::CommandInjection if has(&semantics.command_sinks, &path) => (
            arguments
                .iter()
                .any(|argument| expression_tainted(argument, state, resolver, semantics)),
            "a client-controlled value reaches process execution",
        ),
        ScriptKind::PathTraversal
            if has(&semantics.path_first_sinks, &path) || has(&semantics.path_any_sinks, &path) =>
        {
            let first = has(&semantics.path_first_sinks, &path) && tainted(0);
            let any = has(&semantics.path_any_sinks, &path) && (tainted(0) || tainted(1));
            (
                first || any,
                "a client-controlled value is used as a filesystem path",
            )
        }
        ScriptKind::Ssrf if has(&semantics.url_sinks, &path) => (
            tainted(0),
            "a client-controlled value is used as a network URL",
        ),
        _ => (false, ""),
    };

    if !matches {
        return;
    }

    let start = call
        .start_position()
        .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes);
    let end = call
        .end_position()
        .map_or(start, plut_syntax::full_moon::tokenizer::Position::bytes);
    push(ctx, meta, start, end, message, out, seen);
}

pub(super) fn static_check(
    ctx: &FileCtx<'_>,
    meta: &'static RuleMeta,
    kind: ScriptKind,
    semantics: &Semantics,
    resolver: &Resolver,
    out: &mut Vec<Finding>,
    seen: &mut BTreeSet<(usize, usize)>,
) {
    let mut visitor = StaticCheck {
        ctx,
        meta,
        kind,
        semantics,
        resolver,
        out,
        seen,
    };
    visitor.visit_ast(&ctx.parsed.ast);
}

struct StaticCheck<'a> {
    ctx: &'a FileCtx<'a>,
    meta: &'static RuleMeta,
    kind: ScriptKind,
    semantics: &'a Semantics,
    resolver: &'a Resolver,
    out: &'a mut Vec<Finding>,
    seen: &'a mut BTreeSet<(usize, usize)>,
}

impl Visitor for StaticCheck<'_> {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        let path = self.resolver.call_path(call);
        let arguments = arguments(call);
        let text = arguments
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");

        let matches = match self.kind {
            ScriptKind::Plaintext => {
                has(&self.semantics.url_sinks, &path) && text.contains("http://")
            }
            ScriptKind::SecretLogging => {
                has(&self.semantics.log_sinks, &path)
                    && text.to_ascii_lowercase().contains("secret")
            }
            _ => false,
        };

        if matches {
            let start = call
                .start_position()
                .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes);
            let end = call
                .end_position()
                .map_or(start, plut_syntax::full_moon::tokenizer::Position::bytes);
            push(
                self.ctx,
                self.meta,
                start,
                end,
                if matches!(self.kind, ScriptKind::Plaintext) {
                    "a network request uses plaintext HTTP"
                } else {
                    "a secret-shaped value is written to the console"
                },
                self.out,
                self.seen,
            );
        }
    }
}

pub(super) fn seed_sources(
    block: &Block,
    names: &mut BTreeSet<String>,
    resolver: &Resolver,
    semantics: &Semantics,
) {
    let mut seeder = Seeder {
        names,
        resolver,
        semantics,
        depth: 0,
    };
    block.visit(&mut seeder);
}

struct Seeder<'a> {
    names: &'a mut BTreeSet<String>,
    resolver: &'a Resolver,
    semantics: &'a Semantics,
    depth: usize,
}

impl Seeder<'_> {
    fn assign(&mut self, name: &str, expression: &Expression) {
        if is_source(expression, self.resolver, self.semantics) {
            self.names.insert(name.to_owned());
        }
    }
}

impl Visitor for Seeder<'_> {
    fn visit_function_body(&mut self, _body: &FunctionBody) {
        self.depth += 1;
    }

    fn visit_function_body_end(&mut self, _body: &FunctionBody) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        if self.depth != 0 {
            return;
        }
        for (index, name) in assignment.names().iter().enumerate() {
            if let Some(expression) = assignment.expressions().iter().nth(index) {
                self.assign(&name.token().to_string(), expression);
            }
        }
    }

    fn visit_assignment(&mut self, assignment: &Assignment) {
        if self.depth != 0 {
            return;
        }
        for (index, variable) in assignment.variables().iter().enumerate() {
            if let Some(expression) = assignment.expressions().iter().nth(index)
                && let Some(binding) = condition::binding_of_var(variable)
            {
                self.assign(binding.as_str(), expression);
            }
        }
    }
}

pub(super) struct Bodies<'a> {
    pub(super) functions: Vec<FunctionBody>,
    serve: BTreeSet<usize>,
    resolver: &'a Resolver,
    semantics: &'a Semantics,
}

impl<'a> Bodies<'a> {
    pub(super) fn new(resolver: &'a Resolver, semantics: &'a Semantics) -> Self {
        Self {
            functions: Vec::new(),
            serve: BTreeSet::new(),
            resolver,
            semantics,
        }
    }

    pub(super) fn serves(&self, body: &FunctionBody) -> bool {
        self.serve.contains(
            &body
                .start_position()
                .map_or(0, plut_syntax::full_moon::tokenizer::Position::bytes),
        )
    }
}

impl Visitor for Bodies<'_> {
    fn visit_function_body(&mut self, body: &FunctionBody) {
        self.functions.push(body.clone());
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        let path = self.resolver.call_path(call);
        if !has(&self.semantics.serve_calls, &path) {
            return;
        }
        let Some(function) =
            arguments(call)
                .into_iter()
                .rev()
                .find_map(|argument| match argument {
                    Expression::Function(function) => Some(function.body()),
                    _ => None,
                })
        else {
            return;
        };
        if let Some(position) = function.start_position() {
            self.serve.insert(position.bytes());
        }
    }
}
