//! Build a per-function control-flow graph from the `full_moon` AST.
//!
//! The graph is built backwards: every statement is connected to its successor.
//! Branches create a condition node and two edges with the facts from
//! [`crate::condition`]. Loop bodies point back to their header, and `break` /
//! `continue` use the targets in [`LoopCtx`].
//!
//! The builder adds a `ClearVars` node at the end of every block. Locals do not
//! escape their block in Luau, and keeping them alive after the block is a
//! classic false positive.

use plut_syntax::full_moon::ast::{Block, ElseIf, Expression, LastStmt, Stmt};

use crate::condition;
use crate::graph::{FlowGraph, NodeId};
use crate::model::CallModel;
use crate::sanitizer::SanitizerFact;
use crate::solver::solve;
use crate::state::{Binding, State};

mod assert;

use assert::assert_condition;

/// One node in the function graph.
#[derive(Debug, Clone, PartialEq)]
pub enum Node<'a> {
    /// Function entry.
    Entry,
    /// Function exit.
    Exit,
    /// A regular statement.
    Stmt(&'a Stmt),
    /// A final statement: `return`, `break` or `continue`.
    Last(&'a LastStmt),
    /// A branch or loop condition. The condition itself has no transfer effect;
    /// the edge facts carry the sanitizer.
    Condition(&'a Expression),
    /// Clear the listed locals at the end of their block.
    ClearVars(Vec<String>),
}

/// Where `break` and `continue` go in the current loop.
#[derive(Debug, Clone, Copy, Default)]
struct LoopCtx {
    break_to: Option<NodeId>,
    continue_to: Option<NodeId>,
}

/// A function-level control-flow graph.
#[derive(Debug)]
pub struct Cfg<'a> {
    graph: FlowGraph,
    nodes: Vec<Node<'a>>,
    entry: NodeId,
    exit: NodeId,
    /// The handler's player parameter, used to resolve `Owner == player` facts.
    player: Option<Binding>,
}

impl<'a> Cfg<'a> {
    /// Build a graph for one function body.
    #[must_use]
    pub fn build(block: &'a Block) -> Self {
        Self::build_with_player(block, None)
    }

    /// Build a graph and resolve ownership comparisons against the handler's player.
    #[must_use]
    pub fn build_with_player(block: &'a Block, player: Option<Binding>) -> Self {
        let mut builder = Builder {
            graph: FlowGraph::new(2),
            nodes: vec![Node::Entry, Node::Exit],
            entry: 0,
            exit: 1,
            player: player.clone(),
        };

        let body = builder.block(block, builder.exit, LoopCtx::default());
        builder.graph.add_plain_edge(builder.entry, body);

        Self {
            graph: builder.graph,
            nodes: builder.nodes,
            entry: builder.entry,
            exit: builder.exit,
            player,
        }
    }

    /// The entry node.
    #[must_use]
    pub const fn entry(&self) -> NodeId {
        self.entry
    }

    /// The exit node.
    #[must_use]
    pub const fn exit(&self) -> NodeId {
        self.exit
    }

    /// The underlying graph.
    #[must_use]
    pub const fn graph(&self) -> &FlowGraph {
        &self.graph
    }

    /// One node by id.
    #[must_use]
    pub fn node(&self, id: NodeId) -> &Node<'a> {
        &self.nodes[id]
    }

    /// Run the transfer function over the graph.
    #[must_use]
    pub fn analyze(&self, initial: State) -> Vec<Option<State>> {
        self.analyze_with(initial, &CallModel::EMPTY)
    }

    /// Run the transfer function with the project call model.
    #[must_use]
    pub fn analyze_with(&self, initial: State, model: &CallModel) -> Vec<Option<State>> {
        solve(&self.graph, self.entry, initial, |node, state| {
            self.transfer(node, state, model);
        })
    }

    /// Apply the transfer function for one node.
    fn transfer(&self, id: NodeId, state: &mut State, model: &CallModel) {
        match self.node(id) {
            Node::Stmt(statement) => {
                crate::transfer::statement_with(statement, state, model);
                // `assert(condition)` throws when the condition is false, so every path
                // that continues passed it. That is a sanitizer on the continuing path.
                if let Stmt::FunctionCall(call) = statement
                    && let Some(condition) = assert_condition(call)
                {
                    let facts = condition::facts(condition, self.player.as_ref());
                    for fact in &facts.when_true {
                        state.apply_fact(&fact.binding, fact.sanitizer);
                    }
                }
            }
            Node::Last(statement) => crate::transfer::last_with(statement, state, model),
            Node::ClearVars(names) => {
                for name in names {
                    state.clear(&Binding::new(name.clone()));
                }
            }
            Node::Entry | Node::Exit | Node::Condition(_) => {}
        }
    }
}

struct Builder<'a> {
    graph: FlowGraph,
    nodes: Vec<Node<'a>>,
    entry: NodeId,
    exit: NodeId,
    /// The handler's player parameter, used to resolve `Owner == player` facts.
    player: Option<Binding>,
}

impl<'a> Builder<'a> {
    fn add(&mut self, node: Node<'a>) -> NodeId {
        let id = self.graph.push_node();
        self.nodes.push(node);
        id
    }

    fn block(&mut self, block: &'a Block, next: NodeId, ctx: LoopCtx) -> NodeId {
        let names = locals(block);
        let clear = if names.is_empty() {
            next
        } else {
            let clear = self.add(Node::ClearVars(names));
            self.graph.add_plain_edge(clear, next);
            clear
        };

        let mut current = clear;
        if let Some(last) = block.last_stmt() {
            current = self.last(last, current, ctx);
        }
        let statements: Vec<&Stmt> = block.stmts().collect();
        for statement in statements.into_iter().rev() {
            current = self.statement(statement, current, ctx);
        }
        current
    }

    fn statement(&mut self, statement: &'a Stmt, next: NodeId, ctx: LoopCtx) -> NodeId {
        match statement {
            Stmt::Do(statement) => self.block(statement.block(), next, ctx),
            Stmt::If(statement) => self.branch(statement, next, ctx),
            Stmt::While(statement) => self.while_loop(statement, next, ctx),
            Stmt::Repeat(statement) => self.repeat_loop(statement, next, ctx),
            Stmt::NumericFor(statement) => self.numeric_for(statement, next, ctx),
            Stmt::GenericFor(statement) => self.generic_for(statement, next, ctx),
            _ => {
                let node = self.add(Node::Stmt(statement));
                self.graph.add_plain_edge(node, next);
                node
            }
        }
    }

    fn branch(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::If,
        next: NodeId,
        ctx: LoopCtx,
    ) -> NodeId {
        let else_entry = statement
            .else_block()
            .map_or(next, |block| self.block(block, next, ctx));

        let mut fallback = else_entry;
        if let Some(branches) = statement.else_if() {
            for branch in branches.iter().rev() {
                fallback = self.else_if(branch, next, fallback, ctx);
            }
        }

        let then_entry = self.block(statement.block(), next, ctx);
        let facts = condition::facts(statement.condition(), self.player.as_ref());
        let condition = self.add(Node::Condition(statement.condition()));
        add_edges(&mut self.graph, condition, then_entry, fallback, &facts);
        condition
    }

    fn else_if(
        &mut self,
        branch: &'a ElseIf,
        next: NodeId,
        fallback: NodeId,
        ctx: LoopCtx,
    ) -> NodeId {
        let then_entry = self.block(branch.block(), next, ctx);
        let facts = condition::facts(branch.condition(), self.player.as_ref());
        let condition = self.add(Node::Condition(branch.condition()));
        add_edges(&mut self.graph, condition, then_entry, fallback, &facts);
        condition
    }

    fn while_loop(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::While,
        next: NodeId,
        _ctx: LoopCtx,
    ) -> NodeId {
        let facts = condition::facts(statement.condition(), self.player.as_ref());
        let header = self.add(Node::Condition(statement.condition()));
        let inner = LoopCtx {
            break_to: Some(next),
            continue_to: Some(header),
        };
        let body = self.block(statement.block(), header, inner);
        add_edges(&mut self.graph, header, body, next, &facts);
        header
    }

    fn repeat_loop(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::Repeat,
        next: NodeId,
        _ctx: LoopCtx,
    ) -> NodeId {
        let facts = condition::facts(statement.until(), self.player.as_ref());
        let condition = self.add(Node::Condition(statement.until()));
        let inner = LoopCtx {
            break_to: Some(next),
            continue_to: Some(condition),
        };
        let body = self.block(statement.block(), condition, inner);
        // `until` true leaves the loop; false repeats the body.
        self.graph
            .add_edge(condition, next, facts.when_true.clone());
        self.graph.add_edge(condition, body, facts.when_false);
        body
    }

    fn numeric_for(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::NumericFor,
        next: NodeId,
        _ctx: LoopCtx,
    ) -> NodeId {
        let name = token_name(statement.index_variable());
        let header = self.add(Node::ClearVars(vec![name]));
        let inner = LoopCtx {
            break_to: Some(next),
            continue_to: Some(header),
        };
        let body = self.block(statement.block(), header, inner);
        // The loop may run zero times, so the statement after it is reachable from the
        // header. The back edge from the body joins the effects of an executed loop.
        self.graph.add_plain_edge(header, next);
        self.graph.add_plain_edge(header, body);
        header
    }

    fn generic_for(
        &mut self,
        statement: &'a plut_syntax::full_moon::ast::GenericFor,
        next: NodeId,
        _ctx: LoopCtx,
    ) -> NodeId {
        let names = statement
            .names()
            .iter()
            .map(token_name)
            .collect::<Vec<String>>();
        let header = self.add(Node::ClearVars(names));
        let inner = LoopCtx {
            break_to: Some(next),
            continue_to: Some(header),
        };
        let body = self.block(statement.block(), header, inner);
        // Same as the numeric loop: zero iterations still reach the next statement.
        self.graph.add_plain_edge(header, next);
        self.graph.add_plain_edge(header, body);
        header
    }

    fn last(&mut self, statement: &'a LastStmt, _next: NodeId, ctx: LoopCtx) -> NodeId {
        let node = self.add(Node::Last(statement));
        let target = match statement {
            LastStmt::Break(_) => ctx.break_to.unwrap_or(self.exit),
            LastStmt::Continue(_) => ctx.continue_to.unwrap_or(self.exit),
            _ => self.exit,
        };
        self.graph.add_plain_edge(node, target);
        node
    }
}

fn add_edges(
    graph: &mut FlowGraph,
    from: NodeId,
    when_true: NodeId,
    when_false: NodeId,
    facts: &condition::ConditionFacts,
) {
    graph.add_edge(from, when_true, facts.when_true.clone());
    graph.add_edge(from, when_false, facts.when_false.clone());
}

fn token_name(token: &plut_syntax::full_moon::tokenizer::TokenReference) -> String {
    token.token().to_string()
}

fn locals(block: &Block) -> Vec<String> {
    let mut names = Vec::new();
    for statement in block.stmts() {
        match statement {
            Stmt::LocalAssignment(statement) => {
                names.extend(statement.names().iter().map(token_name));
            }
            Stmt::LocalFunction(statement) => names.push(token_name(statement.name())),
            Stmt::ConstAssignment(statement) => {
                names.extend(statement.names().iter().map(token_name));
            }
            Stmt::ConstFunction(statement) => names.push(token_name(statement.name())),
            _ => {}
        }
    }
    names
}

/// The facts that make an edge, for tests.
#[must_use]
pub fn edge_facts(facts: &condition::ConditionFacts, when_true: bool) -> &[SanitizerFact] {
    if when_true {
        &facts.when_true
    } else {
        &facts.when_false
    }
}

#[cfg(test)]
mod tests;
