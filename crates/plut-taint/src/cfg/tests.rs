use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::Stmt;

use super::{Cfg, Node};
use crate::sanitizer::Sanitizer;
use crate::state::{Binding, State};

fn function(source: &str) -> ParsedFile {
    ParsedFile::parse(source).expect("fixture must parse")
}

fn body(parsed: &ParsedFile) -> &plut_syntax::full_moon::ast::Block {
    let statement = parsed.ast.nodes().stmts().next().expect("one statement");
    let Stmt::LocalFunction(function) = statement else {
        panic!("expected a local function");
    };
    function.body().block()
}

#[test]
fn a_straight_line_has_an_entry_and_an_exit() {
    let parsed = function("local function f()\n local x = 1\n x = 2\nend");
    let cfg = Cfg::build(body(&parsed));
    assert_eq!(cfg.node(cfg.entry()), &Node::Entry);
    assert_eq!(cfg.node(cfg.exit()), &Node::Exit);
}

#[test]
fn a_guard_clause_puts_the_fact_on_the_false_edge() {
    let parsed =
        function("local function f()\n if amount ~= amount then return end\n print(amount)\nend");
    let cfg = Cfg::build(body(&parsed));
    let states = cfg.analyze(State::default());
    let print = cfg
        .graph()
        .edges(cfg.entry())
        .iter()
        .map(|edge| edge.to)
        .find(|id| *id > 1)
        .expect("body");
    assert!(states[print].is_some());
}

#[test]
fn a_local_does_not_escape_its_branch() {
    let parsed =
        function("local function f(amount)\n if amount then local x = amount end\n print(x)\nend");
    let cfg = Cfg::build(body(&parsed));
    let mut initial = State::default();
    initial.assign(
        &Binding::from("amount"),
        crate::lattice::TaintValue::tainted(crate::tags::Tags::NUMBER),
    );
    let states = cfg.analyze(initial);
    let printed = (0..cfg.graph().node_count())
        .find(|id| matches!(cfg.node(*id), Node::Stmt(Stmt::FunctionCall(_))))
        .expect("print statement");
    let state = states[printed].as_ref().expect("reachable");
    assert!(!state.get(&Binding::from("x")).is_tainted());
}

#[test]
fn a_numeric_for_reaches_the_statement_after_it() {
    let parsed = function(
        "local function f(amount)\n\
         \tlocal value = 0\n\
         \tfor _ = 1, 3 do value = amount end\n\
         \tprint(value)\n\
         end",
    );
    let cfg = Cfg::build(body(&parsed));
    let mut initial = State::default();
    initial.assign(
        &Binding::from("amount"),
        crate::lattice::TaintValue::tainted(crate::tags::Tags::NUMBER),
    );
    let states = cfg.analyze(initial);
    let printed = (0..cfg.graph().node_count())
        .find(|id| matches!(cfg.node(*id), Node::Stmt(Stmt::FunctionCall(_))))
        .expect("print statement");
    let state = states[printed].as_ref().expect("reachable");
    assert!(state.get(&Binding::from("value")).is_tainted());
}

#[test]
fn a_clear_node_lists_the_locals() {
    let parsed = function("local function f()\n local x = 1\nend");
    let cfg = Cfg::build(body(&parsed));
    let found = (0..cfg.graph().node_count())
        .any(|id| matches!(cfg.node(id), Node::ClearVars(names) if names == &["x".to_owned()]));
    assert!(found);
}

#[test]
fn the_condition_has_two_edges() {
    let parsed = function("local function f(amount)\n if amount then print(1) end\nend");
    let cfg = Cfg::build(body(&parsed));
    let condition = (0..cfg.graph().node_count())
        .find(|id| matches!(cfg.node(*id), Node::Condition(_)))
        .expect("condition");
    assert_eq!(cfg.graph().edges(condition).len(), 2);
}

#[test]
fn a_break_target_is_the_loop_exit() {
    let parsed = function("local function f()\n while true do break end\n print(1)\nend");
    let cfg = Cfg::build(body(&parsed));
    let printed = (0..cfg.graph().node_count())
        .find(|id| matches!(cfg.node(*id), Node::Stmt(Stmt::FunctionCall(_))))
        .expect("print statement");
    let broken = (0..cfg.graph().node_count())
        .find(|id| matches!(cfg.node(*id), Node::Last(_)))
        .expect("break statement");
    assert!(
        cfg.graph()
            .edges(broken)
            .iter()
            .any(|edge| edge.to == printed)
    );
}

#[test]
fn a_sanitized_binding_is_visible_after_the_guard() {
    let parsed = function(
        "local function f(amount)\n if typeof(amount) ~= \"number\" then return end\n print(amount)\nend",
    );
    let cfg = Cfg::build(body(&parsed));
    let mut initial = State::default();
    initial.assign(
        &Binding::from("amount"),
        crate::lattice::TaintValue::tainted(crate::tags::Tags::NUMBER),
    );
    let states = cfg.analyze(initial);
    let printed = (0..cfg.graph().node_count())
        .find(|id| matches!(cfg.node(*id), Node::Stmt(Stmt::FunctionCall(_))))
        .expect("print statement");
    let state = states[printed].as_ref().expect("reachable");
    assert!(state.is_sanitized(&Binding::from("amount"), Sanitizer::TypeNumber));
}

#[test]
fn an_assert_applies_its_facts_to_the_continuing_path() {
    let parsed = function(
        "local function f(item, player)\n assert(item.Owner.Value == player)\n print(item)\nend",
    );
    let cfg = Cfg::build_with_player(body(&parsed), Some(Binding::from("player")));
    let states = cfg.analyze(State::default());
    let printed = (0..cfg.graph().node_count())
        .find(|id| {
            matches!(
                cfg.node(*id),
                Node::Stmt(Stmt::FunctionCall(call)) if call.to_string().contains("print")
            )
        })
        .expect("print statement");
    let state = states[printed].as_ref().expect("reachable");
    assert!(state.owner_gate());
    assert!(state.is_sanitized(&Binding::from("item"), Sanitizer::Owner));
}
