//! Project call models: sources, propagators and configured handlers.

#![expect(clippy::expect_used, reason = "integration fixtures fail loudly")]

use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::Stmt;
use plut_taint::{Binding, CallModel, Cfg, State, Tags, TaintValue, handlers_with, transfer};

fn statements(source: &str) -> Vec<Stmt> {
    ParsedFile::parse(source)
        .expect("fixture parses")
        .ast
        .nodes()
        .stmts()
        .cloned()
        .collect()
}

fn value_of(state: &State, name: &str) -> TaintValue {
    state.get(&Binding::from(name))
}

fn state_with_amount() -> State {
    let mut state = State::default();
    state.assign(&Binding::from("amount"), TaintValue::tainted(Tags::NUMBER));
    state
}

#[test]
fn configured_source_call_returns_taint() {
    let model = CallModel::empty().with_source("ReadInput");
    let mut state = State::default();
    for statement in statements("v = ReadInput()") {
        transfer::statement_with(&statement, &mut state, &model);
    }
    assert!(value_of(&state, "v").is_tainted());
}

#[test]
fn configured_source_is_ignored_without_the_model() {
    let mut state = State::default();
    for statement in statements("v = ReadInput()") {
        transfer::statement(&statement, &mut state);
    }
    assert!(!value_of(&state, "v").is_tainted());
}

#[test]
fn configured_argument_propagator_taints_the_container() {
    let model = CallModel::empty().with_argument_propagator("table.insert", 1);
    let mut state = state_with_amount();
    for statement in statements("table.insert(bucket, amount)") {
        transfer::statement_with(&statement, &mut state, &model);
    }
    assert!(value_of(&state, "bucket").is_tainted());
}

#[test]
fn configured_receiver_propagator_taints_the_receiver() {
    let model = CallModel::empty().with_receiver_propagator("set");
    let mut state = state_with_amount();
    for statement in statements("box:set(amount)") {
        transfer::statement_with(&statement, &mut state, &model);
    }
    assert!(value_of(&state, "box").is_tainted());
}

#[test]
fn configured_result_propagator_preserves_the_taint_tags() {
    let model = CallModel::empty().with_result_propagator("copy");
    let parsed = ParsedFile::parse("local x = copy(amount)").expect("parses");
    let mut state = state_with_amount();
    let stmt = parsed.ast.nodes().stmts().next().expect("stmt");
    transfer::statement_with(stmt, &mut state, &model);
    let value = value_of(&state, "x");
    assert!(value.is_tainted());
    assert!(value.tags.contains(Tags::NUMBER));
}

#[test]
fn configured_sanitizer_call_returns_clean() {
    libtest_sanitizer();
}

fn libtest_sanitizer() {
    let model = CallModel::empty().with_sanitizer("clean");
    let parsed = ParsedFile::parse("local x = clean(amount)").expect("parses");
    let mut state = state_with_amount();
    let stmt = parsed.ast.nodes().stmts().next().expect("stmt");
    transfer::statement_with(stmt, &mut state, &model);
    assert!(!value_of(&state, "x").is_tainted());
}

#[test]
fn configured_handler_call_seeds_client_parameters() {
    let model = CallModel::empty().with_handler("MyNet.Register");
    let parsed = ParsedFile::parse(
        "MyNet.Register(\"buy\", function(player, amount)\n\
         end)",
    )
    .expect("parses");
    let found = handlers_with(&parsed.ast, &model);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].params, ["amount"]);
}

#[test]
fn configured_handler_is_ignored_without_the_model() {
    let parsed = ParsedFile::parse(
        "MyNet.Register(\"buy\", function(player, amount)\n\
         end)",
    )
    .expect("parses");
    assert!(plut_taint::handlers(&parsed.ast).is_empty());
}

#[test]
fn configured_handler_reaches_a_sink_state_through_the_cfg() {
    let model = CallModel::empty().with_handler("MyNet.Register");
    let parsed = ParsedFile::parse(
        "MyNet.Register(\"buy\", function(player, amount)\n\
         \tlocal doubled = amount + 1\n\
         end)",
    )
    .expect("parses");
    let handler = handlers_with(&parsed.ast, &model).remove(0);
    let cfg = Cfg::build(handler.body.block());
    let states = cfg.analyze_with(handler.initial_state(), &model);
    assert!(
        states
            .iter()
            .flatten()
            .any(|state| value_of(state, "doubled").is_tainted())
    );
}

#[test]
fn a_trailing_expression_call_does_not_take_arbitrary_arguments() {
    // The last argument is the callback; a later value is not read as a handler.
    let model = CallModel::empty().with_handler("MyNet.Register");
    let parsed =
        ParsedFile::parse("MyNet.Register(function(player, amount) end, 10)").expect("parses");
    assert!(handlers_with(&parsed.ast, &model).is_empty());
}
