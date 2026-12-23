//! Field-sensitive table writes and reads.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "integration fixtures fail loudly"
)]

use plut_syntax::ParsedFile;
use plut_syntax::full_moon::ast::{Expression, Stmt};
use plut_taint::{Binding, State, Tags, TaintValue, transfer};

fn run(source: &str) -> State {
    let parsed = ParsedFile::parse(source).expect("fixture parses");
    let mut state = State::default();
    state.assign(&Binding::from("amount"), TaintValue::tainted(Tags::NUMBER));
    for statement in parsed.ast.nodes().stmts() {
        transfer::statement(statement, &mut state);
    }
    state
}

fn expression_of(source: &str) -> Expression {
    let parsed = ParsedFile::parse(&format!("local x = {source}")).expect("expression parses");
    let Some(Stmt::LocalAssignment(statement)) = parsed.ast.nodes().stmts().next() else {
        panic!("expected an assignment");
    };
    statement
        .expressions()
        .iter()
        .next()
        .expect("value")
        .clone()
}

#[test]
fn a_table_constructor_keeps_each_literal_field() {
    let state = run("local t = { coins = amount, name = \"safe\" }");
    assert!(transfer::expression(&expression_of("t.coins"), &state).is_tainted());
    assert!(!transfer::expression(&expression_of("t.name"), &state).is_tainted());
}

#[test]
fn a_table_constructor_element_is_visible_through_a_key() {
    let state = run("local t = { coins = amount }\nlocal k = 1");
    assert!(transfer::expression(&expression_of("t[k]"), &state).is_tainted());
}

#[test]
fn a_dynamic_key_write_taints_the_element_and_container() {
    let state = run("local bucket = {}\nbucket[player] = amount");
    assert!(transfer::expression(&expression_of("bucket[player]"), &state).is_tainted());
    assert!(state.get(&Binding::from("bucket")).is_tainted());
}

#[test]
fn a_constant_dynamic_key_write_stays_clean() {
    let state = run("local bucket = {}\nbucket[player] = 10");
    assert!(!transfer::expression(&expression_of("bucket[player]"), &state).is_tainted());
    assert!(!state.get(&Binding::from("bucket")).is_tainted());
}

#[test]
fn a_compound_dynamic_write_keeps_taint() {
    let state = run("local bucket = { count = amount }\nbucket[player] += 1");
    assert!(transfer::expression(&expression_of("bucket[player]"), &state).is_tainted());
}

#[test]
fn reassigning_a_container_clears_its_elements() {
    let state = run("local bucket = {}\n\
         bucket[player] = amount\n\
         bucket = {}");
    assert!(!transfer::expression(&expression_of("bucket[player]"), &state).is_tainted());
}

#[test]
fn a_clean_field_is_not_tainted_by_a_sibling_dynamic_write() {
    let state = run("local bucket = {}\n\
         bucket[player] = amount\n\
         bucket.safe = \"x\"");
    assert!(transfer::expression(&expression_of("bucket[player]"), &state).is_tainted());
    assert!(!transfer::expression(&expression_of("bucket.safe"), &state).is_tainted());
}

#[test]
fn a_dynamic_write_below_a_dotted_path_taints_the_table_binding() {
    let state = run("local profile = { Data = {} }\n\
         profile.Data[player] = amount");
    assert!(transfer::expression(&expression_of("profile.Data[player]"), &state).is_tainted());
    assert!(state.get(&Binding::from("profile.Data")).is_tainted());
}
