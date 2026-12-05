use super::{Binding, State};
use crate::lattice::TaintValue;
use crate::sanitizer::Sanitizer;
use crate::tags::Tags;

#[test]
fn a_new_assignment_kills_the_old_taint() {
    let binding = Binding::from("amount");
    let mut state = State::default();

    state.assign(&binding, TaintValue::tainted(Tags::NUMBER));
    assert!(state.get(&binding).is_tainted());

    state.assign(&binding, TaintValue::CLEAN);
    assert!(!state.get(&binding).is_tainted());
}

#[test]
fn a_new_assignment_kills_the_old_sanitizer() {
    let binding = Binding::from("amount");
    let mut state = State::default();

    state.sanitize(&binding, Sanitizer::Finite);
    assert!(state.is_sanitized(&binding, Sanitizer::Finite));

    state.assign(&binding, TaintValue::tainted(Tags::NUMBER));
    assert!(!state.is_sanitized(&binding, Sanitizer::Finite));
}

#[test]
fn join_unions_taint_and_intersects_sanitizers() {
    let binding = Binding::from("amount");
    let mut left = State::default();
    left.assign(&binding, TaintValue::tainted(Tags::NUMBER));
    left.sanitize(&binding, Sanitizer::NotNan);

    let mut right = State::default();
    right.sanitize(&binding, Sanitizer::NotNan);
    right.sanitize(&binding, Sanitizer::Finite);

    left.join(&right);
    assert!(left.get(&binding).is_tainted());
    assert!(left.is_sanitized(&binding, Sanitizer::NotNan));
    assert!(!left.is_sanitized(&binding, Sanitizer::Finite));
}

#[test]
fn a_tainted_field_taints_its_container() {
    let profile = Binding::from("profile");
    let coins = profile.field("Coins");
    let mut state = State::default();

    state.assign(&coins, TaintValue::tainted(Tags::NUMBER));
    assert!(state.get(&profile).is_tainted());
    assert!(state.get(&profile).tags.contains(Tags::TABLE));
}

#[test]
fn seeding_a_dotted_source_does_not_taint_the_namespace() {
    let source = Binding::from("process.args");
    let mut state = State::default();

    state.seed(&source, TaintValue::tainted(Tags::STRING));
    assert!(state.get(&source).is_tainted());
    assert!(!state.get(&Binding::from("process")).is_tainted());
}

#[test]
fn a_selected_field_write_does_not_select_the_container() {
    let part = Binding::from("part");
    let cframe = part.field("CFrame");
    let mut state = State::default();

    state.assign(
        &cframe,
        TaintValue::tainted(Tags::INSTANCE | Tags::CLIENT_SELECTED),
    );
    assert!(state.get(&part).is_tainted());
    assert!(!state.get(&part).tags.contains(Tags::CLIENT_SELECTED));
}

#[test]
fn the_player_path_is_recognized_and_survives_a_join() {
    let mut state = State::default();
    state.set_player(Binding::from("player"));
    assert!(state.is_player_path(&Binding::from("player")));
    assert!(state.is_player_path(&Binding::from("player.Backpack")));
    assert!(!state.is_player_path(&Binding::from("player2")));

    state.join(&State::default());
    assert!(state.is_player_path(&Binding::from("player.Backpack")));

    let mut other = State::default();
    other.set_player(Binding::from("player"));
    state.join(&other);
    assert!(state.is_player_path(&Binding::from("player.Backpack")));
}

#[test]
fn self_owned_is_inherited_by_a_field_path() {
    let mut state = State::default();
    state.assign(
        &Binding::from("plot"),
        TaintValue::tagged(Tags::INSTANCE | Tags::SELF),
    );

    assert!(state.self_owned(&Binding::from("plot")));
    assert!(state.self_owned(&Binding::from("plot.Items")));
    assert!(!state.self_owned(&Binding::from("other.Items")));
}
