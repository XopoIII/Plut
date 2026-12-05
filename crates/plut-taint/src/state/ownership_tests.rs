use super::{Binding, State};
use crate::lattice::TaintValue;
use crate::tags::Tags;

#[test]
fn a_joined_self_and_server_binding_is_not_definitely_owned() {
    let binding = Binding::from("container");
    let mut then_state = State::default();
    then_state.assign(&binding, TaintValue::tagged(Tags::INSTANCE | Tags::SELF));
    let else_state = State::default();
    then_state.join(&else_state);

    assert!(!then_state.self_owned(&binding));
    assert!(
        !then_state
            .get(&binding)
            .tags
            .contains(Tags::SELF_OWNED_MUST)
    );
}

#[test]
fn an_ownership_gate_survives_only_a_join_where_both_paths_have_it() {
    let mut left = State::default();
    left.set_owner_gate();
    let mut right = State::default();
    right.set_owner_gate();
    left.join(&right);
    assert!(left.owner_gate());

    left.join(&State::default());
    assert!(!left.owner_gate());
}

#[test]
fn a_selected_key_survives_only_a_join_where_both_paths_agree() {
    let object = Binding::from("item");
    let key = Binding::from("id");

    let mut left = State::default();
    left.set_selected_key(&object, &key);
    let mut right = State::default();
    right.set_selected_key(&object, &key);
    left.join(&right);
    assert_eq!(left.selected_key(&object), Some(&key));

    left.join(&State::default());
    assert_eq!(left.selected_key(&object), None);
}

#[test]
fn reassigning_the_key_drops_the_selection_relation() {
    let object = Binding::from("item");
    let key = Binding::from("id");

    let mut state = State::default();
    state.set_selected_key(&object, &key);
    state.assign(&key, TaintValue::CLEAN);

    assert_eq!(state.selected_key(&object), None);
}
