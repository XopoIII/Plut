//! Build per-parameter return summaries for the project walk.

use plut_syntax::full_moon::ast::{FunctionBody, Parameter};
use plut_taint::{Binding, CallModel, Cfg, ReturnSummary, State, Tags, TaintValue};

/// The most parameters a parametric summary re-analyzes.
const PARAM_LIMIT: usize = 8;

/// Build a summary for one named function body.
pub(super) fn build(
    body: &FunctionBody,
    player: Option<&Binding>,
    cfg: &Cfg<'_>,
    states: &[Option<State>],
    model: &CallModel,
) -> ReturnSummary {
    let fixed = ReturnSummary::fixed(super::return_taint(cfg, states, model));
    let Some(params) = parameters(body) else {
        return fixed;
    };

    let base = analyze_return(body, player, base_state(player), model, None);
    let dependences = params
        .iter()
        .map(|binding| analyze_return(body, player, base_state(player), model, Some(binding)))
        .collect();
    ReturnSummary::parametric(base, dependences)
}

fn parameters(body: &FunctionBody) -> Option<Vec<Binding>> {
    let mut params = Vec::new();
    for parameter in body.parameters() {
        match parameter {
            Parameter::Name(token) => params.push(Binding::new(token.token().to_string())),
            _ => return None,
        }
        if params.len() > PARAM_LIMIT {
            return None;
        }
    }
    Some(params)
}

fn base_state(player: Option<&Binding>) -> State {
    let mut state = State::default();
    if let Some(player) = player {
        state.set_player(player.clone());
        state.assign(player, TaintValue::tagged(Tags::SELF | Tags::INSTANCE));
    }
    state
}

fn analyze_return(
    body: &FunctionBody,
    player: Option<&Binding>,
    mut state: State,
    model: &CallModel,
    parameter: Option<&Binding>,
) -> TaintValue {
    if let Some(binding) = parameter {
        state.assign(binding, TaintValue::tainted(Tags::NONE));
    }
    let cfg = Cfg::build_with_player(body.block(), player.cloned());
    let states = cfg.analyze_with(state, model);
    super::return_taint(&cfg, &states, model)
}
