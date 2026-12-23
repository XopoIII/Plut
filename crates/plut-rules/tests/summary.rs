//! Per-parameter summaries: a clean argument stays clean for a helper that returns it.

mod support;

use std::collections::BTreeMap;

use plut_rules::gb118;
use support::fixture;

fn switches() -> BTreeMap<String, String> {
    BTreeMap::from([("GB118".to_owned(), "on".to_owned())])
}

#[test]
fn a_clean_argument_does_not_inherit_another_calls_taint() {
    let fixture = fixture(
        "local function pick(a, b) return b end\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tlocal first = pick(item, \"safe\")\n\
         \tlocal second = pick(\"safe\", item)\n\
         \tfirst:Destroy()\n\
         end)",
        "return {}",
    );
    let found = gb118::check_project(&fixture.project, &fixture.sources, &switches());
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn the_tainted_parameter_still_returns_selection() {
    let fixture = fixture(
        "local function pick(a, b) return b end\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tlocal first = pick(item, \"safe\")\n\
         \tlocal second = pick(\"safe\", item)\n\
         \tsecond:Destroy()\n\
         end)",
        "return {}",
    );
    let found = gb118::check_project(&fixture.project, &fixture.sources, &switches());
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_helper_that_ignores_its_arguments_returns_clean() {
    let fixture = fixture(
        "local function ignore(value) return 0 end\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ignore(id)\n\
         \titem:Destroy()\n\
         end)",
        "return {}",
    );
    let found = gb118::check_project(&fixture.project, &fixture.sources, &switches());
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_helper_that_returns_its_key_argument_keeps_the_selected_tag() {
    let fixture = fixture(
        "local function identity(value) return value end\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = identity(ServerStorage.Items:FindFirstChild(id))\n\
         \titem:Destroy()\n\
         end)",
        "return {}",
    );
    let found = gb118::check_project(&fixture.project, &fixture.sources, &switches());
    assert_eq!(found.len(), 1, "{found:?}");
}
