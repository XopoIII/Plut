//! Field-sensitive table flows through the project pass.

mod support;

use std::collections::BTreeMap;

use plut_core::TaintConfig;
use plut_rules::{gb110, gb120};
use support::fixture;

fn switches(rule: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(rule.to_owned(), "on".to_owned())])
}

fn sink_model() -> TaintConfig {
    TaintConfig {
        sinks: vec!["Save.write".to_owned()],
        ..TaintConfig::default()
    }
}

#[test]
fn gb120_reports_a_tainted_constructor_field() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tlocal data = { coins = amount, name = \"safe\" }\n\
         \tSave.write(data.coins)\n\
         end)",
        "return {}",
    );
    let found = gb120::check_project(
        &fixture.project,
        &fixture.sources,
        &switches("GB120"),
        &sink_model(),
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn gb120_ignores_a_clean_constructor_field() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tlocal data = { coins = amount, name = \"safe\" }\n\
         \tSave.write(data.name)\n\
         end)",
        "return {}",
    );
    let found = gb120::check_project(
        &fixture.project,
        &fixture.sources,
        &switches("GB120"),
        &sink_model(),
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn gb120_reports_a_dynamic_key_write() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tlocal bucket = {}\n\
         \tbucket[player] = amount\n\
         \tSave.write(bucket[player])\n\
         end)",
        "return {}",
    );
    let found = gb120::check_project(
        &fixture.project,
        &fixture.sources,
        &switches("GB120"),
        &sink_model(),
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn gb120_ignores_a_constant_dynamic_key_write() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tlocal bucket = {}\n\
         \tbucket[player] = 10\n\
         \tSave.write(bucket[player])\n\
         end)",
        "return {}",
    );
    let found = gb120::check_project(
        &fixture.project,
        &fixture.sources,
        &switches("GB120"),
        &sink_model(),
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn gb110_reports_a_tainted_constructor_field_to_data_store() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tlocal data = { coins = amount, name = \"safe\" }\n\
         \tDataStore:SetAsync(\"key\", data.coins)\n\
         end)",
        "return {}",
    );
    let found = gb110::check_project(&fixture.project, &fixture.sources, &switches("GB110"));
    assert_eq!(found.len(), 1, "{found:?}");
}
