//! Project taint models: handlers, sources and propagators end to end.

mod support;

use std::collections::BTreeMap;

use plut_core::TaintConfig;
use plut_rules::call_model::from_config;
use plut_rules::{gb110, gb120};
use support::fixture;

fn switches(rule: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(rule.to_owned(), "on".to_owned())])
}

fn model(handlers: &[&str], sources: &[&str], propagators: &[&str], sinks: &[&str]) -> TaintConfig {
    TaintConfig {
        handlers: handlers.iter().map(|value| (*value).to_owned()).collect(),
        sources: sources.iter().map(|value| (*value).to_owned()).collect(),
        propagators: propagators
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        sinks: sinks.iter().map(|value| (*value).to_owned()).collect(),
        sanitizers: Vec::new(),
    }
}

#[test]
fn gb120_seeds_a_configured_handler() {
    let fixture = fixture(
        "MyNet.Register(\"buy\", function(player, amount)\n\
         \tSave.write(amount)\n\
         end)",
        "return {}",
    );
    let config = model(&["MyNet.Register"], &[], &[], &["Save.write"]);
    let on = switches("GB120");
    let found = gb120::check_project(&fixture.project, &fixture.sources, &on, &config);
    assert_eq!(found.len(), 1, "{found:?}");

    let without = model(&[], &[], &[], &["Save.write"]);
    assert!(gb120::check_project(&fixture.project, &fixture.sources, &on, &without).is_empty());

    let call_model = from_config(&config);
    let found = gb110::check_project_with(
        &fixture.project,
        &fixture.sources,
        &switches("GB110"),
        &call_model,
    );
    assert!(found.is_empty(), "the sink is not GB110's built-in sink");
}

#[test]
fn gb120_uses_a_configured_source_call() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tlocal value = ReadInput()\n\
         \tSave.write(value)\n\
         end)",
        "return {}",
    );
    let on = switches("GB120");
    let config = model(&[], &["ReadInput:return"], &[], &["Save.write"]);
    assert_eq!(
        gb120::check_project(&fixture.project, &fixture.sources, &on, &config).len(),
        1
    );

    let without = model(&[], &[], &[], &["Save.write"]);
    assert!(gb120::check_project(&fixture.project, &fixture.sources, &on, &without).is_empty());
}

#[test]
fn gb120_uses_an_argument_propagator() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tlocal bucket = {}\n\
         \ttable.insert(bucket, amount)\n\
         \tSave.write(bucket)\n\
         end)",
        "return {}",
    );
    let on = switches("GB120");
    let config = model(&[], &[], &["table.insert:param:1"], &["Save.write"]);
    assert_eq!(
        gb120::check_project(&fixture.project, &fixture.sources, &on, &config).len(),
        1
    );

    let without = model(&[], &[], &[], &["Save.write"]);
    assert!(gb120::check_project(&fixture.project, &fixture.sources, &on, &without).is_empty());
}

#[test]
fn gb120_uses_a_receiver_propagator() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tlocal box = {}\n\
         \tbox:set(amount)\n\
         \tSave.write(box)\n\
         end)",
        "return {}",
    );
    let on = switches("GB120");
    let config = model(&[], &[], &["set:receiver"], &["Save.write"]);
    assert_eq!(
        gb120::check_project(&fixture.project, &fixture.sources, &on, &config).len(),
        1
    );

    let without = model(&[], &[], &[], &["Save.write"]);
    assert!(gb120::check_project(&fixture.project, &fixture.sources, &on, &without).is_empty());
}

#[test]
fn gb110_follows_a_configured_handler_to_data_store() {
    let fixture = fixture(
        "MyNet.Register(\"save\", function(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end)",
        "return {}",
    );
    let config = model(&["MyNet.Register"], &[], &[], &[]);
    let call_model = from_config(&config);
    let found = gb110::check_project_with(
        &fixture.project,
        &fixture.sources,
        &switches("GB110"),
        &call_model,
    );
    assert_eq!(found.len(), 1, "{found:?}");
}
