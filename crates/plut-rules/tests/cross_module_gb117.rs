//! `GB117` follows a vehicle remote into a local or required handler.

mod support;

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_core::Gb117Options;
use plut_rules::gb117;

use support::fixture;

#[test]
fn gb117_follows_a_named_handler_in_the_same_file() {
    let fixture = fixture(
        "SmeersLightsHandler.OnServerEvent:Connect(onHorn)\n\
         local function onHorn(player, data)\n\
         \tprocess(data)\n\
         end",
        "return {}",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb117_follows_a_named_handler_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         SmeersLightsHandler.OnServerEvent:Connect(Handlers.onHorn)",
        "local Handlers = {}\n\
         function Handlers.onHorn(player, data)\n\
         \tprocess(data)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb117_follows_a_function_assigned_to_a_table_field() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         SmeersLightsHandler.OnServerEvent:Connect(Handlers.onHorn)",
        "local Handlers = {}\n\
         Handlers.onHorn = function(player, data)\n\
         \tprocess(data)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb117_follows_a_handler_in_a_local_table_literal() {
    let fixture = fixture(
        "local Handlers = {\n\
         \tonHorn = function(player, data)\n\
         \t\tprocess(data)\n\
         \tend,\n\
         }\n\
         SmeersLightsHandler.OnServerEvent:Connect(Handlers.onHorn)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb117_follows_a_table_literal_exported_from_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         SmeersLightsHandler.OnServerEvent:Connect(Handlers.onHorn)",
        "return {\n\
         \tonHorn = function(player, data)\n\
         \t\tprocess(data)\n\
         \tend,\n\
         }",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb117_follows_an_on_server_invoke_assignment() {
    let fixture = fixture(
        "SmeersLightsHandler.OnServerInvoke = onHorn\n\
         local function onHorn(player, data)\n\
         \tprocess(data)\n\
         end",
        "return {}",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let findings = gb117::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &Gb117Options::default(),
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb117_uses_the_configured_remote_names() {
    let fixture = fixture(
        "MyChassis.Horn.OnServerEvent:Connect(function(player)\n\
         \tprocess(player)\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB117".to_owned(), "on".to_owned())]);
    let options = Gb117Options {
        remotes: vec!["MyChassis".to_owned()],
        sanitizers: vec!["owner".to_owned()],
    };
    let findings = gb117::check_project(&fixture.project, &fixture.sources, &switches, &options);

    assert_eq!(findings.len(), 1, "{findings:?}");
}
