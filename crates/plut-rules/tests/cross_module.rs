//! A handler that forwards a client value into a required module. The rules must
//! follow the call, seed the callee parameter and report the sink at the module.

mod support;

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_core::{Gb117Options, TaintConfig, TraceStepKind};
use plut_rules::{
    gb101, gb103, gb105, gb110, gb111, gb113, gb114, gb117, gb119, gb120, project_handler_seeds,
};

use support::fixture;

#[test]
fn gb110_follows_a_number_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tHandlers.handle(player, amount)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.handle(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB110".to_owned(), "on".to_owned())]);
    let findings = gb110::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );

    let trace = &findings[0].trace;
    assert!(trace.len() >= 3, "{trace:?}");
    assert_eq!(trace[0].kind, TraceStepKind::Source);
    assert_eq!(
        trace[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
    assert!(
        trace
            .iter()
            .any(|step| step.kind == TraceStepKind::Propagation && step.label.contains("handle")),
        "{trace:?}"
    );
    let sink = trace.last().expect("a sink step");
    assert_eq!(sink.kind, TraceStepKind::Sink);
    assert_eq!(
        sink.path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb110_follows_a_named_handler_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(Handlers.onMoney)",
        "local Handlers = {}\n\
         function Handlers.onMoney(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB110".to_owned(), "on".to_owned())]);
    let findings = gb110::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb110_follows_an_inline_required_handler() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(require(script.Parent.Handlers).onMoney)",
        "local Handlers = {}\n\
         function Handlers.onMoney(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB110".to_owned(), "on".to_owned())]);
    let findings = gb110::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb113_follows_a_named_handler_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(Handlers.onMoney)",
        "local Handlers = {}\n\
         function Handlers.onMoney(player)\n\
         \tlocal profile = Profiles[player]\n\
         \tif profile.Coins < 10 then return end\n\
         \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
         \tprofile.Coins -= 10\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB113".to_owned(), "on".to_owned())]);
    let findings = gb113::check(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb111_follows_an_instance_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, item)\n\
         \tHandlers.handle(player, item)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.handle(player, item)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB111".to_owned(), "on".to_owned())]);
    let findings = gb111::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb114_follows_a_string_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, text)\n\
         \tHandlers.handle(player, text)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.handle(player, text)\n\
         \tDataStore:SetAsync(\"key\", text)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB114".to_owned(), "on".to_owned())]);
    let findings = gb114::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb117_follows_a_handler_in_a_nested_module_table() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         SmeersLightsHandler.OnServerEvent:Connect(Handlers.Group.onHorn)",
        "return {\n\
         \tGroup = {\n\
         \t\tonHorn = function(player, data)\n\
         \t\t\tprocess(data)\n\
         \t\tend,\n\
         \t},\n\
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
}

#[test]
fn gb117_follows_a_handler_in_a_nested_local_table() {
    let fixture = fixture(
        "local Handlers = {\n\
         \tGroup = {\n\
         \t\tonHorn = function(player, data)\n\
         \t\t\tprocess(data)\n\
         \t\tend,\n\
         \t},\n\
         }\n\
         SmeersLightsHandler.OnServerEvent:Connect(Handlers.Group.onHorn)",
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
fn gb119_follows_client_text_into_a_module_broadcast() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, message)\n\
         \tHandlers.broadcast(player, message)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.broadcast(player, message)\n\
         \tRemote:FireAllClients(message)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB119".to_owned(), "on".to_owned())]);
    let findings = gb119::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb119_follows_client_text_into_a_module_ui_write() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, message)\n\
         \tHandlers.show(player, message)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.show(player, message)\n\
         \tscript.Parent.Sign.SurfaceGui.TextLabel.Text = message\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB119".to_owned(), "on".to_owned())]);
    let findings = gb119::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb120_reports_a_configured_sink() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tServices.handle(amount)\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB120".to_owned(), "on".to_owned())]);
    let model = TaintConfig {
        sinks: vec!["Services.handle".to_owned()],
        sanitizers: Vec::new(),
        ..TaintConfig::default()
    };
    let findings = gb120::check_project(&fixture.project, &fixture.sources, &switches, &model);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(!findings[0].trace.is_empty(), "the path is the evidence");
}

#[test]
fn gb120_honours_a_configured_sanitizer() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tServices.handle(isValid(amount))\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB120".to_owned(), "on".to_owned())]);
    let model = TaintConfig {
        sinks: vec!["Services.handle".to_owned()],
        sanitizers: vec!["isValid".to_owned()],
        ..TaintConfig::default()
    };
    let findings = gb120::check_project(&fixture.project, &fixture.sources, &switches, &model);

    assert_eq!(findings.len(), 0, "{findings:?}");
}

#[test]
fn gb120_reads_only_the_named_argument() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tServices.handle(player, amount)\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB120".to_owned(), "on".to_owned())]);
    let second = TaintConfig {
        sinks: vec!["Services.handle:param:2".to_owned()],
        sanitizers: Vec::new(),
        ..TaintConfig::default()
    };
    assert_eq!(
        gb120::check_project(&fixture.project, &fixture.sources, &switches, &second).len(),
        1
    );

    let first = TaintConfig {
        sinks: vec!["Services.handle:param:1".to_owned()],
        sanitizers: Vec::new(),
        ..TaintConfig::default()
    };
    assert_eq!(
        gb120::check_project(&fixture.project, &fixture.sources, &switches, &first).len(),
        0
    );
}

#[test]
fn gb101_follows_a_named_handler_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(Handlers.onValue)",
        "local Handlers = {}\n\
         function Handlers.onValue(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB101".to_owned(), "on".to_owned())]);
    let model = plut_taint::CallModel::EMPTY;
    let seeds = project_handler_seeds(&fixture.project, &fixture.sources, &model);
    let findings = gb101::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &model,
        &seeds,
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb101_follows_a_configured_wrapper_callback_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Net.Register(\"buy\", Handlers.onValue)",
        "local Handlers = {}\n\
         function Handlers.onValue(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB101".to_owned(), "on".to_owned())]);
    let model = plut_taint::CallModel::empty().with_handler("Net.Register");
    let seeds = project_handler_seeds(&fixture.project, &fixture.sources, &model);
    let findings = gb101::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &model,
        &seeds,
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb105_follows_a_named_handler_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(Handlers.onMove)",
        "local Handlers = {}\n\
         function Handlers.onMove(player, speed)\n\
         \tplayer.Character.Humanoid.WalkSpeed = speed\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB105".to_owned(), "on".to_owned())]);
    let model = plut_taint::CallModel::EMPTY;
    let seeds = project_handler_seeds(&fixture.project, &fixture.sources, &model);
    let findings = gb105::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &model,
        &seeds,
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb103_follows_a_configured_wrapper_callback_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Net.Register(\"buy\", function(player, itemId)\n\
         \tHandlers.buy(player, itemId)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.buy(player, itemId)\n\
         \tplayer.leaderstats.Coins.Value -= itemId\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB103".to_owned(), "on".to_owned())]);
    let model = plut_taint::CallModel::empty().with_handler("Net.Register");
    let findings = gb103::check_with(&fixture.project, &fixture.sources, &switches, &model, &[]);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb113_follows_a_configured_wrapper_callback_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Net.Register(\"buy\", function(player, itemId)\n\
         \tHandlers.buy(player, itemId)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.buy(player)\n\
         \tlocal profile = Profiles[player]\n\
         \tif profile.Coins < 10 then return end\n\
         \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
         \tprofile.Coins -= 10\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB113".to_owned(), "on".to_owned())]);
    let model = plut_taint::CallModel::empty().with_handler("Net.Register");
    let findings = gb113::check_with(&fixture.project, &fixture.sources, &switches, &model);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb119_stays_quiet_when_the_module_filters() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, message)\n\
         \tHandlers.broadcast(player, message)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.broadcast(player, message)\n\
         \tlocal safe = TextService:FilterStringForBroadcast(message, player.UserId)\n\
         \tRemote:FireAllClients(safe)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB119".to_owned(), "on".to_owned())]);
    let findings = gb119::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 0, "{findings:?}");
}
