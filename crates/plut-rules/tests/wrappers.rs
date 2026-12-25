//! Handler bodies resolved through a wrapper call or a named module handler.

#[path = "wrappers/matrix.rs"]
mod matrix;
mod support;
#[path = "wrappers/varargs.rs"]
mod varargs;

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_rules::{gb101, gb103, gb105, gb110, gb113, project_handler_seeds};

use support::fixture;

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
fn gb101_follows_a_custom_shape_wrapper_callback_in_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Net.Register(Handlers.onValue, \"buy\")",
        "local Handlers = {}\n\
         function Handlers.onValue(price)\n\
         \tlocal coins = Owner.leaderstats.Coins\n\
         \tcoins.Value -= price\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB101".to_owned(), "on".to_owned())]);
    let model = plut_taint::CallModel::empty().with_handler_shape(
        "Net.Register",
        plut_taint::HandlerShape {
            callback: Some(1),
            player: None,
        },
    );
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
fn inferred_wrapper_marks_a_callback_argument_as_a_handler() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.onShop(function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.onShop(callback)\n\
         \tRemote.OnServerEvent:Connect(callback)\n\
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
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn inferred_wrapper_handles_a_callback_that_is_not_the_last_argument() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.onShop(function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end, \"buy\")",
        "local Handlers = {}\n\
         function Handlers.onShop(callback, name)\n\
         \tRemote.OnServerEvent:Connect(callback)\n\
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
}

#[test]
fn inferred_forwarding_closure_marks_a_callback_without_a_player() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.onShop(function(price)\n\
         \tlocal coins = Owner.leaderstats.Coins\n\
         \tcoins.Value -= price\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.onShop(callback)\n\
         \tRemote.OnServerEvent:Connect(function(player, price)\n\
         \t\tcallback(price)\n\
         \tend)\n\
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
}

#[test]
fn inferred_wrapper_feeds_the_flow_engine_too() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.onShop(function(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end, \"save\")",
        "local Handlers = {}\n\
         function Handlers.onShop(callback, name)\n\
         \tRemote.OnServerEvent:Connect(callback)\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB110".to_owned(), "on".to_owned())]);
    let model = plut_taint::CallModel::EMPTY;
    let seeds = project_handler_seeds(&fixture.project, &fixture.sources, &model);
    let findings = gb110::check_project_with_seeds(
        &fixture.project,
        &fixture.sources,
        &switches,
        &model,
        &seeds,
    );

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn a_generic_callback_helper_is_not_inferred_as_a_wrapper() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.each(function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.each(callback)\n\
         \tfor _, item in list do\n\
         \t\tcallback(item)\n\
         \tend\n\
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

    assert_eq!(findings.len(), 0, "{findings:?}");
}

#[test]
fn a_signal_connect_is_not_inferred_as_a_remote_handler() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.onTick(function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.onTick(callback)\n\
         \tHeartbeat:Connect(callback)\n\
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

    assert_eq!(findings.len(), 0, "{findings:?}");
}

#[test]
fn inferred_forwarding_closure_keeps_the_player_position() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.onShop(function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.onShop(callback)\n\
         \tRemote.OnServerEvent:Connect(function(player, price)\n\
         \t\tcallback(player, price)\n\
         \tend)\n\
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
}

#[test]
fn inferred_wrapper_infers_a_named_module_callback() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.onShop(Handlers.onValue)",
        "local Handlers = {}\n\
         function Handlers.onShop(callback)\n\
         \tRemote.OnServerEvent:Connect(function(player, price)\n\
         \t\tcallback(price)\n\
         \tend)\n\
         end\n\
         function Handlers.onValue(price)\n\
         \tlocal coins = Owner.leaderstats.Coins\n\
         \tcoins.Value -= price\n\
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
}

#[test]
fn inferred_wrapper_understands_on_server_invoke() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.onAsk(function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.onAsk(callback)\n\
         \tRemote.OnServerInvoke = function(player, price)\n\
         \t\tcallback(player, price)\n\
         \tend\n\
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
}

#[test]
fn gb110_follows_a_custom_shape_wrapper_callback() {
    let fixture = fixture(
        "Net.Register(function(amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end, \"save\")",
        "return {}",
    );

    let switches = BTreeMap::from([("GB110".to_owned(), "on".to_owned())]);
    let model = plut_taint::CallModel::empty().with_handler_shape(
        "Net.Register",
        plut_taint::HandlerShape {
            callback: Some(1),
            player: None,
        },
    );
    let findings = gb110::check_project_with(&fixture.project, &fixture.sources, &switches, &model);

    assert_eq!(findings.len(), 1, "{findings:?}");
}
