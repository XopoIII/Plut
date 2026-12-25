//! Generated wrapper-shape matrix for inferred remote handlers.

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_rules::{gb101, project_handler_seeds};

use super::support::fixture;

fn shop_findings(handler: &str, module: &str) -> Vec<PathBuf> {
    let fixture = fixture(handler, module);
    let switches = BTreeMap::from([("GB101".to_owned(), "on".to_owned())]);
    let model = plut_taint::CallModel::EMPTY;
    let seeds = project_handler_seeds(&fixture.project, &fixture.sources, &model);
    gb101::check_project(
        &fixture.project,
        &fixture.sources,
        &switches,
        &model,
        &seeds,
    )
    .into_iter()
    .map(|finding| finding.path)
    .collect()
}

fn assert_shop_finding(handler: &str, module: &str, label: &str) {
    let findings = shop_findings(handler, module);
    assert_eq!(
        findings,
        vec![PathBuf::from("ServerScriptService/Shop.luau")],
        "{label}"
    );
}

#[test]
fn forwarding_shapes_matrix() {
    let forwardings = [
        ("direct", "callback({args})"),
        ("spawn", "task.spawn(callback, {args})"),
        ("defer", "task.defer(callback, {args})"),
        ("delay", "task.delay(0, callback, {args})"),
        ("pcall", "pcall(callback, {args})"),
        (
            "alias direct",
            "local handler = callback\n\t\thandler({args})",
        ),
        (
            "alias spawn",
            "local handler = callback\n\t\ttask.spawn(handler, {args})",
        ),
    ];
    let callbacks = [
        (
            "player first",
            "player, ...",
            "(player, price)",
            "player.leaderstats.Coins.Value -= price",
        ),
        (
            "player second",
            "\"tag\", player, ...",
            "(tag, player, price)",
            "player.leaderstats.Coins.Value -= price",
        ),
        (
            "no player",
            "...",
            "(price)",
            "local coins = Owner.leaderstats.Coins\n\tcoins.Value -= price",
        ),
    ];

    for (forward_label, template) in forwardings {
        for (callback_label, args, signature, body) in callbacks {
            for callback_first in [false, true] {
                let forward = template.replace("{args}", args);
                let params = if callback_first {
                    "(callback, name)"
                } else {
                    "(name, callback)"
                };
                let module = format!(
                    "local Handlers = {{}}\n\
                     function Handlers.onShop{params}\n\
                     \tRemotes[name].OnServerEvent:Connect(function(player, ...)\n\
                     \t\t{forward}\n\
                     \tend)\n\
                     end\n\
                     return Handlers"
                );
                let handler = if callback_first {
                    format!(
                        "local Handlers = require(script.Parent.Handlers)\n\
                         Handlers.onShop(function{signature}\n\
                         \t{body}\n\
                         end, \"buy\")"
                    )
                } else {
                    format!(
                        "local Handlers = require(script.Parent.Handlers)\n\
                         Handlers.onShop(\"buy\", function{signature}\n\
                         \t{body}\n\
                         end)"
                    )
                };
                let label =
                    format!("{forward_label} / {callback_label} / callback_first={callback_first}");
                assert_shop_finding(&handler, &module, &label);
            }
        }
    }
}

#[test]
fn scheduler_forwarding_works_for_once_and_invoke() {
    let once = "\
        local Handlers = require(script.Parent.Handlers)\n\
        Handlers.onShop(\"buy\", function(player, price)\n\
        \tplayer.leaderstats.Coins.Value -= price\n\
        end)";
    let once_module = "\
        local Handlers = {}\n\
        function Handlers.onShop(name, callback)\n\
        \tRemotes[name].OnServerEvent:Once(function(player, ...)\n\
        \t\ttask.defer(callback, player, ...)\n\
        \tend)\n\
        end\n\
        return Handlers";
    assert_shop_finding(once, once_module, "Once");

    let invoke = "\
        local Handlers = require(script.Parent.Handlers)\n\
        Handlers.onShop(\"buy\", function(player, price)\n\
        \tplayer.leaderstats.Coins.Value -= price\n\
        end)";
    let invoke_module = "\
        local Handlers = {}\n\
        function Handlers.onShop(name, callback)\n\
        \tRemotes[name].OnServerInvoke = function(player, ...)\n\
        \t\ttask.spawn(callback, player, ...)\n\
        \tend\n\
        end\n\
        return Handlers";
    assert_shop_finding(invoke, invoke_module, "OnServerInvoke");
}

#[test]
fn forwarding_through_a_local_forwarder_and_alias_is_inferred() {
    let handler = "\
        local Handlers = require(script.Parent.Handlers)\n\
        Handlers.onShop(\"buy\", function(player, price)\n\
        \tplayer.leaderstats.Coins.Value -= price\n\
        end)";
    let modules = [
        (
            "local function forwarder",
            "\
            local Handlers = {}\n\
            function Handlers.onShop(name, callback)\n\
            \tlocal function forward(player, ...)\n\
            \t\ttask.spawn(callback, player, ...)\n\
            \tend\n\
            \tRemotes[name].OnServerEvent:Connect(forward)\n\
            end\n\
            return Handlers",
        ),
        (
            "local function expression",
            "\
            local Handlers = {}\n\
            function Handlers.onShop(name, callback)\n\
            \tlocal forward = function(player, ...)\n\
            \t\ttask.delay(0, callback, player, ...)\n\
            \tend\n\
            \tRemotes[name].OnServerEvent:Connect(forward)\n\
            end\n\
            return Handlers",
        ),
        (
            "connect alias",
            "\
            local Handlers = {}\n\
            function Handlers.onShop(name, callback)\n\
            \tlocal handler = callback\n\
            \tRemotes[name].OnServerEvent:Connect(handler)\n\
            end\n\
            return Handlers",
        ),
    ];

    for (label, module) in modules {
        assert_shop_finding(handler, module, label);
    }
}

#[test]
fn unknown_schedulers_and_non_remote_signals_are_not_inferred() {
    let handler = "\
        local Handlers = require(script.Parent.Handlers)\n\
        Handlers.onShop(\"buy\", function(player, price)\n\
        \tplayer.leaderstats.Coins.Value -= price\n\
        end)";
    let modules = [
        (
            "unknown scheduler",
            "\
            local Handlers = {}\n\
            function Handlers.onShop(name, callback)\n\
            \tRemotes[name].OnServerEvent:Connect(function(player, ...)\n\
            \t\tcustom.spawn(callback, player, ...)\n\
            \tend)\n\
            end\n\
            return Handlers",
        ),
        (
            "non-remote signal",
            "\
            local Handlers = {}\n\
            function Handlers.onShop(name, callback)\n\
            \tHeartbeat:Connect(function(player, ...)\n\
            \t\ttask.spawn(callback, player, ...)\n\
            \tend)\n\
            end\n\
            return Handlers",
        ),
    ];

    for (label, module) in modules {
        let findings = shop_findings(handler, module);
        assert!(findings.is_empty(), "{label}: {findings:?}");
    }
}
