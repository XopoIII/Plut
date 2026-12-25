//! Varargs forwarded by an inferred wrapper closure.

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_rules::{gb101, project_handler_seeds};

use super::support::fixture;

#[test]
fn inferred_forwarding_closure_forwards_varargs() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Handlers.onShop(\"buy\", function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.onShop(name, callback)\n\
         \tRemotes[name].OnServerEvent:Connect(function(player, ...)\n\
         \t\tcallback(player, ...)\n\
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
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}
