//! GB118 follows a helper function's return value, a stored closure and a required
//! module, including the caller's ownership guard across the call.

mod support;

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_rules::gb118;

use support::fixture;

#[test]
fn gb118_follows_a_local_helper_return_value() {
    let fixture = fixture(
        "local function getItem(id)\n\
         \treturn ServerStorage.Items[id]\n\
         end\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = getItem(id)\n\
         \titem:Destroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb118_stays_quiet_on_a_constant_helper_argument() {
    let fixture = fixture(
        "local function getItem(id)\n\
         \treturn ServerStorage.Items[id]\n\
         end\n\
         Remote.OnServerEvent:Connect(function(player)\n\
         \tlocal item = getItem(\"Sword\")\n\
         \titem:Destroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn gb118_follows_a_module_helper_return_value() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = Handlers.get(id)\n\
         \titem:Destroy()\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.get(id)\n\
         \treturn ServerStorage.Items[id]\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb118_follows_a_deferred_closure() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \ttask.defer(function()\n\
         \t\titem:Destroy()\n\
         \tend)\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Shop.luau")
    );
}

#[test]
fn gb118_stays_quiet_on_a_guarded_closure() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \ttask.defer(function()\n\
         \t\tif item.Owner.Value ~= player then return end\n\
         \t\titem:Destroy()\n\
         \tend)\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn gb118_follows_a_stored_closure() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tlocal destroy = function()\n\
         \t\titem:Destroy()\n\
         \tend\n\
         \tdestroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_follows_a_local_function_called_later() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tlocal function destroy()\n\
         \t\titem:Destroy()\n\
         \tend\n\
         \tdestroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_stays_quiet_on_a_guarded_stored_closure() {
    let fixture = fixture(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tlocal destroy = function()\n\
         \t\tif item.Owner.Value ~= player then return end\n\
         \t\titem:Destroy()\n\
         \tend\n\
         \tdestroy()\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn gb118_follows_the_key_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tHandlers.destroy(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.destroy(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb118_follows_wait_for_child_and_unparent_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tHandlers.remove(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.remove(player, id)\n\
         \tlocal item = ServerStorage.Items:WaitForChild(id)\n\
         \titem.Parent = nil\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        findings[0].path,
        PathBuf::from("ServerScriptService/Handlers.luau")
    );
}

#[test]
fn gb118_follows_a_get_children_index_into_a_module() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tHandlers.remove(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.remove(player, id)\n\
         \tlocal items = ServerStorage.Items:GetChildren()\n\
         \titems[tonumber(id)]:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_keeps_the_caller_guard() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tif item.Owner.Value ~= player then return end\n\
         \tHandlers.destroy(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.destroy(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn gb118_fires_when_one_caller_is_unguarded() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Safe.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tif item.Owner.Value ~= player then return end\n\
         \tHandlers.destroy(player, id)\n\
         end)\n\
         Unsafe.OnServerEvent:Connect(function(player, id)\n\
         \tHandlers.destroy(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.destroy(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_fires_when_the_caller_guard_is_on_another_branch() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id, choose)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tif choose then\n\
         \t\tif item.Owner.Value ~= player then return end\n\
         \tend\n\
         \tHandlers.destroy(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.destroy(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_fires_when_the_caller_checks_another_object() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id, otherId)\n\
         \tlocal other = ServerStorage.Items:FindFirstChild(otherId)\n\
         \tif other.Owner.Value ~= player then return end\n\
         \tHandlers.destroy(player, id)\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.destroy(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_follows_a_helper_with_a_computed_key() {
    let fixture = fixture(
        "local ActiveWeapons = workspace.ActiveWeapons\n\
         local function GetModel(GunName, PlayerName)\n\
         \treturn ActiveWeapons:FindFirstChild(\"ViewModelTP\"..GunName..PlayerName)\n\
         end\n\
         Remote.OnServerEvent:Connect(function(plr, GunName)\n\
         \tlocal Model = GetModel(GunName, plr.Name)\n\
         \tif Model then Model:Destroy() end\n\
         end)",
        "return {}",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn gb118_fires_when_the_caller_guard_is_after_the_call() {
    let fixture = fixture(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tHandlers.destroy(player, id)\n\
         \tif item.Owner.Value ~= player then return end\n\
         end)",
        "local Handlers = {}\n\
         function Handlers.destroy(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end\n\
         return Handlers",
    );

    let switches = BTreeMap::from([("GB118".to_owned(), "on".to_owned())]);
    let findings = gb118::check_project(&fixture.project, &fixture.sources, &switches);

    assert_eq!(findings.len(), 1, "{findings:?}");
}
