//! Mutation checks: take a guarded shape, remove the guard, and the rule must fire.
//!
//! This is the complement to the precision suite. The precision suite shows the rule on
//! the shapes it exists for; this one shows that the guard, and not the surrounding
//! code, is what silences it.

#![expect(clippy::expect_used, reason = "test fixtures fail loudly")]

mod support;

use std::collections::BTreeMap;

use plut_core::{Dependency, FileKind, RunContext, SourceFile, TaintConfig};
use plut_rules::gb110::Gb110;
use plut_rules::gb111::Gb111;
use plut_rules::gb112::Gb112;
use plut_rules::gb113::Gb113;
use plut_rules::gb114::Gb114;
use plut_rules::gb115::Gb115;
use plut_rules::gb117::Gb117;
use plut_rules::gb118::Gb118;
use plut_rules::gb119::Gb119;
use plut_rules::gb120;
use plut_rules::gb906::Gb906;
use plut_rules::{FileCtx, Rule};
use plut_syntax::ParsedFile;

fn count(rule: &dyn Rule, source: &str) -> usize {
    count_with(rule, &[], source)
}

fn count_with(rule: &dyn Rule, dependencies: &[Dependency], source: &str) -> usize {
    let parsed = ParsedFile::parse(source).expect("case must parse");
    let file = SourceFile {
        path: "Case.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Case.server.luau".into(),
        instance_path: "ServerScriptService/Case".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &plut_taint::CallModel::EMPTY,
        dependencies,
    };
    rule.check(&ctx).len()
}

fn pair(rule: &dyn Rule, name: &str, guarded: &str, naked: &str) {
    assert_eq!(
        count(rule, guarded),
        0,
        "{name}: the guard did not silence it"
    );
    assert_eq!(count(rule, naked), 1, "{name}: the mutation did not fire");
}

#[test]
fn gb110_nan_guard() {
    pair(
        &Gb110,
        "NaN and infinity guard",
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tif amount ~= amount or math.abs(amount) == math.huge then return end\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tDataStore:SetAsync(\"key\", amount)\n\
         end)",
    );
}

#[test]
fn gb111_ownership_guard() {
    pair(
        &Gb111,
        "type, class and ownership",
        "Remote.OnServerEvent:Connect(function(player, item)\n\
         \tif typeof(item) ~= \"Instance\" or not item:IsA(\"BasePart\") or not item:IsDescendantOf(workspace.Drops) then return end\n\
         \titem:Destroy()\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, item)\n\
         \titem:Destroy()\n\
         end)",
    );
}

#[test]
fn gb112_cooldown_guard() {
    pair(
        &Gb112,
        "per-player cooldown",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tif os.clock() - cooldowns[player] < 1 then return end\n\
         \tDataStore:SetAsync(\"key\", 1)\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tDataStore:SetAsync(\"key\", 1)\n\
         end)",
    );
}

#[test]
fn gb113_lock_before_the_yield() {
    pair(
        &Gb113,
        "busy lock",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tlocal profile = Profiles[player]\n\
         \tif profile.Coins < 10 then return end\n\
         \tlocal busy = {}\n\
         \tbusy[player] = true\n\
         \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
         \tprofile.Coins -= 10\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tlocal profile = Profiles[player]\n\
         \tif profile.Coins < 10 then return end\n\
         \tMarketplaceService:UserOwnsGamePassAsync(player, 123)\n\
         \tprofile.Coins -= 10\n\
         end)",
    );
}

#[test]
fn gb114_utf8_and_length_guard() {
    pair(
        &Gb114,
        "utf8 and bounded length",
        "Remote.OnServerEvent:Connect(function(player, name)\n\
         \tif utf8.len(name) == nil or #name > 64 then return end\n\
         \tDataStore:SetAsync(\"key\", name)\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, name)\n\
         \tDataStore:SetAsync(\"key\", name)\n\
         end)",
    );
}

#[test]
fn gb115_server_attribute_instead_of_a_character_property() {
    pair(
        &Gb115,
        "server attribute",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tif player:GetAttribute(\"Stun\") then return end\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player)\n\
         \tif player.Character.Humanoid.WalkSpeed > 50 then return end\n\
         end)",
    );
}

#[test]
fn gb117_owner_guard() {
    pair(
        &Gb117,
        "vehicle owner",
        "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
         \tlocal vehicle = getVehicle(player)\n\
         \tif vehicle.Owner.Value ~= player then return end\n\
         \tprocess(data)\n\
         end)",
        "SmeersLightsHandler.OnServerEvent:Connect(function(player, data)\n\
         \tprocess(data)\n\
         end)",
    );
}

#[test]
fn gb118_ownership_guard() {
    pair(
        &Gb118,
        "selected item ownership",
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tif item.Owner.Value ~= player then return end\n\
         \titem:Destroy()\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \titem:Destroy()\n\
         end)",
    );
}

#[test]
fn gb111_trivial_is_a_guard_removal() {
    pair(
        &Gb111,
        "class narrowing",
        "Remote.OnServerEvent:Connect(function(player, item)\n\
         \tif typeof(item) ~= \"Instance\" or not item:IsA(\"BasePart\") or not item:IsDescendantOf(workspace.Drops) then return end\n\
         \titem:Destroy()\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, item)\n\
         \tif typeof(item) ~= \"Instance\" or not item:IsA(\"Instance\") or not item:IsDescendantOf(workspace.Drops) then return end\n\
         \titem:Destroy()\n\
         end)",
    );
}

#[test]
fn gb119_text_filter_removal() {
    pair(
        &Gb119,
        "TextService filter",
        "Remote.OnServerEvent:Connect(function(player, message)\n\
         \tlocal result = TextService:FilterStringAsync(message, player.UserId)\n\
         \tRemote:FireAllClients(result:GetNonChatStringForBroadcastAsync())\n\
         end)",
        "Remote.OnServerEvent:Connect(function(player, message)\n\
         \tlocal text = message\n\
         \tRemote:FireAllClients(text)\n\
         end)",
    );
}

#[test]
fn gb906_clamp_guard_removal() {
    let dependencies = [Dependency {
        name: "loleris/profileservice".to_owned(),
        version: None,
    }];
    let guarded = "Remote.OnServerEvent:Connect(function(player, amount)\n\
                   \tlocal profile = Profiles[player]\n\
                   \tprofile.Data.coins = math.clamp(amount, 0, 100)\n\
                   end)";
    let naked = "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tlocal profile = Profiles[player]\n\
                 \tprofile.Data.coins = amount\n\
                 end)";
    assert_eq!(count_with(&Gb906, &dependencies, guarded), 0);
    assert_eq!(count_with(&Gb906, &dependencies, naked), 1);
}

#[test]
fn gb120_configured_sanitizer_removal() {
    let guarded = support::fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tServices.handle(isValid(amount))\n\
         end)",
        "return {}",
    );
    let naked = support::fixture(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tServices.handle(amount)\n\
         end)",
        "return {}",
    );
    let switches = BTreeMap::from([("GB120".to_owned(), "on".to_owned())]);
    let guarded_model = TaintConfig {
        sinks: vec!["Services.handle".to_owned()],
        sanitizers: vec!["isValid".to_owned()],
        ..TaintConfig::default()
    };
    let naked_model = TaintConfig {
        sinks: vec!["Services.handle".to_owned()],
        ..TaintConfig::default()
    };
    assert_eq!(
        gb120::check_project(
            &guarded.project,
            &guarded.sources,
            &switches,
            &guarded_model
        )
        .len(),
        0
    );
    assert_eq!(
        gb120::check_project(&naked.project, &naked.sources, &switches, &naked_model).len(),
        1
    );
}
