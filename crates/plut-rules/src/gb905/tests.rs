use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_core::{Dependency, FileKind, ModelSource, Project, RunContext, SourceFile};
use plut_syntax::{LexedFile, ParsedFile};

use super::{Gb905, check};
use crate::{FileCtx, Rule};

fn keepblox() -> Vec<Dependency> {
    vec![Dependency {
        name: "xopoiii/keepblox".to_owned(),
        version: Some("0.11.0".to_owned()),
    }]
}

fn check_file(source: &str) -> usize {
    let dependencies = keepblox();
    let parsed = ParsedFile::parse(source).expect("fixture must parse");
    let file = SourceFile {
        path: "Wallet.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Wallet.server.luau".into(),
        instance_path: "ServerScriptService/Wallet".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &plut_taint::CallModel::EMPTY,
        dependencies: &dependencies,
    };
    Gb905.check(&ctx).len()
}

fn module(path: &str, context: RunContext, source: &str) -> (SourceFile, LexedFile) {
    let relative = PathBuf::from(path);
    let file = SourceFile {
        path: PathBuf::from("/project").join(&relative),
        relative,
        kind: FileKind::Luau,
        instance_path: String::new(),
        class_name: "ModuleScript".to_owned(),
        run_context: context,
    };
    let parsed = ParsedFile::parse(source).expect("fixture must parse");
    (file, parsed.lexed())
}

fn check_project(sources: Vec<(SourceFile, LexedFile)>, with_keepblox: bool) -> usize {
    let project = Project {
        root: PathBuf::from("/project"),
        files: sources.iter().map(|(file, _)| file.clone()).collect(),
        generated: 0,
        dependencies: if with_keepblox {
            keepblox()
        } else {
            Vec::new()
        },
        aliases: Vec::new(),
        model: ModelSource::Suffixes,
        notes: Vec::new(),
    };
    let switches = BTreeMap::from([("GB905".to_owned(), "on".to_owned())]);
    check(&project, &sources, &switches).len()
}

#[test]
fn fires_on_a_compound_write() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \tprofile.Data.coins += amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_through_an_alias() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \tlocal data = profile.Data\n\
             \tdata.coins = amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_on_an_index_write() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \tprofile.Data[player.UserId] = amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn ignores_a_clamped_value() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \tprofile.Data.coins = math.clamp(amount, 0, 100)\n\
             end)"
        ),
        0
    );
}

#[test]
fn ignores_a_server_constant() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tlocal profile = Profiles[player]\n\
             \tprofile.Data.coins = 5\n\
             end)"
        ),
        0
    );
}

#[test]
fn ignores_a_guarded_write() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \tif amount < 0 or amount > 100 then return end\n\
             \tprofile.Data.coins = amount\n\
             end)"
        ),
        0
    );
}

#[test]
fn tonumber_is_not_a_bound() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \tprofile.Data.coins = tonumber(amount)\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_on_table_insert() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \ttable.insert(profile.Data, amount)\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_when_profile_data_is_passed_to_a_writer() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \tSave.write(profile.Data, amount)\n\
             end)"
        ),
        1
    );
}

#[test]
fn ignores_profile_data_passed_to_a_reader() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal profile = Profiles[player]\n\
             \tlocal copy = Save.read(profile.Data, amount)\n\
             end)"
        ),
        0
    );
}

#[test]
fn ignores_a_writer_with_a_server_value() {
    assert_eq!(
        check_file(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tlocal profile = Profiles[player]\n\
             \tSave.write(profile.Data, 5)\n\
             end)"
        ),
        0
    );
}

#[test]
fn ignores_a_project_without_keepblox() {
    let parsed = ParsedFile::parse(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tlocal profile = Profiles[player]\n\
         \tprofile.Data.coins = amount\n\
         end)",
    )
    .expect("fixture must parse");
    let file = SourceFile {
        path: "Wallet.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Wallet.server.luau".into(),
        instance_path: String::new(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &plut_taint::CallModel::EMPTY,
        dependencies: &[],
    };
    assert!(Gb905.check(&ctx).is_empty());
}

#[test]
fn follows_a_client_value_into_a_required_module() {
    assert_eq!(
        check_project(
            vec![
                module(
                    "src/server/Main.server.luau",
                    RunContext::Server,
                    "local Wallet = require(script.Parent.Wallet)\n\
                     Remote.OnServerEvent:Connect(function(player, amount)\n\
                     \tWallet.add(player, amount)\n\
                     end)",
                ),
                module(
                    "src/server/Wallet.luau",
                    RunContext::Shared,
                    "local Wallet = {}\n\
                     function Wallet.add(player, amount)\n\
                     \tlocal profile = Profiles[player]\n\
                     \tprofile.Data.coins += amount\n\
                     end\n\
                     return Wallet",
                ),
            ],
            true
        ),
        1
    );
}

#[test]
fn ignores_a_module_write_without_a_client_value() {
    assert_eq!(
        check_project(
            vec![
                module(
                    "src/server/Main.server.luau",
                    RunContext::Server,
                    "local Wallet = require(script.Parent.Wallet)\n\
                     Remote.OnServerEvent:Connect(function(player)\n\
                     \tWallet.add(player, 5)\n\
                     end)",
                ),
                module(
                    "src/server/Wallet.luau",
                    RunContext::Shared,
                    "local Wallet = {}\n\
                     function Wallet.add(player, amount)\n\
                     \tlocal profile = Profiles[player]\n\
                     \tprofile.Data.coins += amount\n\
                     end\n\
                     return Wallet",
                ),
            ],
            true
        ),
        0
    );
}

#[test]
fn ignores_a_module_write_with_a_bound() {
    assert_eq!(
        check_project(
            vec![
                module(
                    "src/server/Main.server.luau",
                    RunContext::Server,
                    "local Wallet = require(script.Parent.Wallet)\n\
                     Remote.OnServerEvent:Connect(function(player, amount)\n\
                     \tWallet.add(player, amount)\n\
                     end)",
                ),
                module(
                    "src/server/Wallet.luau",
                    RunContext::Shared,
                    "local Wallet = {}\n\
                     function Wallet.add(player, amount)\n\
                     \tlocal profile = Profiles[player]\n\
                     \tprofile.Data.coins += math.clamp(amount, 0, 100)\n\
                     end\n\
                     return Wallet",
                ),
            ],
            true
        ),
        0
    );
}
