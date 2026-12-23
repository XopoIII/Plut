use plut_core::{FileKind, RunContext, SourceFile};
use plut_syntax::ParsedFile;

use super::Gb119;
use crate::{FileCtx, Rule};

fn check(source: &str) -> usize {
    let parsed = ParsedFile::parse(source).expect("fixture must parse");
    let file = SourceFile {
        path: "Sign.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Sign.server.luau".into(),
        instance_path: "ServerScriptService/Sign".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &plut_taint::CallModel::EMPTY,
        dependencies: &[],
    };
    Gb119.check(&ctx).len()
}

#[test]
fn a_client_message_broadcast_to_everyone_is_reported() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tRemote:FireAllClients(message)\n\
             end)"
        ),
        1
    );
}

#[test]
fn a_client_message_sent_to_another_player_is_reported() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \totherEvent:FireClient(otherPlayer, message)\n\
             end)"
        ),
        1
    );
}

#[test]
fn a_client_message_sent_back_to_the_author_is_ignored() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tRemote:FireClient(player, message)\n\
             end)"
        ),
        0
    );
}

#[test]
fn an_alias_of_the_author_is_still_the_author() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tlocal target = player\n\
             \tRemote:FireClient(target, message)\n\
             end)"
        ),
        0
    );
}

#[test]
fn a_client_message_in_server_chat_is_reported() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tChat:Chat(player.Character.Head, message)\n\
             end)"
        ),
        1
    );
}

#[test]
fn a_server_surface_gui_text_write_is_reported() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tscript.Parent.Sign.SurfaceGui.TextLabel.Text = message\n\
             end)"
        ),
        1
    );
}

#[test]
fn a_player_gui_text_write_is_ignored() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tplayer.PlayerGui.ScreenGui.TextLabel.Text = message\n\
             end)"
        ),
        0
    );
}

#[test]
fn a_filtered_text_write_is_ignored() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tscript.Parent.Sign.SurfaceGui.TextLabel.Text = \
             TextService:FilterStringForBroadcast(message, player.UserId)\n\
             end)"
        ),
        0
    );
}

#[test]
fn a_filter_result_method_clears_the_text() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tlocal result = TextService:FilterStringAsync(message, player.UserId)\n\
             \tlocal safe = result:GetNonChatStringForBroadcastAsync()\n\
             \tRemote:FireAllClients(safe)\n\
             end)"
        ),
        0
    );
}

#[test]
fn the_raw_filter_result_is_not_a_filtered_string() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tlocal result = TextService:FilterStringAsync(message, player.UserId)\n\
             \tRemote:FireAllClients(result)\n\
             end)"
        ),
        0
    );
}

#[test]
fn a_pcall_that_returns_on_failure_is_ignored() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tlocal ok, result = pcall(function()\n\
             \t\treturn TextService:FilterStringAsync(message, player.UserId)\n\
             \tend)\n\
             \tif not ok then return end\n\
             \tRemote:FireAllClients(result:GetNonChatStringForBroadcastAsync())\n\
             end)"
        ),
        0
    );
}

#[test]
fn a_pcall_that_falls_back_to_the_raw_message_is_reported() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tlocal ok, result = pcall(function()\n\
             \t\treturn TextService:FilterStringAsync(message, player.UserId)\n\
             \tend)\n\
             \tif not ok then\n\
             \t\tRemote:FireAllClients(message)\n\
             \t\treturn\n\
             \tend\n\
             \tRemote:FireAllClients(result:GetNonChatStringForBroadcastAsync())\n\
             end)"
        ),
        1
    );
}

#[test]
fn an_or_fallback_mixes_filtered_and_raw_text() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, message)\n\
             \tlocal ok, result = pcall(function()\n\
             \t\treturn TextService:FilterStringAsync(message, player.UserId)\n\
             \tend)\n\
             \tlocal text = ok and result:GetNonChatStringForBroadcastAsync() or message\n\
             \tRemote:FireAllClients(text)\n\
             end)"
        ),
        1
    );
}

#[test]
fn a_constant_broadcast_is_ignored() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, key)\n\
             \tRemote:FireAllClients(\"Server restarting\")\n\
             end)"
        ),
        0
    );
}

#[test]
fn a_numeric_format_is_not_text() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tRemote:FireAllClients(string.format(\"%d\", amount))\n\
             end)"
        ),
        0
    );
}

#[test]
fn a_constant_table_lookup_remains_a_known_limit() {
    assert_eq!(
        check(
            "local Messages = { hello = \"Hello\" }\n\
             Remote.OnServerEvent:Connect(function(player, key)\n\
             \tRemote:FireAllClients(Messages[key])\n\
             end)"
        ),
        0
    );
}
