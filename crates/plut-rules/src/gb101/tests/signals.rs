//! Signal shapes: an aliased event, a one-shot handler and the message.

use super::{analyze, findings};

#[test]
fn follows_a_signal_kept_in_a_local() {
    assert_eq!(
        findings(
            "local signal = Remote.OnServerEvent\n\
             signal:Connect(function(player, amount)\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_on_a_one_shot_handler() {
    assert_eq!(
        findings(
            "Remote.OnServerEvent:Once(function(player, amount)\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end)"
        ),
        1
    );
}

#[test]
fn the_message_names_the_client_value_not_the_write_target() {
    let messages: Vec<String> = analyze(
        "Remote.OnServerEvent:Connect(function(player, price)\n\
         \tlocal coins = player.leaderstats.Coins\n\
         \tcoins.Value = coins.Value - price\n\
         end)",
    )
    .into_iter()
    .map(|finding| finding.message)
    .collect();

    assert_eq!(messages.len(), 1, "{messages:#?}");
    assert!(
        messages[0].contains("'price'"),
        "the message should name the client value, got {}",
        messages[0]
    );
}
