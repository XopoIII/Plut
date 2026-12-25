use plut_syntax::ParsedFile;

use super::{
    PurchaseEvent, checks_purchase_flag, connections, grants, local_functions, remote_sends,
    server_handlers,
};
use crate::tokens::Significant;

fn parse(source: &str) -> ParsedFile {
    ParsedFile::parse(source).expect("fixture must parse")
}

#[test]
fn finds_a_direct_connection_and_its_callback() {
    let parsed = parse(
        "MarketplaceService.PromptProductPurchaseFinished:Connect(function(player, id, ok)\n\
             end)",
    );
    let tokens = Significant::new(&parsed);
    let found = connections(&tokens);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].event, PurchaseEvent::Product);
    assert!(found[0].callback.is_some());
}

#[test]
fn follows_service_and_signal_aliases() {
    let parsed = parse(
        "local MS = game:GetService(\"MarketplaceService\")\n\
             local finished = MS.PromptPurchaseFinished\n\
             finished:Connect(function(player, assetId, ok)\n\
             end)",
    );
    let tokens = Significant::new(&parsed);
    let found = connections(&tokens);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].event, PurchaseEvent::Purchase);
}

#[test]
fn ignores_an_unrelated_finished_signal() {
    let parsed = parse("Fake.PromptProductPurchaseFinished:Connect(function() end)");
    let tokens = Significant::new(&parsed);
    assert!(connections(&tokens).is_empty());
}

#[test]
fn finds_a_grant_in_a_local_helper() {
    let parsed = parse(
        "local function grant(player)\n\
             \tplayer.leaderstats.Coins.Value += 100\n\
             end\n\
             MarketplaceService.PromptProductPurchaseFinished:Connect(function(player)\n\
             \tgrant(player)\n\
             end)",
    );
    let tokens = Significant::new(&parsed);
    let functions = local_functions(&tokens);
    let found = connections(&tokens);
    let callback = found[0].callback.as_ref().expect("callback");
    assert!(grants(
        &tokens,
        callback.start,
        callback.end,
        &functions,
        &mut std::collections::BTreeSet::new(),
    ));
}

#[test]
fn finds_a_remote_send_in_a_callback() {
    let parsed = parse(
        "local remote = ReplicatedStorage.Buy\n\
             MarketplaceService.PromptProductPurchaseFinished:Connect(function(player, id, ok)\n\
             \tremote:FireServer(id)\n\
             end)",
    );
    let tokens = Significant::new(&parsed);
    let functions = local_functions(&tokens);
    let found = connections(&tokens);
    let callback = found[0].callback.as_ref().expect("callback");
    assert!(
        !remote_sends(
            &tokens,
            callback.start,
            callback.end,
            &functions,
            &mut std::collections::BTreeSet::new(),
        )
        .is_empty()
    );
}

#[test]
fn checks_the_gamepass_flag_in_a_condition() {
    let parsed = parse(
        "MarketplaceService.PromptGamePassPurchaseFinished:Connect(function(player, id, wasPurchased)\n\
             \tif not wasPurchased then return end\n\
             \tplayer.leaderstats.Coins.Value += 100\n\
             end)",
    );
    let tokens = Significant::new(&parsed);
    let found = connections(&tokens);
    let callback = found[0].callback.as_ref().expect("callback");
    assert!(checks_purchase_flag(&tokens, callback));

    let parsed = parse(
        "MarketplaceService.PromptGamePassPurchaseFinished:Connect(function(player, id, wasPurchased)\n\
             \tplayer.leaderstats.Coins.Value += 100\n\
             end)",
    );
    let tokens = Significant::new(&parsed);
    let found = connections(&tokens);
    let callback = found[0].callback.as_ref().expect("callback");
    assert!(!checks_purchase_flag(&tokens, callback));
}

#[test]
fn finds_a_server_handler_with_its_remote_key() {
    let parsed = parse(
        "local buy = ReplicatedStorage:WaitForChild(\"Buy\")\n\
             buy.OnServerEvent:Connect(function(player, productId)\n\
             \tplayer.leaderstats.Coins.Value += 100\n\
             end)",
    );
    let tokens = Significant::new(&parsed);
    let aliases = super::remote_aliases(&tokens);
    let found = server_handlers(&tokens, &aliases);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].key.as_deref(), Some("Buy"));
}
