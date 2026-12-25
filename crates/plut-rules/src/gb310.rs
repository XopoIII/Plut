//! `GB310`: a `Prompt*PurchaseFinished` event is treated as proof of a purchase.
//!
//! Roblox fires these events when a purchase prompt closes, not when money changed hands.
//! On the server, developer products belong to `ProcessReceipt` / `BindReceiptHandler`, and
//! assets, passes and subscriptions have their own ownership or status checks. On the
//! client the signal can simply be fired by an exploiter, so forwarding its result to the
//! server is a purchase claim the client can forge.
//!
//! Only callbacks that grant state or send a remote are reported. Logging, analytics and UI
//! updates are ignored.

use std::collections::BTreeSet;

use plut_core::{Finding, RunContext, Severity};

use crate::marketplace::{
    checks_purchase_flag, connections, grants, local_functions, remote_sends,
};
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB310",
    name: "purchase-finished-trusted",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(807),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER.union(ContextMask::CLIENT),
    summary: "a purchase prompt finished event is treated as proof of purchase",
    default_enabled: true,
};

/// Reports purchase prompt handlers that grant state or report the purchase to the server.
#[derive(Debug)]
pub struct Gb310;

impl Rule for Gb310 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let functions = local_functions(&tokens);
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();

        for connection in connections(&tokens) {
            let Some(callback) = connection.callback.as_ref() else {
                continue;
            };
            let mut visited = BTreeSet::new();

            let finding = if ctx.file.run_context == RunContext::Client {
                report_client(
                    ctx,
                    &tokens,
                    &functions,
                    &connection,
                    callback,
                    &mut visited,
                )
            } else {
                report_server(
                    ctx,
                    &tokens,
                    &functions,
                    &connection,
                    callback,
                    &mut visited,
                )
            };
            if let Some(item) = finding
                && seen.insert(item.span.start)
            {
                out.push(item);
            }
        }

        out
    }
}

fn report_client(
    ctx: &FileCtx<'_>,
    tokens: &Significant<'_>,
    functions: &std::collections::BTreeMap<String, crate::marketplace::Function>,
    connection: &crate::marketplace::Connection,
    callback: &crate::marketplace::Callback,
    visited: &mut BTreeSet<String>,
) -> Option<Finding> {
    let sends = remote_sends(tokens, callback.start, callback.end, functions, visited);
    if sends.is_empty() {
        return None;
    }
    let event = connection.event;
    let span = tokens.span(connection.event_index, callback.end)?;
    Some(with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!(
                "client code reports {} to the server; the signal and its arguments can be forged",
                event.name()
            ),
            Some(format!(
                "{} A LocalScript can be made to fire the purchase-finished signal with a \
                 forged result.",
                event.remediation()
            )),
        ),
        "The client owns the prompt-finished signal: an exploiter fires it and the remote \
         with isPurchased = true without paying.",
        event.remediation(),
    ))
}

fn report_server(
    ctx: &FileCtx<'_>,
    tokens: &Significant<'_>,
    functions: &std::collections::BTreeMap<String, crate::marketplace::Function>,
    connection: &crate::marketplace::Connection,
    callback: &crate::marketplace::Callback,
    visited: &mut BTreeSet<String>,
) -> Option<Finding> {
    if !grants(tokens, callback.start, callback.end, functions, visited) {
        return None;
    }
    let event = connection.event;
    if event.server_outcome_with_flag() && checks_purchase_flag(tokens, callback) {
        return None;
    }
    let span = tokens.span(connection.event_index, callback.end)?;
    let message = if event.server_outcome_with_flag() {
        format!(
            "the server grants value from {} without checking the purchase flag",
            event.name()
        )
    } else {
        format!(
            "the server grants value from {}; a closed prompt is not proof of purchase",
            event.name()
        )
    };
    Some(with_remediation(
        finding(
            &META,
            ctx,
            span,
            message,
            Some(event.remediation().to_owned()),
        ),
        "The prompt-finished event only reports that the purchase prompt closed; it is not a \
         receipt and can be true even when the purchase did not complete.",
        event.remediation(),
    ))
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb310;
    use crate::{FileCtx, Rule};

    fn check(source: &str, context: RunContext) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Marketplace.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Marketplace.server.luau".into(),
            instance_path: "ServerScriptService/Marketplace".to_owned(),
            class_name: if context == RunContext::Client {
                "LocalScript".to_owned()
            } else {
                "Script".to_owned()
            },
            run_context: context,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb310.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_product_purchase_grant() {
        assert_eq!(
            check(
                "MarketplaceService.PromptProductPurchaseFinished:Connect(function(player, productId, wasPurchased)\n\
                 \tif wasPurchased then\n\
                 \t\tplayer.leaderstats.Coins.Value += 100\n\
                 \tend\n\
                 end)",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_purchase_finished_grant_in_a_server_script() {
        assert_eq!(
            check(
                "MarketplaceService.PromptPurchaseFinished:Connect(function(player, assetId, isPurchased)\n\
                 \tif isPurchased then\n\
                 \t\tplayer.leaderstats.Coins.Value += 50\n\
                 \tend\n\
                 end)",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn fires_through_a_service_alias() {
        assert_eq!(
            check(
                "local MS = game:GetService(\"MarketplaceService\")\n\
                 MS.PromptProductPurchaseFinished:Connect(function(player, productId, isPurchased)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end)",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn fires_through_a_signal_alias() {
        assert_eq!(
            check(
                "local MS = game:GetService(\"MarketplaceService\")\n\
                 local finished = MS.PromptPurchaseFinished\n\
                 finished:Connect(function(player, assetId, isPurchased)\n\
                 \tplayer.leaderstats.Coins.Value += 50\n\
                 end)",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn fires_through_a_named_callback() {
        assert_eq!(
            check(
                "local function onFinished(player, productId, isPurchased)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end\n\
                 MarketplaceService.PromptProductPurchaseFinished:Connect(onFinished)",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn fires_through_a_local_grant_helper() {
        assert_eq!(
            check(
                "local function grant(player)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end\n\
                 MarketplaceService.PromptProductPurchaseFinished:Connect(function(player)\n\
                 \tgrant(player)\n\
                 end)",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn ignores_an_analytics_only_handler() {
        assert_eq!(
            check(
                "MarketplaceService.PromptProductPurchaseFinished:Connect(function(player, productId, wasPurchased)\n\
                 \tprint(player.Name, productId, wasPurchased)\n\
                 end)",
                RunContext::Server
            ),
            0
        );
    }

    #[test]
    fn allows_a_server_gamepass_handler_that_checks_the_flag() {
        assert_eq!(
            check(
                "MarketplaceService.PromptGamePassPurchaseFinished:Connect(function(player, gamePassId, wasPurchased)\n\
                 \tif not wasPurchased then return end\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end)",
                RunContext::Server
            ),
            0
        );
    }

    #[test]
    fn allows_a_server_gamepass_handler_with_an_inline_flag_check() {
        assert_eq!(
            check(
                "MarketplaceService.PromptGamePassPurchaseFinished:Connect(function(player, gamePassId, wasPurchased)\n\
                 \tif wasPurchased then\n\
                 \t\tplayer.leaderstats.Coins.Value += 100\n\
                 \tend\n\
                 end)",
                RunContext::Server
            ),
            0
        );
    }

    #[test]
    fn fires_on_a_subscription_prompt_grant() {
        assert_eq!(
            check(
                "MarketplaceService.PromptSubscriptionPurchaseFinished:Connect(function(player, subscriptionId, didTryPurchasing)\n\
                 \tif didTryPurchasing then\n\
                 \t\tplayer.leaderstats.Coins.Value += 100\n\
                 \tend\n\
                 end)",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_bundle_prompt_grant() {
        assert_eq!(
            check(
                "MarketplaceService.PromptBundlePurchaseFinished:Connect(function(player, bundleId, wasPurchased)\n\
                 \tif wasPurchased then\n\
                 \t\tplayer.leaderstats.Coins.Value += 100\n\
                 \tend\n\
                 end)",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_server_gamepass_grant_without_the_flag() {
        assert_eq!(
            check(
                "MarketplaceService.PromptGamePassPurchaseFinished:Connect(function(player, gamePassId, wasPurchased)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end)",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_client_purchase_report() {
        assert_eq!(
            check(
                "MarketplaceService.PromptProductPurchaseFinished:Connect(function(_, productId, wasPurchased)\n\
                 \tif wasPurchased then\n\
                 \t\tbuyRemote:FireServer(productId)\n\
                 \tend\n\
                 end)",
                RunContext::Client
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_client_gamepass_remote_invoke() {
        assert_eq!(
            check(
                "MarketplaceService.PromptGamePassPurchaseFinished:Connect(function(_, gamePassId, wasPurchased)\n\
                 \tif wasPurchased then\n\
                 \t\tbuyRemote:InvokeServer(gamePassId)\n\
                 \tend\n\
                 end)",
                RunContext::Client
            ),
            1
        );
    }

    #[test]
    fn ignores_client_ui_that_only_updates_the_screen() {
        assert_eq!(
            check(
                "MarketplaceService.PromptProductPurchaseFinished:Connect(function(_, productId, wasPurchased)\n\
                 \tlabel.Text = if wasPurchased then \"Thanks\" else \"Maybe later\"\n\
                 end)",
                RunContext::Client
            ),
            0
        );
    }
}
