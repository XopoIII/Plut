//! `GB309`: a `ProcessReceipt` handler grants without a purchase-id check.
//!
//! Roblox can call `ProcessReceipt` more than once for the same purchase, and it can call
//! it again after a server crash. A handler that grants on every call gives the product
//! away twice. The guard is the purchase id: a handler that never names it has no visible
//! way to be idempotent.
//!
//! This is deliberately conservative. If the file mentions a purchase id anywhere, or the
//! handler does not write state or tell a client, it says nothing.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::block_end;
use crate::gb901::depends_on_keepblox;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB309",
    name: "process-receipt-not-idempotent",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(362),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a ProcessReceipt handler grants without checking the purchase id",
    default_enabled: false,
};

/// Reports a direct receipt handler that grants and never names the purchase id.
#[derive(Debug)]
pub struct Gb309;

impl Rule for Gb309 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) || depends_on_keepblox(ctx) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        // A helper in the same file may own the check; if a receipt id is named anywhere,
        // the rule has nothing to say.
        if (0..tokens.len()).any(|index| {
            tokens.identifier_at(index).is_some_and(|name| {
                ["purchaseId", "transferRequestId", "receiptId"]
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known))
            })
        }) {
            return Vec::new();
        }

        let mut out = Vec::new();

        for handler in handlers(&tokens) {
            if !grants(&tokens, handler.body_start, handler.body_end) {
                continue;
            }

            let Some(span) = tokens.span(handler.start, handler.body_end) else {
                continue;
            };
            let (message, help) = if handler.kind == HandlerKind::BindReceiptHandler {
                (
                    "this BindReceiptHandler callback never checks the receipt id".to_owned(),
                    "Record the receipt id (PurchaseId or TransferRequestId) before granting. \
                     Roblox can call the callback again for the same receipt.",
                )
            } else {
                (
                    "this ProcessReceipt handler never checks the purchase id".to_owned(),
                    "Record the purchase id before granting, or use a store that does it. \
                     Roblox can call the handler again for the same receipt.",
                )
            };

            out.push(finding(&META, ctx, span, message, Some(help.to_owned())));
        }

        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandlerKind {
    ProcessReceipt,
    BindReceiptHandler,
}

struct ReceiptHandler {
    kind: HandlerKind,
    start: usize,
    body_start: usize,
    body_end: usize,
}

/// Both receipt callback shapes: `ProcessReceipt = function(...)` and
/// `BindReceiptHandler(Enum.ReceiptType.DeveloperProduct, function(...))`.
fn handlers(tokens: &Significant<'_>) -> Vec<ReceiptHandler> {
    let mut out = Vec::new();

    for index in 0..tokens.len() {
        if tokens.identifier(index, "ProcessReceipt")
            && tokens.symbol(index + 1, Symbol::Equal)
            && tokens.symbol(index + 2, Symbol::Function)
            && let Some(body) = function_body(tokens, index + 2)
        {
            out.push(ReceiptHandler {
                kind: HandlerKind::ProcessReceipt,
                start: index,
                body_start: body.0,
                body_end: body.1,
            });
        }

        if tokens.identifier(index, "BindReceiptHandler")
            && tokens.symbol(index + 1, Symbol::LeftParen)
            && let Some(close) = tokens.closing_paren(index + 1)
            && let Some(argument) = argument_ranges(tokens, index + 1, close).get(1).copied()
            && let Some(body) = callback_body(tokens, argument.0, argument.1)
        {
            out.push(ReceiptHandler {
                kind: HandlerKind::BindReceiptHandler,
                start: index,
                body_start: body.0,
                body_end: body.1,
            });
        }
    }

    out
}

fn function_body(tokens: &Significant<'_>, function: usize) -> Option<(usize, usize)> {
    let open = (function + 1..tokens.len())
        .take(16)
        .find(|token| tokens.symbol(*token, Symbol::LeftParen))?;
    let close = tokens.closing_paren(open)?;
    let start = close + 1;
    Some((start, block_end(tokens, start)?))
}

fn callback_body(tokens: &Significant<'_>, from: usize, to: usize) -> Option<(usize, usize)> {
    if tokens.symbol(from, Symbol::Function) {
        return function_body(tokens, from);
    }
    if from == to
        && let Some(name) = tokens.identifier_at(from)
    {
        return crate::gb101::handler::definition(tokens, name)
            .and_then(|open| tokens.closing_paren(open).map(|close| close + 1))
            .and_then(|start| Some((start, block_end(tokens, start)?)));
    }
    None
}

fn argument_ranges(tokens: &Significant<'_>, open: usize, close: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = open + 1;

    for token in open + 1..=close {
        if token == close {
            break;
        }
        if tokens.symbol(token, Symbol::LeftParen)
            || tokens.symbol(token, Symbol::LeftBrace)
            || tokens.symbol(token, Symbol::LeftBracket)
        {
            depth += 1;
        } else if tokens.symbol(token, Symbol::RightParen)
            || tokens.symbol(token, Symbol::RightBrace)
            || tokens.symbol(token, Symbol::RightBracket)
        {
            depth = depth.saturating_sub(1);
        } else if tokens.symbol(token, Symbol::Comma) && depth == 0 {
            if start < token {
                out.push((start, token - 1));
            }
            start = token + 1;
        }
    }
    if start < close {
        out.push((start, close - 1));
    }

    out
}

/// Whether the body writes state or tells a client, which is what a grant looks like.
fn grants(tokens: &Significant<'_>, start: usize, end: usize) -> bool {
    for index in start..end {
        if tokens.symbol(index, Symbol::Dot)
            && tokens.identifier(index + 1, "Value")
            && is_assignment(tokens, index + 2)
        {
            return true;
        }
        if tokens.identifier(index, "SetAsync")
            || tokens.identifier(index, "UpdateAsync")
            || tokens.identifier(index, "IncrementAsync")
            || tokens.identifier(index, "FireClient")
            || tokens.identifier(index, "FireAllClients")
        {
            return true;
        }
    }

    false
}

fn is_assignment(tokens: &Significant<'_>, index: usize) -> bool {
    [
        Symbol::Equal,
        Symbol::PlusEqual,
        Symbol::MinusEqual,
        Symbol::StarEqual,
        Symbol::SlashEqual,
    ]
    .iter()
    .any(|symbol| tokens.symbol(index, *symbol))
}

#[cfg(test)]
mod tests {
    use plut_core::{Dependency, FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb309;
    use crate::{FileCtx, Rule};

    fn check(source: &str, with_keepblox: bool) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Purchases.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Purchases.server.luau".into(),
            instance_path: "ServerScriptService/Purchases".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let dependencies = if with_keepblox {
            vec![Dependency {
                name: "xopoiii/keepblox".to_owned(),
                version: Some("0.11.0".to_owned()),
            }]
        } else {
            Vec::new()
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &dependencies,
        };
        Gb309.check(&ctx).len()
    }

    #[test]
    fn fires_when_a_grant_never_checks_the_id() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \tlocal player = Players:GetPlayerByUserId(receipt.PlayerId)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 \treturn Enum.ProductPurchaseDecision.PurchaseGranted\n\
                 end",
                false
            ),
            1
        );
    }

    #[test]
    fn ignores_a_handler_that_names_the_purchase_id() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \tif Receipts[receipt.PurchaseId] then return end\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end",
                false
            ),
            0
        );
    }

    #[test]
    fn ignores_a_handler_that_grants_nothing() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \tprint(receipt.ProductId)\n\
                 end",
                false
            ),
            0
        );
    }

    #[test]
    fn ignores_a_keepblox_project() {
        assert_eq!(
            check(
                "MarketplaceService.ProcessReceipt = function(receipt)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end",
                true
            ),
            0
        );
    }

    #[test]
    fn fires_on_a_bind_receipt_handler_without_the_receipt_id() {
        assert_eq!(
            check(
                "MarketplaceService:BindReceiptHandler(Enum.ReceiptType.DeveloperProduct, function(receipt)\n\
                 \tlocal player = Players:GetPlayerByUserId(receipt.PlayerId)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 \treturn Enum.ReceiptDecision.Processed\n\
                 end)",
                false
            ),
            1
        );
    }

    #[test]
    fn fires_on_a_named_bind_receipt_callback() {
        assert_eq!(
            check(
                "local function onReceipt(receipt)\n\
                 \tlocal player = Players:GetPlayerByUserId(receipt.PlayerId)\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end\n\
                 MarketplaceService:BindReceiptHandler(Enum.ReceiptType.DeveloperProduct, onReceipt)",
                false
            ),
            1
        );
    }

    #[test]
    fn ignores_a_bind_receipt_handler_that_checks_the_purchase_id() {
        assert_eq!(
            check(
                "MarketplaceService:BindReceiptHandler(Enum.ReceiptType.DeveloperProduct, function(receipt)\n\
                 \tif Receipts[receipt.PurchaseId] then return Enum.ReceiptDecision.Processed end\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 \treturn Enum.ReceiptDecision.Processed\n\
                 end)",
                false
            ),
            0
        );
    }

    #[test]
    fn ignores_a_transfer_bind_receipt_handler_that_checks_the_transfer_id() {
        assert_eq!(
            check(
                "MarketplaceService:BindReceiptHandler(Enum.ReceiptType.RobuxTransferSender, function(receipt)\n\
                 \tif Receipts[receipt.TransferRequestId] then return end\n\
                 \tplayer.leaderstats.Coins.Value += 100\n\
                 end)",
                false
            ),
            0
        );
    }
}
