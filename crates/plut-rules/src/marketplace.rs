//! Purchase prompt events and grant detection shared by the marketplace rules
//! (`GB310`, `GB311`).
//!
//! Roblox fires several `Prompt*PurchaseFinished` signals when a purchase prompt closes.
//! A closed prompt is not proof that a purchase completed: developer products must be
//! granted from `ProcessReceipt` / `BindReceiptHandler`, game passes have a server-side
//! `wasPurchased` flag, and subscriptions are confirmed through the subscription state.
//! The helpers here find those signal connections, resolve aliases of the service and
//! the signal, and look for grant sinks in the callback and the local helpers it calls.

use std::collections::{BTreeMap, BTreeSet};

use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::{block_end, definition, parameters};
use crate::gb101::scan::open_paren_before;
use crate::tokens::Significant;

/// A purchase prompt event that reports the prompt closing rather than a completed sell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum PurchaseEvent {
    /// `PromptProductPurchaseFinished`: developer products belong to `ProcessReceipt`.
    Product,
    /// `PromptPurchaseFinished`: asset purchases need an ownership check.
    Purchase,
    /// `PromptGamePassPurchaseFinished`: only trusted on the server with `wasPurchased`.
    GamePass,
    /// `PromptBundlePurchaseFinished`: verify `PlayerOwnsBundleAsync`.
    Bundle,
    /// `PromptBulkPurchaseFinished`: verify each purchased product.
    Bulk,
    /// `PromptRobloxSubscriptionPurchaseFinished`: verify the subscription property.
    RobloxSubscription,
    /// `PromptSubscriptionPurchaseFinished`: verify the subscription status.
    Subscription,
}

impl PurchaseEvent {
    /// Map a `MarketplaceService` event name to the prompt event.
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "PromptProductPurchaseFinished" => Some(Self::Product),
            "PromptPurchaseFinished" => Some(Self::Purchase),
            "PromptGamePassPurchaseFinished" => Some(Self::GamePass),
            "PromptBundlePurchaseFinished" => Some(Self::Bundle),
            "PromptBulkPurchaseFinished" => Some(Self::Bulk),
            "PromptRobloxSubscriptionPurchaseFinished" => Some(Self::RobloxSubscription),
            "PromptSubscriptionPurchaseFinished" => Some(Self::Subscription),
            _ => None,
        }
    }

    /// The `MarketplaceService` event name.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Product => "PromptProductPurchaseFinished",
            Self::Purchase => "PromptPurchaseFinished",
            Self::GamePass => "PromptGamePassPurchaseFinished",
            Self::Bundle => "PromptBundlePurchaseFinished",
            Self::Bulk => "PromptBulkPurchaseFinished",
            Self::RobloxSubscription => "PromptRobloxSubscriptionPurchaseFinished",
            Self::Subscription => "PromptSubscriptionPurchaseFinished",
        }
    }

    /// Whether a server-side listener is the documented source of the final outcome when
    /// it checks the purchase flag. Only the game pass event documents this.
    pub(crate) const fn server_outcome_with_flag(self) -> bool {
        matches!(self, Self::GamePass)
    }

    /// The server-side way to confirm this purchase instead of trusting the prompt event.
    pub(crate) const fn remediation(self) -> &'static str {
        match self {
            Self::Product => {
                "Grant developer products from MarketplaceService.ProcessReceipt or \
                 BindReceiptHandler with ReceiptType.DeveloperProduct, keyed by PurchaseId."
            }
            Self::Purchase | Self::Bundle | Self::Bulk => {
                "Verify ownership on the server with PlayerOwnsAssetAsync, PlayerOwnsBundleAsync \
                 or the ownership method for the product before granting anything."
            }
            Self::GamePass => {
                "Check the purchase flag (wasPurchased) and grant only when it is true, or verify \
                 with UserOwnsGamePassAsync on the server."
            }
            Self::RobloxSubscription | Self::Subscription => {
                "Confirm the subscription on the server through Player.HasRobloxSubscription, \
                 UserSubscriptionStatusChanged or GetUserSubscriptionStatusAsync before granting."
            }
        }
    }
}

/// A local function body by token range.
#[derive(Debug, Clone)]
pub(crate) struct Function {
    /// First body token after the parameter list.
    pub start: usize,
    /// The closing `end` token.
    pub end: usize,
}

/// A callback passed to `Connect`, `Once` or `OnServerInvoke`.
#[derive(Debug, Clone)]
pub(crate) struct Callback {
    /// First body token after the parameter list.
    pub start: usize,
    /// The closing `end` token.
    pub end: usize,
    /// Parameter names, including the `...` marker.
    pub params: Vec<String>,
}

/// One connection to a purchase prompt event.
#[derive(Debug, Clone)]
pub(crate) struct Connection {
    /// The prompt event being connected.
    pub event: PurchaseEvent,
    /// Token index of the event name (or the local signal alias).
    pub event_index: usize,
    /// The callback body, when it is an anonymous or local function.
    pub callback: Option<Callback>,
}

/// A server handler of a remote the client may use to report a purchase.
#[derive(Debug, Clone)]
pub(crate) struct ServerHandler {
    /// The resolved remote name, when it can be read from the file.
    pub key: Option<String>,
    /// The callback body.
    pub callback: Callback,
    /// First token of the handler connection for the finding span.
    pub span_start: usize,
}

/// Every purchase prompt connection in the file, including service and signal aliases.
pub(crate) fn connections(tokens: &Significant<'_>) -> Vec<Connection> {
    let services = marketplace_aliases(tokens);
    let signals = signal_aliases(tokens, &services);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for index in 0..tokens.len() {
        let Some(name) = tokens.identifier_at(index) else {
            continue;
        };
        let event = if let Some(event) = PurchaseEvent::from_name(name)
            && event_expression(tokens, index, &services)
        {
            Some(event)
        } else if let Some(event) = signals.get(name).copied()
            && is_bare_identifier(tokens, index)
        {
            Some(event)
        } else {
            None
        };
        let Some(event) = event else {
            continue;
        };
        if !is_connect_call(tokens, index) {
            continue;
        }
        let callback = callback_from_expression(tokens, index + 4);
        let dedupe = callback.as_ref().map_or(index, |body| body.start);
        if !seen.insert(dedupe) {
            continue;
        }
        out.push(Connection {
            event,
            event_index: index,
            callback,
        });
    }

    out
}

/// Whether `Connect` or `Once` follows an event expression at `index`.
fn is_connect_call(tokens: &Significant<'_>, index: usize) -> bool {
    (tokens.symbol(index + 1, Symbol::Colon) || tokens.symbol(index + 1, Symbol::Dot))
        && (tokens.identifier(index + 2, "Connect") || tokens.identifier(index + 2, "Once"))
        && tokens.symbol(index + 3, Symbol::LeftParen)
}

fn is_bare_identifier(tokens: &Significant<'_>, index: usize) -> bool {
    index == 0
        || !(tokens.symbol(index - 1, Symbol::Dot) || tokens.symbol(index - 1, Symbol::Colon))
}

/// Names that hold `MarketplaceService`, from `GetService` or a direct assignment.
fn marketplace_aliases(tokens: &Significant<'_>) -> BTreeSet<String> {
    let mut aliases = BTreeSet::from(["MarketplaceService".to_owned()]);

    for index in 0..tokens.len() {
        if !tokens.symbol(index, Symbol::Local) || tokens.symbol(index + 1, Symbol::Function) {
            continue;
        }
        let Some(name) = tokens.identifier_at(index + 1) else {
            continue;
        };
        let end = tokens.statement_end(index);
        let Some(equal) = (index + 2..=end).find(|token| tokens.symbol(*token, Symbol::Equal))
        else {
            continue;
        };
        if references_marketplace(tokens, equal + 1, end) {
            aliases.insert(name.to_owned());
        }
    }

    aliases
}

fn references_marketplace(tokens: &Significant<'_>, from: usize, to: usize) -> bool {
    (from..=to).any(|index| tokens.identifier(index, "MarketplaceService"))
        || (from..to).any(|index| {
            tokens.identifier(index, "GetService")
                && tokens.symbol(index + 1, Symbol::LeftParen)
                && tokens.string_literal_text(index + 2) == Some("MarketplaceService")
        })
}

/// Local aliases of purchase events, such as `local finished = MarketplaceService.Prompt...`.
fn signal_aliases(
    tokens: &Significant<'_>,
    services: &BTreeSet<String>,
) -> BTreeMap<String, PurchaseEvent> {
    let mut aliases = BTreeMap::new();

    for index in 0..tokens.len() {
        if !tokens.symbol(index, Symbol::Local) || tokens.symbol(index + 1, Symbol::Function) {
            continue;
        }
        let Some(name) = tokens.identifier_at(index + 1) else {
            continue;
        };
        let end = tokens.statement_end(index);
        let Some(equal) = (index + 2..=end).find(|token| tokens.symbol(*token, Symbol::Equal))
        else {
            continue;
        };
        if let Some(event) = (equal + 1..=end).find_map(|at| {
            let event = PurchaseEvent::from_name(tokens.identifier_at(at)?)?;
            event_expression(tokens, at, services).then_some(event)
        }) {
            aliases.insert(name.to_owned(), event);
        }
    }

    aliases
}

/// Whether the event name at `index` is a field of `MarketplaceService`.
fn event_expression(tokens: &Significant<'_>, index: usize, services: &BTreeSet<String>) -> bool {
    if !tokens.symbol(index.saturating_sub(1), Symbol::Dot) {
        return false;
    }
    receiver_is_marketplace(tokens, index.saturating_sub(2), services)
}

fn receiver_is_marketplace(
    tokens: &Significant<'_>,
    end: usize,
    services: &BTreeSet<String>,
) -> bool {
    if let Some(name) = tokens.identifier_at(end)
        && services.contains(name)
    {
        return true;
    }
    if !tokens.symbol(end, Symbol::RightParen) {
        return false;
    }
    let Some(open) = open_paren_before(tokens, end) else {
        return false;
    };
    open >= 1
        && tokens.identifier(open - 1, "GetService")
        && tokens.string_literal_text(open + 1) == Some("MarketplaceService")
}

/// The callback expression starting at the first argument token.
pub(super) fn callback_from_expression(
    tokens: &Significant<'_>,
    argument: usize,
) -> Option<Callback> {
    let open = if tokens.symbol(argument, Symbol::Function) {
        (argument + 1..tokens.len())
            .take(6)
            .find(|index| tokens.symbol(*index, Symbol::LeftParen))?
    } else {
        let name = tokens.identifier_at(argument)?;
        definition(tokens, name)?
    };
    callback_at(tokens, open)
}

fn callback_at(tokens: &Significant<'_>, open: usize) -> Option<Callback> {
    let close = tokens.closing_paren(open)?;
    let start = close + 1;
    let end = block_end(tokens, start)?;
    Some(Callback {
        start,
        end,
        params: parameters(tokens, open, close, false),
    })
}

mod grants;

pub(crate) use grants::{
    checks_purchase_flag, grants, has_server_verification, local_functions, remote_aliases,
    remote_sends, send_key, server_handlers,
};

#[cfg(test)]
mod tests;
