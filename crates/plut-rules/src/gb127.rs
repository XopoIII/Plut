//! `GB127`: an `UnreliableRemoteEvent` handler mutates authoritative or persistent state.
//!
//! `UnreliableRemoteEvent` packets can be dropped or reordered by the network layer and are
//! designed strictly for cosmetic/ephemeral updates (particles, aiming previews, animation
//! ticks). Using them for currency, inventory, `DataStore`, or moderation logic causes desync
//! and exploitable state drift.

use std::collections::BTreeSet;

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::{block_end, is_assignment};
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const STATE_METHODS: &[&str] = &[
    "SetAsync",
    "UpdateAsync",
    "IncrementAsync",
    "RemoveAsync",
    "BanAsync",
    "UnbanAsync",
    "PromptPurchase",
    "PromptProductPurchase",
];

static META: RuleMeta = RuleMeta {
    id: "GB127",
    name: "unreliable-remote-mutates-state",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(754),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "an UnreliableRemoteEvent handler mutates persistent or authoritative state",
    default_enabled: true,
};

/// Reports `UnreliableRemoteEvent` server handlers that write authoritative state.
#[derive(Debug)]
pub struct Gb127;

impl Rule for Gb127 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let unreliable = unreliable_bindings(&tokens);
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !tokens.identifier(index, "OnServerEvent")
                || !tokens.symbol(index + 1, Symbol::Colon)
                || !(tokens.identifier(index + 2, "Connect")
                    || tokens.identifier(index + 2, "Once")
                    || tokens.identifier(index + 2, "ConnectParallel"))
            {
                continue;
            }
            let Some(remote_name) = index
                .checked_sub(2)
                .filter(|_| tokens.symbol(index - 1, Symbol::Dot))
                .and_then(|i| tokens.identifier_at(i))
            else {
                continue;
            };
            let is_unreliable = unreliable.contains(remote_name)
                || remote_name.to_ascii_lowercase().contains("unreliable");
            if !is_unreliable {
                continue;
            }

            let Some(function) = (index + 3..tokens.len())
                .take(8)
                .find(|tok| tokens.symbol(*tok, Symbol::Function))
            else {
                continue;
            };
            let Some(open) = (function + 1..tokens.len())
                .take(4)
                .find(|tok| tokens.symbol(*tok, Symbol::LeftParen))
            else {
                continue;
            };
            let Some(close) = tokens.closing_paren(open) else {
                continue;
            };
            let start = close + 1;
            let Some(end) = block_end(&tokens, start) else {
                continue;
            };

            if let Some((span, sink)) = find_state_write(&tokens, start, end) {
                out.push(with_remediation(
                    finding(
                        &META,
                        ctx,
                        span,
                        format!(
                            "UnreliableRemoteEvent '{remote_name}' mutates authoritative state \
                             at {sink}"
                        ),
                        Some(
                            "Switch to a standard RemoteEvent for state-changing actions, and \
                             reserve UnreliableRemoteEvent for ephemeral visual/cosmetic updates."
                                .to_owned(),
                        ),
                    ),
                    "UnreliableRemoteEvent packets may be dropped or reordered, making economy, \
                     inventory, and DataStore handlers vulnerable to desync and partial commits.",
                    "Move authoritative mutations to a reliable RemoteEvent.",
                ));
            }
        }

        out
    }
}

fn unreliable_bindings(tokens: &Significant<'_>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for index in 0..tokens.len() {
        if !tokens.symbol(index, Symbol::Local) {
            continue;
        }
        let Some(name) = tokens.identifier_at(index + 1) else {
            continue;
        };
        let end = tokens.statement_end(index);
        let mentions_unreliable = (index + 2..=end).any(|tok| {
            tokens.identifier(tok, "UnreliableRemoteEvent")
                || tokens
                    .string_literal_text(tok)
                    .is_some_and(|text| text == "UnreliableRemoteEvent")
        });
        if mentions_unreliable {
            names.insert(name.to_owned());
        }
    }
    names
}

fn find_state_write(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
) -> Option<(plut_core::Span, String)> {
    for index in start..end {
        if tokens.symbol(index, Symbol::Dot)
            && tokens.identifier(index + 1, "Value")
            && is_assignment(tokens, index + 2)
            && let Some(span) =
                tokens.span(tokens.statement_start(index), tokens.statement_end(index))
        {
            return Some((span, ".Value".to_owned()));
        }
        if tokens.symbol(index, Symbol::Dot)
            && tokens.identifier(index + 1, "Data")
            && tokens.symbol(index + 2, Symbol::Dot)
            && is_assignment(tokens, index + 4)
            && let Some(span) =
                tokens.span(tokens.statement_start(index), tokens.statement_end(index))
        {
            return Some((span, ".Data".to_owned()));
        }
        if tokens.symbol(index, Symbol::Colon)
            && STATE_METHODS
                .iter()
                .any(|method| tokens.identifier(index + 1, method))
            && tokens.symbol(index + 2, Symbol::LeftParen)
            && let Some(close) = tokens.closing_paren(index + 2)
            && let Some(span) = tokens.span(index, close)
        {
            let method = tokens.identifier_at(index + 1).unwrap_or("call");
            return Some((span, format!(":{method}")));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb127;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Combat.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Combat.server.luau".into(),
            instance_path: "ServerScriptService/Combat".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb127.check(&ctx).len()
    }

    #[test]
    fn fires_when_unreliable_remote_writes_datastore_or_value() {
        assert_eq!(
            check(
                "local Buy = Instance.new(\"UnreliableRemoteEvent\")\n\
                 Buy.OnServerEvent:Connect(function(player)\n\
                 \tplayer.leaderstats.Coins.Value += 10\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_for_cosmetic_unreliable_remote() {
        assert_eq!(
            check(
                "local AimEvent: UnreliableRemoteEvent = ReplicatedStorage.Aim\n\
                 AimEvent.OnServerEvent:Connect(function(player, dir)\n\
                 \tAimEvent:FireAllClients(player, dir)\n\
                 end)"
            ),
            0
        );
    }
}
