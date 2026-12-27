//! `GB122`: `player:GetJoinData().TeleportData` is trusted for authoritative state.
//!
//! `TeleportData` travels through the client during place teleports and can be spoofed by
//! an exploiter. Reading currency, inventory, level, or privilege flags from `TeleportData`
//! and committing them directly to server state without re-verifying against `DataStore` or
//! `MemoryStore` allows item and currency spoofing.

use std::collections::BTreeSet;

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::is_assignment;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const STATE_SINKS: &[&str] = &[
    "SetAsync",
    "UpdateAsync",
    "IncrementAsync",
    "SetAttribute",
    "AddTag",
];

const VERIFY_HINTS: &[&str] = &[
    "getasync",
    "verify",
    "validate",
    "signature",
    "hmac",
    "memorystore",
    "datastore",
    "token",
];

static META: RuleMeta = RuleMeta {
    id: "GB122",
    name: "untrusted-teleport-data",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(345),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "client-spoofable TeleportData reaches authoritative server state",
    default_enabled: true,
};

/// Reports server scripts that commit `GetJoinData().TeleportData` directly into state.
#[derive(Debug)]
pub struct Gb122;

impl Rule for Gb122 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let mut join_vars: BTreeSet<String> = BTreeSet::new();
        let mut tp_vars: BTreeSet<String> = BTreeSet::new();
        let mut has_teleport_data = false;

        // If the file verifies teleport data against DataStore/MemoryStore/tokens, stay quiet.
        let verified = (0..tokens.len()).any(|index| {
            tokens.identifier_at(index).is_some_and(|name| {
                let lower = name.to_ascii_lowercase();
                VERIFY_HINTS.iter().any(|hint| lower.contains(hint))
            })
        });
        if verified {
            return Vec::new();
        }

        for index in 0..tokens.len() {
            if tokens.symbol(index, Symbol::Local)
                && let Some(name) = tokens.identifier_at(index + 1)
                && tokens.symbol(index + 2, Symbol::Equal)
            {
                let end = tokens.statement_end(index);
                let mentions_join =
                    (index + 3..=end).any(|tok| tokens.identifier(tok, "GetJoinData"));
                let mentions_tp =
                    (index + 3..=end).any(|tok| tokens.identifier(tok, "TeleportData"));
                let reads_tp_var = (index + 3..=end).any(|tok| {
                    tokens
                        .identifier_at(tok)
                        .is_some_and(|ident| tp_vars.contains(ident))
                });
                let reads_join_tp = mentions_tp
                    && (index + 3..=end).any(|tok| {
                        tokens
                            .identifier_at(tok)
                            .is_some_and(|ident| join_vars.contains(ident))
                    });

                if mentions_join && !mentions_tp {
                    join_vars.insert(name.to_owned());
                } else if mentions_tp || reads_join_tp || reads_tp_var {
                    has_teleport_data = true;
                    tp_vars.insert(name.to_owned());
                }
            }
        }

        if !has_teleport_data && tp_vars.is_empty() {
            return Vec::new();
        }

        let mut out = Vec::new();
        for index in 0..tokens.len() {
            // `.Value = ...` or `profile.Data.x = ...` reading a TeleportData variable.
            if tokens.symbol(index, Symbol::Dot)
                && tokens.identifier(index + 1, "Value")
                && is_assignment(&tokens, index + 2)
            {
                let end = tokens.statement_end(index);
                if let Some(var) = find_tp_ref(&tokens, index + 3, end, &tp_vars)
                    && let Some(span) = tokens.span(tokens.statement_start(index), end)
                {
                    out.push(report(ctx, span, &var, ".Value"));
                }
                continue;
            }

            if tokens.symbol(index, Symbol::Colon)
                && STATE_SINKS
                    .iter()
                    .any(|method| tokens.identifier(index + 1, method))
                && tokens.symbol(index + 2, Symbol::LeftParen)
                && let Some(close) = tokens.closing_paren(index + 2)
                && let Some(var) = find_tp_ref(&tokens, index + 3, close, &tp_vars)
                && let Some(span) = tokens.span(index, close)
            {
                let method = tokens.identifier_at(index + 1).unwrap_or("call");
                out.push(report(ctx, span, &var, &format!(":{method}")));
            }
        }

        out
    }
}

fn find_tp_ref(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
    tp_vars: &BTreeSet<String>,
) -> Option<String> {
    for index in start..=end.min(tokens.len().saturating_sub(1)) {
        if let Some(name) = tokens.identifier_at(index)
            && (name == "TeleportData" || tp_vars.contains(name))
        {
            return Some(name.to_owned());
        }
    }
    None
}

fn report(ctx: &FileCtx<'_>, span: plut_core::Span, var: &str, sink: &str) -> Finding {
    with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!("untrusted TeleportData value '{var}' reaches {sink}"),
            Some(
                "Treat TeleportData as an untrusted hint. Load authoritative player state from \
                 DataStoreService or verify a server-issued MemoryStore session token."
                    .to_owned(),
            ),
        ),
        "TeleportData passes through the client during teleports and can be forged by \
         exploiters to grant arbitrary currency, items, or admin flags.",
        "Re-read player progression from DataStoreService/MemoryStoreService on join instead \
         of writing TeleportData fields directly to authoritative state.",
    )
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb122;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Join.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Join.server.luau".into(),
            instance_path: "ServerScriptService/Join".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb122.check(&ctx).len()
    }

    #[test]
    fn fires_when_teleport_data_writes_leaderstats() {
        assert_eq!(
            check(
                "Players.PlayerAdded:Connect(function(player)\n\
                 \tlocal joinData = player:GetJoinData()\n\
                 \tlocal tp = joinData.TeleportData\n\
                 \tplayer.leaderstats.Coins.Value = tp.coins\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_when_verified_against_memorystore() {
        assert_eq!(
            check(
                "local MemoryStore = game:GetService(\"MemoryStoreService\")\n\
                 Players.PlayerAdded:Connect(function(player)\n\
                 \tlocal tp = player:GetJoinData().TeleportData\n\
                 \tlocal session = MemoryStore:GetHashMap(\"Sessions\"):GetAsync(tp.sessionId)\n\
                 \tplayer.leaderstats.Coins.Value = session.coins\n\
                 end)"
            ),
            0
        );
    }
}
