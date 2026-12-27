//! `GB126`: `DataStore:GetAsync` followed by `DataStore:SetAsync` on the same store.
//!
//! A read-modify-write cycle using `GetAsync` and `SetAsync` is non-atomic: if two servers
//! (or a quick rejoin) overlap, the second `SetAsync` silently overwrites changes made by
//! the first, enabling item and currency duplication. Use `UpdateAsync` instead.
//! Opt-in for CI, enabled by `--profile audit` and `--profile economy`.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::block_end;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB126",
    name: "datastore-read-modify-write-race",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(362),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "DataStore:GetAsync followed by SetAsync creates a non-atomic overwrite race",
    default_enabled: false,
};

/// Reports functions performing `GetAsync` then `SetAsync` on the same `DataStore` receiver.
#[derive(Debug)]
pub struct Gb126;

impl Rule for Gb126 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !tokens.symbol(index, Symbol::Function) {
                continue;
            }
            let Some(open) = (index + 1..tokens.len())
                .take(8)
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
            if let Some((span, store)) = find_get_then_set(&tokens, start, end)
                && !out.iter().any(|known: &Finding| known.span == span)
            {
                out.push(with_remediation(
                    finding(
                        &META,
                        ctx,
                        span,
                        format!(
                            "'{store}' performs GetAsync followed by SetAsync instead of atomic \
                             UpdateAsync"
                        ),
                        Some(
                            "Replace GetAsync + SetAsync with DataStore:UpdateAsync(key, \
                             function(old) ... end) so concurrent writes cannot clobber each other."
                                .to_owned(),
                        ),
                    ),
                    "Concurrent server updates or rapid player rejoins between GetAsync and \
                     SetAsync overwrite newer data and allow item/currency duplication.",
                    "Use DataStore:UpdateAsync for read-modify-write updates, or adopt a \
                     session-locking store (ProfileStore / KeepBlox).",
                ));
            }
        }

        out
    }
}

fn find_get_then_set(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
) -> Option<(plut_core::Span, String)> {
    let mut read_stores = Vec::new();

    for index in start..end {
        if !tokens.symbol(index, Symbol::Colon) || !tokens.symbol(index + 2, Symbol::LeftParen) {
            continue;
        }
        let Some(receiver) = index.checked_sub(1).and_then(|i| tokens.identifier_at(i)) else {
            continue;
        };
        let lower = receiver.to_ascii_lowercase();
        if !(lower.contains("store") || lower == "ds" || lower.contains("data")) {
            continue;
        }

        if tokens.identifier(index + 1, "GetAsync") {
            read_stores.push(receiver.to_owned());
        } else if tokens.identifier(index + 1, "SetAsync")
            && read_stores.iter().any(|name| name == receiver)
            && let Some(close) = tokens.closing_paren(index + 2)
            && let Some(span) = tokens.span(index - 1, close)
        {
            return Some((span, receiver.to_owned()));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb126;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Save.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Save.server.luau".into(),
            instance_path: "ServerScriptService/Save".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb126.check(&ctx).len()
    }

    #[test]
    fn fires_on_get_then_set_in_same_function() {
        assert_eq!(
            check(
                "local function addCoins(player, delta)\n\
                 \tlocal data = playerStore:GetAsync(player.UserId)\n\
                 \tdata.coins += delta\n\
                 \tplayerStore:SetAsync(player.UserId, data)\n\
                 end"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_with_update_async() {
        assert_eq!(
            check(
                "local function addCoins(player, delta)\n\
                 \tplayerStore:UpdateAsync(player.UserId, function(data)\n\
                 \t\tdata.coins += delta\n\
                 \t\treturn data\n\
                 \tend)\n\
                 end"
            ),
            0
        );
    }
}
