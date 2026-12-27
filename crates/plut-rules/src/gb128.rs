//! `GB128`: a `ProximityPrompt.Triggered` or `ClickDetector.MouseClick` handler grants
//! rewards or mutates state without verifying distance or cooldown.
//!
//! Exploiters can fire `ProximityPrompt` and `ClickDetector` events across the map or
//! through walls via character position spoofing / `fireproximityprompt`. Server handlers
//! granting currency, items, or teleports should check distance or a per-player cooldown.
//! Opt-in for CI, enabled by `--profile audit`.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::gb101::handler::{block_end, is_assignment};
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const GUARD_HINTS: &[&str] = &[
    "magnitude",
    "distance",
    "distancefromcharacter",
    "cooldown",
    "debounce",
    "throttle",
    "raycast",
    "claimed",
    "collected",
    "used",
];

const REWARD_METHODS: &[&str] = &[
    "SetAsync",
    "UpdateAsync",
    "IncrementAsync",
    "Teleport",
    "TeleportAsync",
    "AwardBadge",
];

static META: RuleMeta = RuleMeta {
    id: "GB128",
    name: "unvalidated-prompt-or-click-distance",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(602),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "ProximityPrompt.Triggered or ClickDetector.MouseClick grants state without distance or cooldown check",
    default_enabled: false,
};

/// Reports `Triggered` / `MouseClick` reward handlers missing distance or cooldown guards.
#[derive(Debug)]
pub struct Gb128;

impl Rule for Gb128 {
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
            let signal = if tokens.identifier(index, "Triggered") {
                "ProximityPrompt.Triggered"
            } else if tokens.identifier(index, "MouseClick") {
                "ClickDetector.MouseClick"
            } else {
                continue;
            };
            if !tokens.symbol(index + 1, Symbol::Colon)
                || !(tokens.identifier(index + 2, "Connect")
                    || tokens.identifier(index + 2, "Once"))
            {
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

            if has_guard(&tokens, start, end) {
                continue;
            }
            if let Some(span) = find_reward_write(&tokens, start, end) {
                out.push(with_remediation(
                    finding(
                        &META,
                        ctx,
                        span,
                        format!(
                            "{signal} mutates player state without a server-side distance or \
                             cooldown check"
                        ),
                        Some(
                            "Verify `(hrp.Position - promptPart.Position).Magnitude <= maxDist` \
                             and enforce a per-player cooldown before granting rewards."
                                .to_owned(),
                        ),
                    ),
                    "Exploiters can trigger prompts and click detectors rapidly or from invalid \
                     positions to farm chests, currencies, or doors.",
                    "Check character distance and a per-player cooldown/claimed flag on the server.",
                ));
            }
        }

        out
    }
}

fn has_guard(tokens: &Significant<'_>, start: usize, end: usize) -> bool {
    (start..end).any(|index| {
        tokens.identifier_at(index).is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            GUARD_HINTS.iter().any(|hint| lower.contains(hint))
        })
    })
}

fn find_reward_write(
    tokens: &Significant<'_>,
    start: usize,
    end: usize,
) -> Option<plut_core::Span> {
    for index in start..end {
        if tokens.symbol(index, Symbol::Dot)
            && tokens.identifier(index + 1, "Value")
            && is_assignment(tokens, index + 2)
        {
            return tokens.span(tokens.statement_start(index), tokens.statement_end(index));
        }
        if tokens.symbol(index, Symbol::Colon)
            && REWARD_METHODS
                .iter()
                .any(|method| tokens.identifier(index + 1, method))
            && tokens.symbol(index + 2, Symbol::LeftParen)
            && let Some(close) = tokens.closing_paren(index + 2)
        {
            return tokens.span(index, close);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb128;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Chest.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Chest.server.luau".into(),
            instance_path: "ServerScriptService/Chest".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb128.check(&ctx).len()
    }

    #[test]
    fn fires_on_unguarded_prompt_reward() {
        assert_eq!(
            check(
                "Prompt.Triggered:Connect(function(player)\n\
                 \tplayer.leaderstats.Gold.Value += 50\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_with_distance_or_cooldown_check() {
        assert_eq!(
            check(
                "Prompt.Triggered:Connect(function(player)\n\
                 \tif (hrp.Position - Chest.Position).Magnitude > 16 then return end\n\
                 \tplayer.leaderstats.Gold.Value += 50\n\
                 end)"
            ),
            0
        );
    }
}
