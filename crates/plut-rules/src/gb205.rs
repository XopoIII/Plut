//! `GB205`: `require` called with a literal numeric Roblox asset ID.
//!
//! Loading a third-party module by numeric asset ID executes external code that its owner
//! can change at any time after you audit it. It is the single most common delivery
//! mechanism for Roblox free-model backdoors. Opt-in for CI, enabled by `--profile backdoor`
//! and `--profile audit`.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::{Symbol, TokenType};

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

/// Small integers (such as `1`, `2`) are never Roblox asset IDs; real asset IDs are
/// five digits or longer.
const MIN_ASSET_ID: u64 = 10_000;

static META: RuleMeta = RuleMeta {
    id: "GB205",
    name: "external-asset-id-require",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(829),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::ALL,
    summary: "require loads an external module by numeric Roblox asset ID",
    default_enabled: false,
};

/// Reports `require(<numeric_asset_id>)`.
#[derive(Debug)]
pub struct Gb205;

impl Gb205 {
    /// Check one file while honoring an optional allowlist of trusted asset IDs.
    #[must_use]
    pub fn check_with_allowlist(ctx: &FileCtx<'_>, allowed: &[u64]) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !tokens.identifier(index, "require") || !tokens.symbol(index + 1, Symbol::LeftParen)
            {
                continue;
            }
            let Some(close) = tokens.closing_paren(index + 1) else {
                continue;
            };
            if index + 3 != close {
                continue;
            }
            let Some(id) = numeric_asset_id(&tokens, index + 2) else {
                continue;
            };
            if id < MIN_ASSET_ID || allowed.contains(&id) {
                continue;
            }
            let Some(span) = tokens.span(index, close) else {
                continue;
            };

            out.push(with_remediation(
                finding(
                    &META,
                    ctx,
                    span,
                    format!("require loads external Roblox asset ID {id}"),
                    Some(
                        "Vendor the module into your repository so its source cannot change \
                         remotely, or allowlist the ID under [rule.GB205] allowed_asset_ids."
                            .to_owned(),
                    ),
                ),
                "The owner of an external asset ID can update the module at any time and \
                 silently inject a server-side backdoor into every live server.",
                "Copy the audited ModuleScript into ServerScriptService/ReplicatedStorage \
                 and require it by instance path, or explicitly allowlist the ID.",
            ));
        }

        out
    }
}

impl Rule for Gb205 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        Self::check_with_allowlist(ctx, &[])
    }
}

fn numeric_asset_id(tokens: &Significant<'_>, index: usize) -> Option<u64> {
    let token = tokens.token(index)?;
    let TokenType::Number { text } = token.token_type() else {
        return None;
    };
    let clean = text.replace('_', "");
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).ok();
    }
    clean.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb205;
    use crate::{FileCtx, Rule};

    fn check(source: &str, allowed: &[u64]) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Loader.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Loader.server.luau".into(),
            instance_path: "ServerScriptService/Loader".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        if allowed.is_empty() {
            Gb205.check(&ctx).len()
        } else {
            Gb205::check_with_allowlist(&ctx, allowed).len()
        }
    }

    #[test]
    fn fires_on_external_asset_id() {
        assert_eq!(check("require(1234567890)", &[]), 1);
        assert_eq!(check("require(0x499602D2)", &[]), 1);
    }

    #[test]
    fn honors_allowlist() {
        assert_eq!(check("require(1234567890)", &[1_234_567_890]), 0);
    }

    #[test]
    fn ignores_paths_and_small_numbers() {
        assert_eq!(check("require(script.Parent.Module)", &[]), 0);
        assert_eq!(check("require(1)", &[]), 0);
    }
}
