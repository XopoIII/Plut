//! `GB206`: `InsertService:LoadAsset` or `LoadAssetVersion` called with a dynamic ID.
//!
//! Loading an asset whose ID is computed at runtime (or supplied by a client) can insert
//! arbitrary Models and Scripts into the server `DataModel`.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::{Symbol, TokenType};

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const METHODS: &[&str] = &["LoadAsset", "LoadAssetVersion"];

static META: RuleMeta = RuleMeta {
    id: "GB206",
    name: "insert-service-external-asset",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(829),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "InsertService loads an asset with a non-literal ID at runtime",
    default_enabled: true,
};

/// Reports `InsertService:LoadAsset` calls whose asset ID is not a literal number.
#[derive(Debug)]
pub struct Gb206;

impl Rule for Gb206 {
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
            if !tokens.symbol(index, Symbol::Colon)
                || !METHODS
                    .iter()
                    .any(|method| tokens.identifier(index + 1, method))
                || !tokens.symbol(index + 2, Symbol::LeftParen)
            {
                continue;
            }
            let Some(close) = tokens.closing_paren(index + 2) else {
                continue;
            };
            let first = index + 3;
            if first >= close {
                continue;
            }
            if first + 1 == close && is_number(&tokens, first) {
                continue;
            }
            let Some(span) = tokens.span(index, close) else {
                continue;
            };
            let method = tokens.identifier_at(index + 1).unwrap_or("LoadAsset");
            out.push(with_remediation(
                finding(
                    &META,
                    ctx,
                    span,
                    format!("InsertService:{method} is called with a dynamic asset ID"),
                    Some(
                        "Validate the asset ID against a server-side allowlist and strip \
                         unexpected Script instances from the inserted model."
                            .to_owned(),
                    ),
                ),
                "A dynamic or client-controlled asset ID can pull in an unreviewed model \
                 containing hidden Scripts or unexpected instances.",
                "Restrict LoadAsset to an explicit allowlist of audited asset IDs and \
                 sanitize loaded descendants before parenting them.",
            ));
        }

        out
    }
}

fn is_number(tokens: &Significant<'_>, index: usize) -> bool {
    tokens
        .token(index)
        .is_some_and(|token| matches!(token.token_type(), TokenType::Number { .. }))
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb206;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Catalog.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Catalog.server.luau".into(),
            instance_path: "ServerScriptService/Catalog".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb206.check(&ctx).len()
    }

    #[test]
    fn fires_on_dynamic_load_asset() {
        assert_eq!(check("InsertService:LoadAsset(assetId)"), 1);
        assert_eq!(check("InsertService:LoadAssetVersion(verId)"), 1);
    }

    #[test]
    fn ignores_literal_asset_id() {
        assert_eq!(check("InsertService:LoadAsset(123456789)"), 0);
    }
}
