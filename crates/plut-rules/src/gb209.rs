//! `GB209`: hardcoded Discord/Telegram webhook or Pastebin raw payload URL.
//!
//! `GB301` only flags secrets that ship to clients. When auditing a third-party model or
//! checking for data exfiltration, a hardcoded Discord webhook or Pastebin raw URL inside
//! a server script is a major signal. Opt-in for CI, enabled by `--profile backdoor` and
//! `--profile audit`.

use plut_core::{Finding, Severity};

use crate::secrets::looks_like_webhook_url;
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const RAW_PAYLOAD_HOSTS: &[&str] = &["pastebin.com/raw/", "hastebin.com/raw/", "rentry.co/"];

static META: RuleMeta = RuleMeta {
    id: "GB209",
    name: "webhook-or-exfiltration-url",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(200),
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "a hardcoded webhook or raw-paste exfiltration URL appears in source",
    default_enabled: false,
};

/// Reports hardcoded webhook and raw paste URLs.
#[derive(Debug)]
pub struct Gb209;

impl Rule for Gb209 {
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
            let Some(text) = tokens.string_literal_text(index) else {
                continue;
            };
            let is_webhook = looks_like_webhook_url(text);
            let lower = text.to_ascii_lowercase();
            let is_paste = RAW_PAYLOAD_HOSTS.iter().any(|host| lower.contains(host));
            if !is_webhook && !is_paste {
                continue;
            }
            let Some(span) = tokens.span(index, index) else {
                continue;
            };
            let kind = if is_webhook {
                "hardcoded webhook URL"
            } else {
                "raw paste payload URL"
            };
            out.push(with_remediation(
                finding(
                    &META,
                    ctx,
                    span,
                    format!("this string literal contains a {kind}"),
                    Some(
                        "Store legitimate webhook secrets in Roblox Secrets (HttpService:GetSecret) \
                         and remove any unexpected webhook or paste URLs from third-party assets."
                            .to_owned(),
                    ),
                ),
                "Backdoors report infected games and exfiltrate tokens or player data to \
                 Discord/Telegram webhooks, or pull stage-2 code from raw paste hosts.",
                "Verify the endpoint belongs to your team and load the token through \
                 HttpService:GetSecret instead of hardcoding it.",
            ));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb209;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Logger.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Logger.server.luau".into(),
            instance_path: "ServerScriptService/Logger".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb209.check(&ctx).len()
    }

    #[test]
    fn fires_on_discord_webhook_and_pastebin() {
        assert_eq!(
            check("local u = \"https://discord.com/api/webhooks/1234567890/abcdefghijk\""),
            1
        );
        assert_eq!(check("local u = \"https://pastebin.com/raw/AbCdEf12\""), 1);
    }

    #[test]
    fn ignores_ordinary_https_urls() {
        assert_eq!(check("local u = \"https://api.example.com/v1/health\""), 0);
    }
}
