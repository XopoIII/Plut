//! `GB207`: known Roblox obfuscator fingerprint or encoded dynamic call (`require` / `loadstring`).
//!
//! Legitimate game code does not ship Luraph/MoonSec/IronBrew/Prometheus headers or spell
//! `require` via `string.reverse("eriuqer")`, `string.char(...)` or escaped `getfenv()[...]`.

use plut_core::{Finding, Severity, Span};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

/// Unambiguous banners left by commercial/public Roblox Luau obfuscators.
const OBFUSCATOR_MARKERS: &[(&str, &str)] = &[
    ("protected by moonsec", "MoonSec"),
    ("moonsec_v", "MoonSec"),
    ("obfuscated using luraph", "Luraph"),
    ("luraph obfuscator", "Luraph"),
    ("ironbrew", "IronBrew"),
    ("prometheus obfuscator", "Prometheus"),
    ("psu obfuscator", "PSU"),
    ("wearedevs obfuscator", "WeAreDevs"),
];

/// Reversed forms of dangerous globals commonly used in Roblox backdoors.
const REVERSED_TARGETS: &[&str] = &["eriuqer", "gnirtsdaol", "vnefteg", "vneftes"];

static META: RuleMeta = RuleMeta {
    id: "GB207",
    name: "obfuscated-or-encoded-payload",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(506),
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "file contains a known obfuscator signature or encoded require/loadstring call",
    default_enabled: true,
};

/// Reports known obfuscators and dynamic environment/string-encoded backdoor calls.
#[derive(Debug)]
pub struct Gb207;

impl Rule for Gb207 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        let source = ctx.parsed.source();
        let lower = source.to_ascii_lowercase();

        for (marker, family) in OBFUSCATOR_MARKERS {
            if let Some(position) = lower.find(marker) {
                let span = Span::new(position, position + marker.len());
                out.push(report(
                    ctx,
                    span,
                    format!("this file carries a {family} obfuscator fingerprint"),
                ));
                break;
            }
        }

        let tokens = Significant::new(ctx.parsed);
        scan_encoded_calls(ctx, &tokens, &mut out);
        out
    }
}

fn scan_encoded_calls(ctx: &FileCtx<'_>, tokens: &Significant<'_>, out: &mut Vec<Finding>) {
    for index in 0..tokens.len() {
        // `getfenv()[...]` where the bracket key is computed or escape-encoded.
        if tokens.identifier(index, "getfenv")
            && tokens.symbol(index + 1, Symbol::LeftParen)
            && let Some(close_call) = tokens.closing_paren(index + 1)
            && tokens.symbol(close_call + 1, Symbol::LeftBracket)
            && let Some(close_bracket) = closing_bracket(tokens, close_call + 1)
            && is_obfuscated_key(tokens, close_call + 2, close_bracket)
            && let Some(span) = tokens.span(index, close_bracket)
        {
            out.push(report(
                ctx,
                span,
                "getfenv() is indexed with an obfuscated or computed global name".to_owned(),
            ));
            continue;
        }

        // `string.reverse("eriuqer")` or `("eriuqer"):reverse()`.
        if let Some(text) = tokens.string_literal_text(index) {
            let lowered = text.to_ascii_lowercase();
            if REVERSED_TARGETS.contains(&lowered.as_str())
                && let Some(span) = tokens.span(index, index)
            {
                out.push(report(
                    ctx,
                    span,
                    format!("reversed dangerous global name '{text}' detected"),
                ));
                continue;
            }
        }

        // `string.char(114, 101, 113, 117, 105, 114, 101)` -> "require" / "loadstring".
        if tokens.identifier(index, "string")
            && tokens.symbol(index + 1, Symbol::Dot)
            && tokens.identifier(index + 2, "char")
            && tokens.symbol(index + 3, Symbol::LeftParen)
            && let Some(close) = tokens.closing_paren(index + 3)
            && let Some(decoded) = decode_string_char(tokens, index + 4, close)
            && matches!(
                decoded.as_str(),
                "require" | "loadstring" | "getfenv" | "setfenv"
            )
            && let Some(span) = tokens.span(index, close)
        {
            out.push(report(
                ctx,
                span,
                format!("string.char(...) decodes to the dangerous global '{decoded}'"),
            ));
        }
    }
}

fn is_obfuscated_key(tokens: &Significant<'_>, start: usize, end: usize) -> bool {
    if start >= end {
        return false;
    }
    if start + 1 == end
        && let Some(text) = tokens.string_literal_text(start)
    {
        return text.contains("\\x") || has_decimal_escape(text);
    }
    (start..end).any(|token| {
        tokens.symbol(token, Symbol::TwoDots)
            || tokens.identifier(token, "char")
            || tokens.identifier(token, "reverse")
            || tokens.identifier(token, "concat")
    })
}

fn has_decimal_escape(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes
        .windows(2)
        .any(|pair| pair[0] == b'\\' && pair[1].is_ascii_digit())
}

fn closing_bracket(tokens: &Significant<'_>, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for index in open..tokens.len() {
        if tokens.symbol(index, Symbol::LeftBracket) {
            depth += 1;
        } else if tokens.symbol(index, Symbol::RightBracket) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn decode_string_char(tokens: &Significant<'_>, start: usize, end: usize) -> Option<String> {
    let mut bytes = Vec::new();
    for index in start..end {
        if tokens.symbol(index, Symbol::Comma) {
            continue;
        }
        let token = tokens.token(index)?;
        let plut_syntax::full_moon::tokenizer::TokenType::Number { text } = token.token_type()
        else {
            return None;
        };
        let value = text.parse::<u8>().ok()?;
        bytes.push(value);
    }
    String::from_utf8(bytes).ok()
}

fn report(ctx: &FileCtx<'_>, span: Span, message: String) -> Finding {
    with_remediation(
        finding(
            &META,
            ctx,
            span,
            message,
            Some(
                "Remove obfuscated third-party scripts and replace them with readable, audited \
                 source code."
                    .to_owned(),
            ),
        ),
        "Obfuscators and encoded global lookups are used to hide backdoors, remote code \
         loaders and webhook exfiltrators from manual inspection.",
        "Delete the obfuscated script or model and verify no hidden loaders remain in \
         ServerScriptService, ReplicatedStorage or Workspace.",
    )
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb207;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Weld.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Weld.server.luau".into(),
            instance_path: "Workspace/Model/Weld".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb207.check(&ctx).len()
    }

    #[test]
    fn fires_on_obfuscator_banner() {
        assert_eq!(check("-- Protected by MoonSec V3\nlocal a = 1"), 1);
    }

    #[test]
    fn fires_on_encoded_getfenv_lookup() {
        assert_eq!(
            check("getfenv()[\"\\114\\101\\113\\117\\105\\114\\101\"](12345)"),
            1
        );
        assert_eq!(check("getfenv()[\"re\" .. \"quire\"](12345)"), 1);
    }

    #[test]
    fn fires_on_string_char_and_reverse() {
        assert_eq!(
            check("local f = string.char(114, 101, 113, 117, 105, 114, 101)"),
            1
        );
        assert_eq!(check("local k = string.reverse(\"eriuqer\")"), 1);
    }

    #[test]
    fn ignores_normal_code() {
        assert_eq!(
            check("local s = string.char(65, 66, 67)\nlocal r = string.reverse(\"abc\")"),
            0
        );
    }
}
