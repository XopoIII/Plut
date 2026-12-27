//! `GB208`: executable backdoor code hidden far off-screen behind horizontal whitespace.
//!
//! A classic Roblox free-model trick places 200+ spaces or tabs after a harmless comment
//! or statement so that `require(assetId)` or `loadstring(...)` sits past the right edge
//! of the Roblox Studio script editor.

use plut_core::{Finding, Severity, Span};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

/// Minimum consecutive spaces/tabs before dangerous code on the same line.
const MIN_PADDING: usize = 160;

/// Dangerous tokens that indicate hidden executable code when pushed far off-screen.
const DANGEROUS: &[&str] = &[
    "require",
    "loadstring",
    "getfenv",
    "setfenv",
    "InsertService",
    "HttpService",
];

static META: RuleMeta = RuleMeta {
    id: "GB208",
    name: "hidden-offscreen-code",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(506),
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "dangerous code is pushed far off-screen behind horizontal whitespace",
    default_enabled: true,
};

/// Reports dangerous calls hidden after a huge horizontal whitespace run on one line.
#[derive(Debug)]
pub struct Gb208;

impl Rule for Gb208 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let source = ctx.parsed.source();
        let mut out = Vec::new();
        let mut offset = 0usize;

        for line in source.split_inclusive('\n') {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if let Some((pad_end, keyword)) = hidden_payload(trimmed) {
                let start = offset + pad_end;
                let end = (start + keyword.len()).min(offset + trimmed.len());
                out.push(with_remediation(
                    finding(
                        &META,
                        ctx,
                        Span::new(start, end),
                        format!(
                            "'{keyword}' is hidden off-screen behind massive horizontal whitespace"
                        ),
                        Some(
                            "Inspect the full line and remove the hidden loader. Free models \
                             push require/loadstring past column 160 to evade Studio review."
                                .to_owned(),
                        ),
                    ),
                    "Malicious free models hide `require(assetId)` past column 200 so a \
                     developer reading the script in Studio never scrolls far enough to see it.",
                    "Delete the hidden payload and audit the rest of the imported model.",
                ));
            }
            offset += line.len();
        }

        out
    }
}

fn hidden_payload(line: &str) -> Option<(usize, &'static str)> {
    let bytes = line.as_bytes();
    let mut run = 0usize;
    let mut index = 0usize;

    while index < bytes.len() {
        if bytes[index] == b' ' || bytes[index] == b'\t' {
            run += 1;
            index += 1;
            continue;
        }
        if run >= MIN_PADDING {
            let tail = &line[index..];
            // Ignore pure comment tails unless they were preceded by code? No: if the
            // line itself started with `--`, the rest of the line is commented out and
            // cannot execute!
            let prefix = line[..index - run].trim_start();
            if prefix.starts_with("--") {
                return None;
            }
            for &keyword in DANGEROUS {
                if let Some(pos) = tail.find(keyword) {
                    return Some((index + pos, keyword));
                }
            }
        }
        run = 0;
        index += 1;
    }

    None
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb208;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Fix.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Fix.server.luau".into(),
            instance_path: "Workspace/Fix".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb208.check(&ctx).len()
    }

    #[test]
    fn fires_on_whitespace_hidden_require() {
        let padding = " ".repeat(200);
        let source = format!("local x = 1{padding}require(1234567890)\n");
        assert_eq!(check(&source), 1);
    }

    #[test]
    fn ignores_commented_out_lines() {
        let padding = " ".repeat(200);
        let source = format!("-- harmless comment{padding}require(1234567890)\n");
        assert_eq!(check(&source), 0);
    }

    #[test]
    fn ignores_ordinary_indentation() {
        assert_eq!(check("    local m = require(script.Parent.Mod)\n"), 0);
    }
}
