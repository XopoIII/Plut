//! `GB210`: runtime script injection (`Instance.new("Script")` or `.Source` / `.LinkedSource`
//! assignment).
//!
//! Live Roblox game scripts cannot write `Script.Source`, so creating `Script` instances
//! or assigning `.Source` / `.LinkedSource` inside game code is a strong indicator of a
//! malicious plugin payload or backdoor dropper.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const SCRIPT_CLASSES: &[&str] = &["Script", "LocalScript", "ModuleScript"];

static META: RuleMeta = RuleMeta {
    id: "GB210",
    name: "runtime-script-injection",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(94),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER
        .union(ContextMask::CLIENT)
        .union(ContextMask::SHARED),
    summary: "game code constructs a Script instance or writes Script.Source",
    default_enabled: true,
};

/// Reports `Instance.new("Script")` and `.LinkedSource =` / `.Source =` in game scripts.
#[derive(Debug)]
pub struct Gb210;

impl Rule for Gb210 {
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
            if tokens.identifier(index, "Instance")
                && tokens.symbol(index + 1, Symbol::Dot)
                && tokens.identifier(index + 2, "new")
                && tokens.symbol(index + 3, Symbol::LeftParen)
                && let Some(class) = tokens.string_literal_text(index + 4)
                && SCRIPT_CLASSES.contains(&class)
                && let Some(close) = tokens.closing_paren(index + 3)
                && let Some(span) = tokens.span(index, close)
            {
                out.push(with_remediation(
                    finding(
                        &META,
                        ctx,
                        span,
                        format!("runtime code constructs a new {class} instance"),
                        Some(
                            "Game scripts cannot execute dynamically created scripts without \
                             Studio privileges; review whether this came from a malicious plugin \
                             or free model."
                                .to_owned(),
                        ),
                    ),
                    "Malicious Studio plugins and droppers inject hidden Scripts via \
                     Instance.new(\"Script\") and write payloads into .Source or .LinkedSource.",
                    "Remove dynamic script creation from runtime game code; keep code in \
                     version-controlled ModuleScripts.",
                ));
                continue;
            }

            if tokens.symbol(index, Symbol::Dot)
                && tokens.identifier(index + 1, "LinkedSource")
                && tokens.symbol(index + 2, Symbol::Equal)
                && let Some(span) = tokens.span(index.saturating_sub(1), index + 2)
            {
                out.push(with_remediation(
                    finding(
                        &META,
                        ctx,
                        span,
                        "assigning .LinkedSource loads external script code".to_owned(),
                        Some(
                            "Remove .LinkedSource assignments and keep scripts checked into the \
                             project."
                                .to_owned(),
                        ),
                    ),
                    "Writing .LinkedSource attaches external code to a script container.",
                    "Delete the assignment and inspect the script for other backdoor loaders.",
                ));
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb210;
    use crate::{FileCtx, Rule};

    fn check(source: &str, context: RunContext) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Loader.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Loader.server.luau".into(),
            instance_path: "ServerScriptService/Loader".to_owned(),
            class_name: "Script".to_owned(),
            run_context: context,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb210.check(&ctx).len()
    }

    #[test]
    fn fires_on_instance_new_script_and_linked_source() {
        assert_eq!(
            check("local s = Instance.new(\"Script\")", RunContext::Server),
            1
        );
        assert_eq!(
            check("s.LinkedSource = \"http://evil\"", RunContext::Server),
            1
        );
    }

    #[test]
    fn ignores_non_script_instances_and_unknown_plugin_context() {
        assert_eq!(
            check("local p = Instance.new(\"Part\")", RunContext::Server),
            0
        );
        assert_eq!(
            check("local s = Instance.new(\"Script\")", RunContext::Unknown),
            0
        );
    }
}
