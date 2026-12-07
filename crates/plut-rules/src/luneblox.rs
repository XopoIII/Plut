//! `LuneBlox` semantics: command injection, path traversal, SSRF, plaintext transport and
//! secret logging.
//!
//! The analysis is shared with the other standalone runtimes; this module only declares
//! the `LuneBlox` sources and sinks.

#[cfg(test)]
mod tests;

use plut_core::{Finding, Severity};

use crate::script::{Runtime, ScriptKind, SemanticsBase};
use crate::{ContextMask, FileCtx, Rule, RuleMeta};

static BASE: SemanticsBase = SemanticsBase {
    source_vars: &["process.args", "process.env"],
    source_calls: &[
        "fs.readFile",
        "fs.readDir",
        "fs.metadata",
        "net.request",
        "serde.decode",
        "serde.decompress",
        "stdio.readLine",
        "stdio.readToEnd",
    ],
    serve_calls: &["net.serve", "net.http.serve"],
    command_sinks: &["process.exec", "process.create"],
    path_first_sinks: &[
        "fs.readFile",
        "fs.writeFile",
        "fs.writeDir",
        "fs.removeFile",
        "fs.removeDir",
        "fs.move",
        "fs.copy",
        "fs.readDir",
        "fs.metadata",
        "fs.isFile",
        "fs.isDir",
    ],
    path_any_sinks: &[],
    url_sinks: &[
        "net.request",
        "net.socket",
        "net.http.request",
        "net.ws.connect",
        "net.tcp.connect",
    ],
    log_sinks: &["print", "stdio.write", "stdio.ewrite"],
};

pub(crate) fn base() -> &'static SemanticsBase {
    &BASE
}

macro_rules! rule {
    (
        $name:ident,
        $id:literal,
        $rule_name:literal,
        $severity:ident,
        $cwe:literal,
        $summary:literal,
        $kind:expr,
        $runtime:expr
    ) => {
        #[derive(Debug)]
        #[doc = $summary]
        pub struct $name;

        impl Rule for $name {
            fn meta(&self) -> &'static RuleMeta {
                static META: RuleMeta = RuleMeta {
                    id: $id,
                    name: $rule_name,
                    severity: Severity::$severity,
                    confidence: plut_core::Confidence::High,
                    cwe: Some($cwe),
                    targets: crate::TargetMask::LUNEBLOX,
                    contexts: ContextMask::ALL,
                    summary: $summary,
                    default_enabled: true,
                };
                &META
            }

            fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
                crate::script::check(
                    ctx,
                    self.meta(),
                    $kind,
                    $runtime,
                    &plut_core::SemanticsConfig::default(),
                )
            }

            fn check_with(
                &self,
                ctx: &FileCtx<'_>,
                semantics: &plut_core::SemanticsConfig,
            ) -> Vec<Finding> {
                crate::script::check(ctx, self.meta(), $kind, $runtime, semantics)
            }
        }
    };
}

rule!(
    Lnb001,
    "LNB001",
    "luneblox-command-injection",
    Error,
    78,
    "tainted data reaches process.exec or process.create",
    ScriptKind::CommandInjection,
    Runtime::Luneblox
);
rule!(
    Lnb002,
    "LNB002",
    "luneblox-path-traversal",
    Error,
    22,
    "tainted data is used as a filesystem path",
    ScriptKind::PathTraversal,
    Runtime::Luneblox
);
rule!(
    Lnb003,
    "LNB003",
    "luneblox-ssrf",
    Error,
    918,
    "tainted data is used as a network request URL",
    ScriptKind::Ssrf,
    Runtime::Luneblox
);
rule!(
    Lnb004,
    "LNB004",
    "luneblox-plaintext-transport",
    Warning,
    319,
    "a network request uses plaintext HTTP",
    ScriptKind::Plaintext,
    Runtime::Luneblox
);
rule!(
    Lnb005,
    "LNB005",
    "luneblox-secret-logging",
    Warning,
    532,
    "a secret-shaped value is written to the console",
    ScriptKind::SecretLogging,
    Runtime::Luneblox
);
