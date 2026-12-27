//! `GB602`: a server `Script` is placed inside a client-replicated container.
//!
//! Containers such as `ReplicatedStorage`, `StarterPlayer`, `StarterGui` and `StarterPack`
//! replicate their descendants to every client. Placing a server `Script` there exposes
//! server architecture (and on `RunContext = Server` scripts can still confuse trust
//! boundaries or leak companion modules). Keep server scripts in `ServerScriptService`.

use plut_core::{Finding, RunContext, Severity, Span};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const REPLICATED_ROOTS: &[&str] = &[
    "ReplicatedStorage/",
    "ReplicatedFirst/",
    "StarterPlayer/",
    "StarterGui/",
    "StarterPack/",
];

static META: RuleMeta = RuleMeta {
    id: "GB602",
    name: "server-script-in-replicated-container",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(200),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a server Script is placed inside a container replicated to clients",
    default_enabled: true,
};

/// Reports server `Script` instances located in client-replicated services.
#[derive(Debug)]
pub struct Gb602;

impl Rule for Gb602 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if ctx.file.run_context != RunContext::Server || ctx.file.class_name != "Script" {
            return Vec::new();
        }

        let Some(root) = REPLICATED_ROOTS
            .iter()
            .find(|prefix| ctx.file.instance_path.starts_with(**prefix))
        else {
            return Vec::new();
        };

        let container = root.trim_end_matches('/');
        vec![with_remediation(
            finding(
                &META,
                ctx,
                Span::new(0, 0),
                format!(
                    "server Script '{}' lives inside client-replicated {container}",
                    ctx.file.instance_path
                ),
                Some(
                    "Move server Scripts into ServerScriptService so their instances and \
                     sibling server modules never replicate to clients."
                        .to_owned(),
                ),
            ),
            "Server scripts placed inside ReplicatedStorage, StarterPlayer or StarterGui \
             replicate their structure and sibling data to every connected client.",
            "Move the server Script to ServerScriptService and communicate via RemoteEvents.",
        )]
    }
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb602;
    use crate::{FileCtx, Rule};

    fn check(instance_path: &str, class_name: &str, run_context: RunContext) -> usize {
        let parsed = ParsedFile::parse("print(1)").expect("fixture must parse");
        let file = SourceFile {
            path: "Admin.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Admin.server.luau".into(),
            instance_path: instance_path.to_owned(),
            class_name: class_name.to_owned(),
            run_context,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb602.check(&ctx).len()
    }

    #[test]
    fn fires_on_server_script_in_replicated_storage() {
        assert_eq!(
            check(
                "ReplicatedStorage/ServerAdmin",
                "Script",
                RunContext::Server
            ),
            1
        );
    }

    #[test]
    fn ignores_server_script_in_server_script_service() {
        assert_eq!(
            check("ServerScriptService/Admin", "Script", RunContext::Server),
            0
        );
    }

    #[test]
    fn ignores_module_scripts_and_client_scripts() {
        assert_eq!(
            check(
                "ReplicatedStorage/SharedMod",
                "ModuleScript",
                RunContext::Shared
            ),
            0
        );
        assert_eq!(
            check(
                "ReplicatedStorage/ClientRunner",
                "Script",
                RunContext::Client
            ),
            0
        );
    }
}
