//! `GB603`: a disabled script inside a `.rbxl`/`.rbxm` place contains a backdoor pattern.
//!
//! Free models frequently ship a `Disabled = true` script that another script enables at
//! runtime (`loader.Disabled = false`). Skipping disabled scripts blindly misses these
//! dormant payloads.

use std::collections::BTreeMap;

use plut_core::{Confidence, Finding, Severity, SourceFile, Target};
use plut_syntax::ParsedFile;

use crate::{ContextMask, FileCtx, Rule, RuleMeta, TargetMask, with_remediation};

/// Metadata for `GB603`.
pub static GB603: RuleMeta = RuleMeta {
    id: "GB603",
    name: "disabled-script-contains-backdoor",
    severity: Severity::Error,
    confidence: Confidence::High,
    cwe: Some(506),
    targets: TargetMask::ROBLOX,
    contexts: ContextMask::ALL,
    summary: "a disabled script in the place file contains a backdoor pattern",
    default_enabled: true,
};

/// Whether `GB603` is enabled under these rule switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB603.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB603.default_enabled,
    }
}

/// Inspect a disabled script's source for high-signal backdoor patterns.
#[must_use]
pub fn check_disabled_script(
    file: &SourceFile,
    source: &str,
    switches: &BTreeMap<String, String>,
    allowed_assets: &[u64],
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }
    let Ok(parsed) = ParsedFile::parse(source) else {
        return Vec::new();
    };
    let ctx = FileCtx {
        file,
        parsed: &parsed,
        dependencies: &[],
        call_model: &plut_taint::CallModel::EMPTY,
    };

    let mut triggers = Vec::new();
    for rule in backdoor_detectors() {
        triggers.extend(rule.check(&ctx));
    }
    triggers.extend(crate::gb205::Gb205::check_with_allowlist(
        &ctx,
        allowed_assets,
    ));

    triggers
        .into_iter()
        .map(|hit| {
            with_remediation(
                Finding {
                    rule: GB603.id.to_owned(),
                    namespace: plut_core::Namespace::Gb,
                    targets: vec![Target::Roblox],
                    severity: GB603.severity,
                    confidence: GB603.confidence,
                    cwe: GB603.cwe,
                    path: file.relative.clone(),
                    line: hit.line,
                    column: hit.column,
                    span: hit.span,
                    message: format!(
                        "disabled script '{}' contains a backdoor pattern ({}): {}",
                        file.instance_path, hit.rule, hit.message
                    ),
                    help: Some(
                        "A dormant disabled script can be re-enabled at runtime via \
                         `.Disabled = false`. Remove it from the place if unreviewed."
                            .to_owned(),
                    ),
                    ..Default::default()
                },
                "Backdoors often hide inside Disabled scripts and are enabled dynamically at \
                 runtime by a small companion script.",
                "Delete the disabled script and audit any sibling instances in the same model.",
            )
        })
        .collect()
}

fn backdoor_detectors() -> [&'static dyn Rule; 5] {
    [
        &crate::gb201::Gb201,
        &crate::gb202::Gb202,
        &crate::gb203::Gb203,
        &crate::gb207::Gb207,
        &crate::gb208::Gb208,
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use plut_core::{FileKind, RunContext, SourceFile};

    use super::check_disabled_script;

    #[test]
    fn flags_backdoor_inside_disabled_script() {
        let file = SourceFile {
            path: "Workspace/FreeModel/Loader.luau".into(),
            relative: "Workspace/FreeModel/Loader.luau".into(),
            kind: FileKind::Luau,
            instance_path: "Workspace/FreeModel/Loader".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let findings = check_disabled_script(&file, "require(1234567890)", &BTreeMap::new(), &[]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "GB603");
    }

    #[test]
    fn ignores_harmless_disabled_script() {
        let file = SourceFile {
            path: "ServerScriptService/Old.luau".into(),
            relative: "ServerScriptService/Old.luau".into(),
            kind: FileKind::Luau,
            instance_path: "ServerScriptService/Old".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let findings = check_disabled_script(&file, "print('old')", &BTreeMap::new(), &[]);
        assert!(findings.is_empty());
    }
}
