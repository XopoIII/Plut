//! `GB601`: `ServerScriptService.LoadStringEnabled` is enabled in the place or project file.
//!
//! Enabling `LoadStringEnabled` allows any server script or injected payload to execute
//! arbitrary code strings via `loadstring()`. Unless the game specifically runs a sandboxed
//! script-builder, it should stay `false`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use plut_core::{Confidence, Finding, Severity, Span, Target};
use serde_json::Value;

use crate::{ContextMask, RuleMeta, TargetMask, with_remediation};

/// Metadata for `GB601`.
pub static GB601: RuleMeta = RuleMeta {
    id: "GB601",
    name: "loadstring-enabled-in-place",
    severity: Severity::Error,
    confidence: Confidence::High,
    cwe: Some(94),
    targets: TargetMask::ROBLOX,
    contexts: ContextMask::ALL,
    summary: "ServerScriptService.LoadStringEnabled is enabled in place or project settings",
    default_enabled: true,
};

/// Whether `GB601` is enabled under these rule switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB601.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB601.default_enabled,
    }
}

/// Build a `GB601` finding for a place or project file where `LoadStringEnabled` is `true`.
#[must_use]
pub fn finding_at(path: PathBuf, location: &str) -> Finding {
    with_remediation(
        Finding {
            rule: GB601.id.to_owned(),
            namespace: plut_core::Namespace::Gb,
            targets: vec![Target::Roblox],
            severity: GB601.severity,
            confidence: GB601.confidence,
            cwe: GB601.cwe,
            path,
            line: 1,
            column: 1,
            span: Span::new(0, 0),
            message: format!("ServerScriptService.LoadStringEnabled is true in {location}"),
            help: Some(
                "Set ServerScriptService.LoadStringEnabled to false so injected payloads \
                 cannot execute dynamic code via loadstring()."
                    .to_owned(),
            ),
            ..Default::default()
        },
        "With LoadStringEnabled set to true, any backdoor or unsafe server path can compile \
         and execute arbitrary Luau strings at runtime.",
        "Disable ServerScriptService.LoadStringEnabled in Roblox Studio properties and in \
         default.project.json.",
    )
}

/// Check `default.project.json` under `root` for `LoadStringEnabled: true`.
#[must_use]
pub fn check_project_file(root: &Path, switches: &BTreeMap<String, String>) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }
    let project_file = root.join("default.project.json");
    let Ok(text) = std::fs::read_to_string(&project_file) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };

    if has_loadstring_enabled(&value) {
        vec![finding_at(
            PathBuf::from("default.project.json"),
            "default.project.json",
        )]
    } else {
        Vec::new()
    }
}

fn has_loadstring_enabled(value: &Value) -> bool {
    let Some(tree) = value.get("tree") else {
        return false;
    };
    walk_tree(tree)
}

fn walk_tree(node: &Value) -> bool {
    let Some(map) = node.as_object() else {
        return false;
    };
    let is_sss = map
        .get("$className")
        .and_then(Value::as_str)
        .is_some_and(|class| class == "ServerScriptService");
    if is_sss
        && let Some(props) = map.get("$properties").and_then(Value::as_object)
        && props
            .get("LoadStringEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return true;
    }
    for (key, child) in map {
        if key == "ServerScriptService"
            && let Some(props) = child.get("$properties").and_then(Value::as_object)
            && props
                .get("LoadStringEnabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            return true;
        }
        if !key.starts_with('$') && walk_tree(child) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::has_loadstring_enabled;
    use serde_json::json;

    #[test]
    fn detects_loadstring_enabled_in_rojo_project() {
        let project = json!({
            "tree": {
                "$className": "DataModel",
                "ServerScriptService": {
                    "$className": "ServerScriptService",
                    "$properties": {
                        "LoadStringEnabled": true
                    }
                }
            }
        });
        assert!(has_loadstring_enabled(&project));
    }

    #[test]
    fn ignores_disabled_or_absent_loadstring() {
        let project = json!({
            "tree": {
                "$className": "DataModel",
                "ServerScriptService": {
                    "$className": "ServerScriptService",
                    "$properties": {
                        "LoadStringEnabled": false
                    }
                }
            }
        });
        assert!(!has_loadstring_enabled(&project));
    }
}
