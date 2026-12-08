//! The JSON document the runner reads. One manifest describes one runtime invocation.

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_core::{FileKind, Project, Target};
use plut_syntax::ParsedFile;
use serde_json::{Value, json};

/// The protocol version both sides speak. The runner reports it; a mismatch is an error.
pub(crate) const PROTOCOL: u64 = 2;

/// The manifest for a full scan: every Luau file, with its run context and taint facts.
pub(crate) fn scan(
    project: &Project,
    rules: &[PathBuf],
    switches: &BTreeMap<String, String>,
    targets: &[Target],
) -> Value {
    let target_names = target_names(targets);

    let files: Vec<Value> = project
        .files
        .iter()
        .filter(|file| file.kind == FileKind::Luau)
        .map(|file| {
            let taint = std::fs::read_to_string(&file.path)
                .ok()
                .and_then(|source| ParsedFile::parse(&source).ok())
                .map(|parsed| plut_rules::facts::collect(file, &parsed));

            json!({
                "path": file.path.to_string_lossy(),
                "relative": file.relative.to_string_lossy(),
                "context": file.run_context.as_str(),
                "targets": target_names.clone(),
                "taint": taint,
            })
        })
        .collect();

    let dependencies: Vec<Value> = project
        .dependencies
        .iter()
        .map(|dependency| json!({ "name": dependency.name, "version": dependency.version }))
        .collect();

    let mut document = base(rules, switches, targets, "scan");
    if let Some(object) = document.as_object_mut() {
        object.insert("files".to_owned(), Value::Array(files));
        object.insert("dependencies".to_owned(), Value::Array(dependencies));
    }
    document
}

/// The manifest for a validation run: the rules and capabilities, no project files.
pub(crate) fn validate(rules: &[PathBuf], targets: &[Target]) -> Value {
    base(rules, &BTreeMap::new(), targets, "validate")
}

fn base(
    rules: &[PathBuf],
    switches: &BTreeMap<String, String>,
    targets: &[Target],
    mode: &str,
) -> Value {
    let names: Vec<String> = rules
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();

    json!({
        "protocol": PROTOCOL,
        "mode": mode,
        "tool": {
            "name": "plut",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "runtime": {
            "minLuneBlox": "0.14.0",
            "astVersion": 1,
            "capabilities": ["ast", "taint"],
        },
        "model": "rojo",
        "targets": target_names(targets),
        "rules": names,
        "switches": switches,
    })
}

fn target_names(targets: &[Target]) -> Vec<&'static str> {
    targets.iter().map(|target| target.as_str()).collect()
}

#[cfg(test)]
mod tests {
    use super::{PROTOCOL, validate};
    use plut_core::Target;

    #[test]
    fn a_validate_manifest_lists_no_files() {
        let document = validate(&[], &[Target::Roblox]);
        assert_eq!(document["protocol"].as_u64(), Some(PROTOCOL));
        assert_eq!(document["mode"], "validate");
        assert!(document.get("files").is_none());
        assert!(document["rules"].is_array());
    }
}
