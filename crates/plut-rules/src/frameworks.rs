//! Zero-config framework detection for popular Roblox networking and data libraries.
//!
//! Projects using Knit, Flamework, `ByteNet`, Zap, Warp, `BridgeNet2`, Red, `RbxNet`, or
//! `ProfileStore`/`ProfileService`/Lapis do not need to write boilerplate `[taint]` selectors
//! in `plut.toml`: Plut detects the library from dependencies or module paths and adds its
//! handler registration shapes automatically (while letting explicit `[taint]` entries take
//! precedence).

use std::collections::BTreeSet;

use plut_core::{Dependency, Project, SourceFile};
use plut_taint::{CallModel, HandlerShape};

/// Popular Roblox frameworks detected from a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Framework {
    /// Sleitnick's Knit framework (`Service.Client:Method(player, ...)`).
    Knit,
    /// Flamework networking (`@flamework/networking`: `connect`, `setCallback`).
    Flamework,
    /// `ByteNet` (`packet.listen(function(data, player))` -- player is parameter 2).
    ByteNet,
    /// Zap (`Zap.Event.On(...)`, `Zap.Func.SetCallback(...)`).
    Zap,
    /// `BridgeNet2` (`Bridge:Connect(...)`).
    BridgeNet2,
    /// Warp (`Warp.Server(...):Connect(...)`).
    Warp,
    /// Red (`Red.Server(...):On(...)`).
    Red,
    /// `RbxNet` (`@rbxts/net`: `Connect`, `SetCallback`).
    RbxNet,
    /// `ProfileStore` / `ProfileService` / Lapis / `DataStore2`.
    ProfileStore,
}

impl Framework {
    /// Human-readable framework name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Knit => "Knit",
            Self::Flamework => "Flamework",
            Self::ByteNet => "ByteNet",
            Self::Zap => "Zap",
            Self::BridgeNet2 => "BridgeNet2",
            Self::Warp => "Warp",
            Self::Red => "Red",
            Self::RbxNet => "RbxNet",
            Self::ProfileStore => "ProfileStore/ProfileService",
        }
    }
}

/// Detect Roblox frameworks from both package manifests and vendored file/instance paths.
#[must_use]
pub fn detect(project: &Project) -> BTreeSet<Framework> {
    let mut found = detect_dependencies(&project.dependencies);
    for file in &project.files {
        detect_file(file, &mut found);
    }
    found
}

/// Detect frameworks from dependency entries alone.
#[must_use]
pub fn detect_dependencies(dependencies: &[Dependency]) -> BTreeSet<Framework> {
    let mut found = BTreeSet::new();
    for dep in dependencies {
        classify_name(&dep.name, &mut found);
    }
    found
}

fn detect_file(file: &SourceFile, found: &mut BTreeSet<Framework>) {
    let rel = file.relative.to_string_lossy().to_ascii_lowercase();
    if rel.contains("bench")
        || rel.contains("example")
        || rel.contains("fixture")
        || rel.contains("test")
        || rel.contains("spec")
    {
        return;
    }
    if let Some(stem) = file.path.file_stem().and_then(|s| s.to_str()) {
        classify_name(stem, found);
    }
    for segment in file.instance_path.split('/') {
        classify_name(segment, found);
    }
}

fn classify_name(raw: &str, found: &mut BTreeSet<Framework>) {
    let lower = raw.to_ascii_lowercase();
    if lower == "knit" || lower.ends_with("/knit") || lower.contains("sleitnick/knit") {
        found.insert(Framework::Knit);
    }
    if lower.contains("flamework") {
        found.insert(Framework::Flamework);
    }
    if lower == "bytenet" || lower.ends_with("/bytenet") || lower.contains("ffrostfall/bytenet") {
        found.insert(Framework::ByteNet);
    }
    if lower == "zap" || lower.ends_with("/zap") || lower.contains("red-blox/zap") {
        found.insert(Framework::Zap);
    }
    if lower.contains("bridgenet") {
        found.insert(Framework::BridgeNet2);
    }
    if lower == "warp" || lower.ends_with("/warp") || lower.contains("eproblox/warp") {
        found.insert(Framework::Warp);
    }
    if lower.ends_with("/red") || lower.contains("red-blox/red") {
        found.insert(Framework::Red);
    }
    if lower.contains("rbxts/net") || lower == "@rbxts/net" {
        found.insert(Framework::RbxNet);
    }
    if !lower.contains("keepblox")
        && (lower.contains("profilestore")
            || lower.contains("profileservice")
            || lower == "lapis"
            || lower.ends_with("/lapis")
            || lower.contains("datastore2"))
    {
        found.insert(Framework::ProfileStore);
    }
}

/// Add framework-specific handler registration shapes to a `CallModel`.
///
/// Explicit entries from `[taint]` in `plut.toml` are already present in `model` and come
/// first in lookup order, so user overrides always win.
#[must_use]
pub fn apply_to_call_model(mut model: CallModel, frameworks: &BTreeSet<Framework>) -> CallModel {
    if frameworks.contains(&Framework::ByteNet) {
        // ByteNet invokes `packet.listen(function(data, player))`: player is parameter 2!
        model = model.with_handler_shape(
            "listen",
            HandlerShape {
                callback: Some(1),
                player: Some(2),
            },
        );
    }
    if frameworks.contains(&Framework::Flamework) {
        model = model
            .with_handler_shape(
                "setCallback",
                HandlerShape {
                    callback: Some(1),
                    player: Some(1),
                },
            )
            .with_handler_shape(
                "connect",
                HandlerShape {
                    callback: Some(1),
                    player: Some(1),
                },
            );
    }
    if frameworks.contains(&Framework::Zap) || frameworks.contains(&Framework::RbxNet) {
        model = model.with_handler_shape(
            "SetCallback",
            HandlerShape {
                callback: Some(1),
                player: Some(1),
            },
        );
    }
    if frameworks.contains(&Framework::Red) {
        model = model.with_handler_shape(
            "On",
            HandlerShape {
                callback: Some(1),
                player: Some(1),
            },
        );
    }
    model
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use plut_core::{Dependency, FileKind, ModelSource, Project, RunContext, SourceFile};

    use super::{Framework, apply_to_call_model, detect};
    use plut_taint::CallModel;

    #[test]
    fn detects_frameworks_from_deps_and_vendored_paths() {
        let project = Project {
            root: PathBuf::from("/proj"),
            files: vec![SourceFile {
                path: PathBuf::from("/proj/src/ServerScriptService/ProfileStore.luau"),
                relative: PathBuf::from("src/ServerScriptService/ProfileStore.luau"),
                kind: FileKind::Luau,
                instance_path: "ServerScriptService/ProfileStore".to_owned(),
                class_name: "ModuleScript".to_owned(),
                run_context: RunContext::Server,
            }],
            generated: 0,
            dependencies: vec![
                Dependency {
                    name: "ffrostfall/bytenet".to_owned(),
                    version: Some("0.4.6".to_owned()),
                },
                Dependency {
                    name: "@flamework/networking".to_owned(),
                    version: Some("1.2.0".to_owned()),
                },
            ],
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        };

        let found = detect(&project);
        assert!(found.contains(&Framework::ByteNet));
        assert!(found.contains(&Framework::Flamework));
        assert!(found.contains(&Framework::ProfileStore));

        let model = apply_to_call_model(CallModel::empty(), &found);
        let shape = model
            .handler_shape(&["packets".to_owned(), "buy".to_owned(), "listen".to_owned()])
            .expect("bytenet listen");
        assert_eq!(shape.player, Some(2));
        assert_eq!(shape.callback, Some(1));
    }
}
