//! Resolve the rule files the `plut rules` commands operate on.

use std::path::{Path, PathBuf};

use plut_core::Config;

use crate::custom;

/// `[custom].dir` when no path is given, otherwise the explicit files and directories.
pub(super) fn resolve(root: &Path, config: &Config, paths: &[PathBuf]) -> Vec<PathBuf> {
    if paths.is_empty() {
        custom::discover(root, config)
    } else {
        expand(paths)
    }
}

/// A directory contributes its `*.luau` files; a file is taken as-is. Sorted and
/// de-duplicated so the report order is stable.
fn expand(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut rules = Vec::new();
    for path in paths {
        if path.is_dir() {
            let Ok(entries) = std::fs::read_dir(path) else {
                continue;
            };
            rules.extend(
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.path())
                    .filter(|path| path.is_file() && is_luau(path)),
            );
        } else {
            rules.push(path.clone());
        }
    }
    rules.sort();
    rules.dedup();
    rules
}

fn is_luau(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "luau")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::expand;

    #[test]
    fn a_directory_contributes_only_luau_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let root = std::env::temp_dir().join(format!("plut-paths-{nanos}"));
        std::fs::create_dir_all(&root).expect("temp dir");
        std::fs::write(root.join("rule.luau"), "return {}\n").expect("rule");
        std::fs::write(root.join("notes.txt"), "ignore me\n").expect("notes");

        let rules = expand(std::slice::from_ref(&root));
        assert_eq!(rules, vec![root.join("rule.luau")]);

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_explicit_file_is_kept() {
        assert_eq!(
            expand(&[PathBuf::from("some/rule.luau")]),
            vec![PathBuf::from("some/rule.luau")]
        );
    }
}
