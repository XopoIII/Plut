//! `--diff-base`: keep only findings in files changed since a revision.
//!
//! The file list comes from git, relative to the project root, so a finding's
//! project-relative path compares directly. Untracked files are included: a new
//! script is part of the change even before it is added.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use plut_core::{Error, Finding};

/// The files changed since `base`, relative to `root`.
pub(crate) fn changed_files(root: &Path, base: &str) -> Result<BTreeSet<PathBuf>, Error> {
    let mut files = git_paths(root, &["diff", "--name-only", "-z", "--relative", base])?;
    files.extend(git_paths(
        root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?);
    Ok(files)
}

fn git_paths(root: &Path, args: &[&str]) -> Result<BTreeSet<PathBuf>, Error> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(Error::Git)?;

    if !output.status.success() {
        return Err(Error::GitFailed {
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    Ok(parse_paths(&output.stdout))
}

/// Split NUL-separated git output into paths.
fn parse_paths(bytes: &[u8]) -> BTreeSet<PathBuf> {
    bytes
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| PathBuf::from(String::from_utf8_lossy(entry).into_owned()))
        .collect()
}

/// Keep the findings whose path is in the changed set.
pub(crate) fn filter(findings: Vec<Finding>, changed: &BTreeSet<PathBuf>) -> Vec<Finding> {
    findings
        .into_iter()
        .filter(|finding| changed.contains(&finding.path))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use plut_core::Finding;

    use super::{filter, parse_paths};

    #[test]
    fn nul_separated_paths_are_split() {
        let paths = parse_paths(b"src/A.luau\0src/B.server.luau\0");
        assert_eq!(paths.len(), 2);
        assert!(paths.contains(&PathBuf::from("src/A.luau")));
    }

    #[test]
    fn only_findings_in_changed_files_survive() {
        let changed = BTreeSet::from([PathBuf::from("src/A.luau")]);
        let findings = vec![
            Finding {
                path: "src/A.luau".into(),
                ..Finding::default()
            },
            Finding {
                path: "src/B.luau".into(),
                ..Finding::default()
            },
        ];

        let kept = filter(findings, &changed);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].path, PathBuf::from("src/A.luau"));
    }
}
