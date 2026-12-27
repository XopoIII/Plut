//! Custom rules: Luau files under `.plut/rules`, executed by `LuneBlox`.
//!
//! The analyzer does not embed a Luau runtime. A rule is a Luau file that returns a
//! table; this module writes a manifest, runs the runtime once for the project, and turns
//! the JSON findings back into [`Finding`]s. A missing runtime is a note, not a failed
//! scan: a project without custom rules never needs it.

mod declarative;
mod finding;
mod manifest;
mod runner;
mod workspace;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use plut_core::{Config, Finding, Project};

pub(crate) use finding::ScanOutput;

/// Run every custom rule that applies to the project.
///
/// A project without a rules directory, or without an installed runtime, shares the same
/// quiet path: nothing is reported and the built-in scan is untouched.
#[must_use]
pub(crate) fn check(
    project: &Project,
    config: &Config,
    switches: &BTreeMap<String, String>,
    targets: &[plut_core::Target],
) -> Vec<Finding> {
    let mut findings = declarative::check(project, config, switches, targets);
    let rules = discover(&project.root, config);
    if rules.is_empty() {
        return findings;
    }

    match scan(project, config, switches, &rules, targets) {
        Ok(scan) => {
            findings.extend(scan.findings);
            findings
        }
        Err(note) => {
            crate::color::report_error(note);
            findings
        }
    }
}

/// Run a scan and keep the error count, so a caller that must not ignore a broken rule
/// can fail instead of reporting a quiet pass.
pub(crate) fn scan(
    project: &Project,
    config: &Config,
    switches: &BTreeMap<String, String>,
    rules: &[PathBuf],
    targets: &[plut_core::Target],
) -> Result<ScanOutput, String> {
    runner::scan(project, config, switches, rules, targets)
}

/// Load and validate the rules themselves, without analyzing project files.
///
/// `rules` is the list of files to load; the caller decides whether it comes from
/// `[custom].dir` or from explicit paths. The returned document is the runner's own
/// report: `rules`, `errors`, `skipped` and `capabilities`.
pub(crate) fn validate(
    root: &Path,
    config: &Config,
    rules: &[PathBuf],
    targets: &[plut_core::Target],
) -> Result<serde_json::Value, String> {
    runner::validate(root, config, rules, targets)
}

/// Every `*.luau` file in `[custom].dir` and `[custom].include`, sorted for a stable
/// manifest. Included directories are how a vendored rule pack is added.
pub(crate) fn discover(root: &Path, config: &Config) -> Vec<PathBuf> {
    let mut directories = vec![root.join(&config.custom.dir)];
    directories.extend(
        config
            .custom
            .include
            .iter()
            .map(|directory| root.join(directory)),
    );

    let mut rules = Vec::new();
    for directory in directories {
        rules.extend(rules_in(&directory));
    }
    rules.sort();
    rules.dedup();
    rules
}

fn rules_in(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };

    entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path.extension().is_some_and(|ext| ext == "luau"))
        .collect()
}
