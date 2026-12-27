//! Extra project-level security passes (place/project config, orphaned remotes,
//! `DataStore` shutdown safety, and rule-specific option filters).

use std::collections::BTreeMap;

use plut_core::{Config, Finding, Project, SourceFile};
use plut_rules::TargetMask;
use plut_syntax::LexedFile;

/// Whether the extra project rules need the parsed server/shared modules.
pub(super) fn needs_modules(switches: &BTreeMap<String, String>) -> bool {
    plut_rules::gb604::enabled(switches) || plut_rules::gb605::enabled(switches)
}

/// Whether the extra project rules need the parsed client modules.
pub(super) fn needs_clients(switches: &BTreeMap<String, String>) -> bool {
    plut_rules::gb604::enabled(switches)
}

/// Run the extra project-level rules and apply rule-specific option filters.
pub(super) fn run(
    project: &Project,
    modules: &[(SourceFile, LexedFile)],
    client_modules: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    config: &Config,
    targets: TargetMask,
    findings: &mut Vec<Finding>,
) {
    if !targets.intersects(TargetMask::ROBLOX) {
        return;
    }

    // Filter allowlisted GB205 numeric asset IDs configured in `[rule.GB205]`.
    if !config.rule.gb205.allowed_asset_ids.is_empty() {
        findings.retain(|finding| {
            if finding.rule != "GB205" {
                return true;
            }
            !config
                .rule
                .gb205
                .allowed_asset_ids
                .iter()
                .any(|id| finding.message.contains(&id.to_string()))
        });
    }

    findings.extend(plut_rules::gb601::check_project_file(
        &project.root,
        switches,
    ));
    findings.extend(plut_rules::gb604::check_project(
        modules,
        client_modules,
        switches,
    ));
    findings.extend(plut_rules::gb605::check_project(
        modules,
        &project.dependencies,
        switches,
    ));
}
