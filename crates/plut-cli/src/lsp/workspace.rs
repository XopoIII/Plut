//! Cached workspace config and project model for the language server.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use plut_core::{Config, FileKind, Finding, ModelSource, Project, RunContext, SourceFile};
use plut_rules::FileCtx;
use plut_syntax::ParsedFile;
use serde_json::Value;

use super::{Document, diagnostic};

/// The cached project model and configuration for one workspace root.
pub(super) struct Workspace {
    pub(super) root: PathBuf,
    config: Config,
    project: Option<Project>,
    call_model: plut_taint::CallModel,
}

impl Workspace {
    /// Load the config and project model on disk, without generating a sourcemap.
    pub(super) fn load(root: &Path) -> Self {
        let config = Config::load(None, root).unwrap_or_default();
        let project = Project::load(root, &config, None, false).ok();
        let call_model = plut_rules::call_model::from_config(&config.taint);
        Self {
            root: root.to_path_buf(),
            config,
            project,
            call_model,
        }
    }

    /// Reload after a save that may change the config, sourcemap or project layout.
    pub(super) fn refresh(&mut self) {
        *self = Self::load(&self.root);
    }

    /// The source file metadata for an open document or a project path.
    fn source_for(&self, path: &Path) -> SourceFile {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Some(project) = &self.project
            && let Some(file) = project.files.iter().find(|file| {
                file.path == canonical
                    || fs::canonicalize(&file.path).is_ok_and(|item| item == canonical)
            })
        {
            return file.clone();
        }

        let relative = path.strip_prefix(&self.root).map_or_else(
            |_| PathBuf::from(path.file_name().unwrap_or_default()),
            Path::to_path_buf,
        );
        let allow_guessing = self.config.project.contexts == plut_core::config::Contexts::Paths
            || self
                .project
                .as_ref()
                .is_some_and(|project| project.model != ModelSource::Plain);
        let run_context = RunContext::resolve_in(&relative, "", allow_guessing);
        SourceFile {
            path: path.to_path_buf(),
            relative,
            kind: if path.extension().and_then(|value| value.to_str()) == Some("blink") {
                FileKind::Blink
            } else {
                FileKind::Luau
            },
            instance_path: String::new(),
            class_name: "Script".to_owned(),
            run_context,
        }
    }

    /// Run the project scan on disk and return diagnostics grouped by relative path.
    pub(super) fn diagnostics(&self) -> Vec<(PathBuf, Vec<Value>)> {
        let Some(project) = &self.project else {
            return Vec::new();
        };
        let switches = crate::switches::switches_with(&self.config, false);
        let targets = crate::rules_cli::resolve_targets(
            &self.config,
            matches!(project.model, ModelSource::Plain),
            &[],
        );
        let target_mask = plut_rules::TargetMask::from_targets(&targets);
        let rules = plut_rules::enabled_for(&switches, target_mask);
        let mut findings =
            crate::analyze::project(project, &rules, &switches, &self.config, target_mask);
        findings.extend(crate::custom::check(
            project,
            &self.config,
            &switches,
            &targets,
        ));

        let mut filtered = findings;
        let _suppressed = crate::suppress::apply(&self.root, &mut filtered);
        let triage_path = self.root.join(crate::triage::DEFAULT);
        let filtered = match crate::output::apply_triage(Some(&triage_path), filtered) {
            Ok((_triaged, kept)) => kept,
            Err(_) => Vec::new(),
        };
        let baseline_path = self.root.join("plut-baseline.json");
        let filtered = match crate::output::apply_baseline(Some(&baseline_path), filtered) {
            Ok((_baselined, kept)) => kept,
            Err(_) => Vec::new(),
        };

        let mut by_path: BTreeMap<PathBuf, Vec<&Finding>> = BTreeMap::new();
        for finding in &filtered {
            by_path
                .entry(finding.path.clone())
                .or_default()
                .push(finding);
        }

        by_path
            .into_iter()
            .filter_map(|(path, findings)| {
                let source = fs::read_to_string(project.root.join(&path)).ok()?;
                let parsed = ParsedFile::parse(&source).ok()?;
                let diagnostics = findings
                    .into_iter()
                    .map(|finding| diagnostic(&source, &parsed, finding))
                    .collect();
                Some((path, diagnostics))
            })
            .collect()
    }
}

/// File-level findings for an open buffer, using the cached workspace when present.
pub(super) fn findings(
    workspace: Option<&Workspace>,
    document: &Document,
    parsed: &ParsedFile,
) -> Vec<Finding> {
    let default = Config::default();
    let (config, file) = match workspace {
        Some(workspace) => (
            workspace.config.clone(),
            workspace.source_for(&document.path),
        ),
        None => (
            default,
            SourceFile {
                path: document.path.clone(),
                relative: document
                    .path
                    .file_name()
                    .map_or_else(|| document.path.clone(), PathBuf::from),
                kind: FileKind::Luau,
                instance_path: String::new(),
                class_name: "Script".to_owned(),
                run_context: RunContext::resolve(&document.path, ""),
            },
        ),
    };

    let rules = match workspace {
        Some(workspace) => {
            let targets = crate::rules_cli::resolve_targets(
                &config,
                workspace
                    .project
                    .as_ref()
                    .is_none_or(|project| project.model == ModelSource::Plain),
                &[],
            );
            let mask = plut_rules::TargetMask::from_targets(&targets);
            plut_rules::enabled_for(&config.rules, mask)
        }
        None => plut_rules::enabled(&config.rules),
    };
    let empty_model = plut_taint::CallModel::EMPTY;
    let call_model = workspace.map_or(&empty_model, |workspace| &workspace.call_model);
    let dependencies = workspace
        .and_then(|workspace| workspace.project.as_ref())
        .map_or(&[][..], |project| project.dependencies.as_slice());
    let ctx = FileCtx {
        file: &file,
        parsed,
        dependencies,
        call_model,
    };

    let mut findings = Vec::new();
    for rule in rules {
        if rule.meta().contexts.contains(file.run_context) {
            findings.extend(rule.check_with(&ctx, &config.semantics));
        }
    }
    crate::suppress::filter_source(&document.text, &mut findings);
    findings
}
