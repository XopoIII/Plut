//! Output and finding filters for the command line.

use std::path::PathBuf;

use plut_core::Finding;
use plut_report::style::Role;
use plut_report::{Tally, baseline};

use crate::color::{self, outln};
use crate::rules_cli::rule_infos;
use crate::triage;

/// Findings covered by the baseline, and findings that are not.
type Baselined = (Vec<Finding>, Vec<Finding>);

/// Write the current findings as the new baseline.
pub(crate) fn write_baseline(
    baseline: Option<&PathBuf>,
    findings: &[Finding],
) -> Result<(), plut_core::Error> {
    let path = baseline
        .cloned()
        .unwrap_or_else(|| PathBuf::from("plut-baseline.json"));
    let document = baseline::Baseline::from_findings(findings);
    document
        .write(&path)
        .map_err(|source| plut_core::Error::Write {
            path: path.clone(),
            source,
        })?;
    let theme = color::theme();
    outln!(
        "wrote {} findings to {}",
        theme.paint(Role::Strong, true, &findings.len().to_string()),
        theme.paint(Role::Muted, false, &path.display().to_string())
    );
    Ok(())
}

/// Split the findings into the ones covered by the triage file and the ones that are not.
pub(crate) fn apply_triage(
    triage: Option<&PathBuf>,
    findings: Vec<Finding>,
) -> Result<Baselined, plut_core::Error> {
    let path = triage
        .cloned()
        .unwrap_or_else(|| PathBuf::from(triage::DEFAULT));
    let Some(document) = triage::Triage::load(&path)? else {
        return Ok((Vec::new(), findings));
    };
    let today = triage::today();

    Ok(findings
        .into_iter()
        .partition(|finding| document.contains(finding, &today)))
}

/// Split the findings into the ones covered by the baseline and the ones that are not.
pub(crate) fn apply_baseline(
    baseline: Option<&PathBuf>,
    findings: Vec<Finding>,
) -> Result<Baselined, plut_core::Error> {
    let path = baseline
        .cloned()
        .unwrap_or_else(|| PathBuf::from("plut-baseline.json"));
    let frozen = baseline::Baseline::load(&path).map_err(|source| plut_core::Error::Read {
        path: path.clone(),
        source,
    })?;

    Ok(findings.into_iter().partition(|finding| {
        frozen
            .as_ref()
            .is_some_and(|baseline| baseline.contains(finding))
    }))
}

pub(crate) fn emit(
    format: plut_report::Format,
    files: usize,
    findings: &[Finding],
    tally: &Tally,
    elapsed: std::time::Duration,
) {
    match format {
        plut_report::Format::Human => {
            let theme = color::theme();
            let rendered = plut_report::human::render_with(findings, theme);
            if !rendered.is_empty() {
                color::text(format_args!("{rendered}"));
            }
            outln!("{}", tally.summary_line_with(elapsed, theme));
        }
        plut_report::Format::Json => {
            if let Ok(text) = plut_report::json::render(files, findings) {
                println!("{text}");
            }
        }
        plut_report::Format::Sarif => {
            if let Ok(text) = plut_report::sarif::render_with_rules(findings, &rule_infos()) {
                println!("{text}");
            }
        }
        plut_report::Format::Markdown => {
            print!("{}", plut_report::markdown::render(findings));
        }
        plut_report::Format::Badge => {
            print!("{}", plut_report::badge::render(findings));
        }
        plut_report::Format::Prompt => {
            print!("{}", plut_report::prompt::render(findings));
        }
        plut_report::Format::GitLab => {
            print!("{}", plut_report::gitlab::render(findings));
        }
        plut_report::Format::CodeClimate => {
            print!("{}", plut_report::codeclimate::render(findings));
        }
        plut_report::Format::Junit => {
            print!("{}", plut_report::junit::render(findings));
        }
        plut_report::Format::SonarQube => {
            print!("{}", plut_report::sonarqube::render(findings));
        }
    }
}
