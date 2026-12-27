//! Output and finding filters for the command line.

use std::path::PathBuf;

use plut_core::Finding;
use plut_report::sarif::{Options as SarifOptions, Suppressed as SarifSuppressed};
use plut_report::style::Role;
use plut_report::{Tally, baseline};

use crate::color::{self, outln};
use crate::rules_cli::rule_infos;
use crate::triage;

/// Findings covered by the baseline, and findings that are not.
type Baselined = (Vec<Finding>, Vec<Finding>);

/// Triage-hidden findings with their reasons, and the remaining findings.
type TriagedResult = (Vec<Triaged>, Vec<Finding>);

/// A finding hidden by a triage decision, with the recorded reason.
#[derive(Debug, Clone)]
pub(crate) struct Triaged {
    pub(crate) finding: Finding,
    pub(crate) reason: String,
}

/// Everything the output stage needs.
pub(crate) struct Emit<'a> {
    pub(crate) format: plut_report::Format,
    pub(crate) files: usize,
    pub(crate) findings: &'a [Finding],
    pub(crate) tally: &'a Tally,
    pub(crate) elapsed: std::time::Duration,
    pub(crate) category: Option<&'a str>,
    pub(crate) suppressed: &'a [crate::suppress::Suppressed],
    pub(crate) triaged: &'a [Triaged],
}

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
) -> Result<TriagedResult, plut_core::Error> {
    let path = triage
        .cloned()
        .unwrap_or_else(|| PathBuf::from(triage::DEFAULT));
    let Some(document) = triage::Triage::load(&path)? else {
        return Ok((Vec::new(), findings));
    };
    let today = triage::today();
    let mut triaged = Vec::new();
    let mut kept = Vec::new();
    for finding in findings {
        if let Some(entry) = document.find_active(&finding, &today) {
            triaged.push(Triaged {
                reason: entry.reason.clone(),
                finding,
            });
        } else {
            kept.push(finding);
        }
    }
    Ok((triaged, kept))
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

pub(crate) fn emit(input: Emit<'_>) {
    match input.format {
        plut_report::Format::Human => {
            let theme = color::theme();
            let rendered = plut_report::human::render_with(input.findings, theme);
            if !rendered.is_empty() {
                color::text(format_args!("{rendered}"));
            }
            outln!("{}", input.tally.summary_line_with(input.elapsed, theme));
        }
        plut_report::Format::Json => {
            if let Ok(text) = plut_report::json::render(input.files, input.findings) {
                println!("{text}");
            }
        }
        plut_report::Format::Sarif => {
            let suppressed: Vec<SarifSuppressed<'_>> = input
                .suppressed
                .iter()
                .map(|item| SarifSuppressed {
                    finding: &item.finding,
                    reason: item.reason.as_deref(),
                    kind: "inSource",
                })
                .collect();
            let triaged: Vec<SarifSuppressed<'_>> = input
                .triaged
                .iter()
                .map(|item| SarifSuppressed {
                    finding: &item.finding,
                    reason: Some(item.reason.as_str()),
                    kind: "external",
                })
                .collect();
            let options = SarifOptions {
                category: input.category,
                suppressed: &suppressed,
                triaged: &triaged,
            };
            if let Ok(text) =
                plut_report::sarif::render_with_options(input.findings, &rule_infos(), &options)
            {
                println!("{text}");
            }
        }
        plut_report::Format::Markdown => {
            print!("{}", plut_report::markdown::render(input.findings));
        }
        plut_report::Format::Badge => {
            print!("{}", plut_report::badge::render(input.findings));
        }
        plut_report::Format::Prompt => {
            print!("{}", plut_report::prompt::render(input.findings));
        }
        plut_report::Format::GitLab => {
            print!("{}", plut_report::gitlab::render(input.findings));
        }
        plut_report::Format::CodeClimate => {
            print!("{}", plut_report::codeclimate::render(input.findings));
        }
        plut_report::Format::Junit => {
            print!("{}", plut_report::junit::render(input.findings));
        }
        plut_report::Format::SonarQube => {
            print!("{}", plut_report::sonarqube::render(input.findings));
        }
        plut_report::Format::Html => {
            print!(
                "{}",
                plut_report::html::render(input.findings, input.tally, input.elapsed)
            );
        }
    }
}
