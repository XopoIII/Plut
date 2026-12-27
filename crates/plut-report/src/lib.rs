//! Output formats. Human first, because a developer reads the terminal before CI reads
//! anything.

pub mod badge;
pub mod baseline;
pub mod codeclimate;
pub mod gitlab;
pub mod html;
pub mod human;
pub mod json;
pub mod junit;
pub mod markdown;
pub mod precision;
pub mod prompt;
pub mod sarif;
pub mod sonarqube;
pub mod style;

use std::time::Duration;

use plut_core::{Finding, Severity};

use crate::style::{Role, Theme};

/// The output format selected on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Plain text for a terminal.
    Human,
    /// Machine-readable JSON.
    Json,
    /// SARIF 2.1.0 for code scanning.
    Sarif,
    /// A Markdown table for a pull request.
    Markdown,
    /// A one-line badge.
    Badge,
    /// A Markdown prompt for a coding agent.
    Prompt,
    /// A `GitLab` SAST report.
    GitLab,
    /// `Code Climate` issues.
    CodeClimate,
    /// `JUnit` XML.
    Junit,
    /// `SonarQube` generic issues.
    SonarQube,
    /// Self-contained interactive HTML report.
    Html,
}

impl Format {
    /// The lowercase name used on the command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Markdown => "markdown",
            Self::Badge => "badge",
            Self::Prompt => "prompt",
            Self::GitLab => "gitlab",
            Self::CodeClimate => "codeclimate",
            Self::Junit => "junit",
            Self::SonarQube => "sonarqube",
            Self::Html => "html",
        }
    }
}

/// The stable key shared by the machine formats: the context hash when the baseline
/// computed one, otherwise rule, path and line.
#[must_use]
pub fn fingerprint(finding: &Finding) -> String {
    finding.context_hash.clone().unwrap_or_else(|| {
        format!(
            "{}:{}:{}",
            finding.rule,
            finding.path.display(),
            finding.line
        )
    })
}

/// Counts for the summary line.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tally {
    /// Files that were analyzed.
    pub files: usize,
    /// Findings at error severity.
    pub errors: usize,
    /// Findings at warning severity.
    pub warnings: usize,
    /// Findings at info severity.
    pub info: usize,
    /// Findings suppressed by the baseline. Reported, never hidden.
    pub baselined: usize,
    /// Findings hidden by the triage file.
    pub triaged: usize,
    /// Findings removed by an inline suppression comment.
    pub suppressed: usize,
}

impl Tally {
    /// Count findings by severity.
    #[must_use]
    pub fn new(files: usize, findings: &[Finding]) -> Self {
        let mut tally = Self {
            files,
            ..Self::default()
        };

        for finding in findings {
            match finding.severity {
                Severity::Error => tally.errors += 1,
                Severity::Warning => tally.warnings += 1,
                Severity::Info => tally.info += 1,
            }
        }

        tally
    }

    /// Findings at or above a severity.
    #[must_use]
    pub fn at_least(&self, level: Severity) -> usize {
        match level {
            Severity::Info => self.errors + self.warnings + self.info,
            Severity::Warning => self.errors + self.warnings,
            Severity::Error => self.errors,
        }
    }

    /// The one line printed after the findings.
    #[must_use]
    pub fn summary_line(&self, elapsed: Duration) -> String {
        self.summary_line_with(elapsed, Theme::plain())
    }

    /// The summary line painted for a terminal.
    ///
    /// The text is identical to [`Tally::summary_line`]; only the colour changes.
    #[must_use]
    pub fn summary_line_with(&self, elapsed: Duration, theme: Theme) -> String {
        let findings = self.errors + self.warnings + self.info;
        let triaged = if self.triaged == 0 {
            String::new()
        } else {
            format!(
                ", {} triaged",
                theme.paint(Role::Faint, false, &self.triaged.to_string())
            )
        };
        format!(
            "{} files, {} ({}), {} suppressed, {} baselined{triaged}, {}",
            theme.paint(Role::Strong, true, &self.files.to_string()),
            theme.paint(
                if findings == 0 {
                    Role::Muted
                } else {
                    Role::Strong
                },
                findings > 0,
                &plural(findings, "finding", "findings")
            ),
            [
                count(self.errors, "error", "errors", Role::Err, theme),
                count(self.warnings, "warning", "warnings", Role::Warn, theme),
                count(self.info, "info", "info", Role::Info, theme),
            ]
            .join(", "),
            theme.paint(Role::Faint, false, &self.suppressed.to_string()),
            theme.paint(Role::Faint, false, &self.baselined.to_string()),
            theme.paint(Role::Faint, false, &format!("{}ms", elapsed.as_millis()))
        )
    }
}

/// One severity count, with the number carrying the colour.
fn count(value: usize, one: &str, many: &str, role: Role, theme: Theme) -> String {
    let word = if value == 1 { one } else { many };
    let role = if value == 0 { Role::Muted } else { role };
    format!(
        "{} {}",
        theme.paint(role, value > 0, &value.to_string()),
        theme.paint(Role::Muted, false, word)
    )
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 {
        format!("{count} {one}")
    } else {
        format!("{count} {many}")
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Tally;
    use crate::style::Theme;

    #[test]
    fn summary_line_is_readable() {
        let tally = Tally {
            files: 12,
            errors: 1,
            warnings: 2,
            info: 0,
            baselined: 3,
            triaged: 0,
            suppressed: 4,
        };
        assert_eq!(
            tally.summary_line(Duration::from_millis(41)),
            "12 files, 3 findings (1 error, 2 warnings, 0 info), 4 suppressed, 3 baselined, 41ms"
        );
    }

    #[test]
    fn the_summary_names_triaged_findings() {
        let tally = Tally {
            files: 1,
            triaged: 2,
            ..Tally::default()
        };
        assert!(tally.summary_line(Duration::ZERO).contains("2 triaged"));
    }

    #[test]
    fn the_styled_summary_keeps_the_plain_text() {
        let tally = Tally {
            files: 12,
            errors: 1,
            warnings: 2,
            info: 0,
            baselined: 3,
            triaged: 2,
            suppressed: 4,
        };
        let elapsed = Duration::from_millis(41);

        assert_eq!(
            tally.summary_line_with(elapsed, Theme::plain()),
            tally.summary_line(elapsed)
        );
    }
}
