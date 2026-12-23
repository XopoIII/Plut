//! The triage file: reviewed findings that a team accepted or rejected.
//!
//! A baseline freezes a backlog; triage records a decision. Each entry is keyed by the
//! finding fingerprint (`context_hash`, also printed as `fingerprint` in JSON output),
//! with a status, a reason and an optional owner and expiry. An expired entry stops
//! hiding its finding: the finding comes back for review instead of staying silent.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args as ClapArgs, Subcommand, ValueEnum};
use plut_core::{Error, Finding};
use serde::{Deserialize, Serialize};

use crate::color::{outln, report_error, theme};
use plut_report::style::Role;

/// The file read automatically when it exists.
pub(crate) const DEFAULT: &str = "plut-triage.json";

/// Why an entry exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Status {
    /// Real, but accepted for now.
    AcceptedRisk,
    /// Reviewed and rejected.
    FalsePositive,
}

impl Status {
    /// The name used in the file and the terminal.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedRisk => "accepted-risk",
            Self::FalsePositive => "false-positive",
        }
    }
}

/// One reviewed finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Entry {
    /// The finding fingerprint.
    pub(crate) fingerprint: String,
    /// The decision.
    pub(crate) status: Status,
    /// Why the decision was made.
    pub(crate) reason: String,
    /// The rule that produced the finding, when recorded for precision reporting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rule: Option<String>,
    /// Who owns the decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<String>,
    /// Last day the entry applies, as `YYYY-MM-DD`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expires: Option<String>,
}

impl Entry {
    /// Whether the entry still applies on `today`.
    fn active(&self, today: &str) -> bool {
        self.expires
            .as_deref()
            .is_none_or(|expires| expires >= today)
    }
}

/// The document on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Triage {
    /// One entry per reviewed finding.
    pub(crate) entries: Vec<Entry>,
}

impl Triage {
    /// Read the file, or `None` when it does not exist.
    pub(crate) fn load(path: &Path) -> Result<Option<Self>, Error> {
        if !path.is_file() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|source| Error::ParseJson {
                path: path.to_path_buf(),
                source,
            })
    }

    /// Write the document.
    pub(crate) fn save(&self, path: &Path) -> Result<(), Error> {
        let text = serde_json::to_string_pretty(self).map_err(|source| Error::ParseJson {
            path: path.to_path_buf(),
            source,
        })?;
        std::fs::write(path, format!("{text}\n")).map_err(|source| Error::Write {
            path: path.to_path_buf(),
            source,
        })
    }

    /// The active entry hiding this finding, when one exists.
    #[must_use]
    pub(crate) fn find_active<'a>(&'a self, finding: &Finding, today: &str) -> Option<&'a Entry> {
        let hash = finding.context_hash.as_ref()?;
        self.entries
            .iter()
            .find(|entry| entry.fingerprint == *hash && entry.active(today))
    }

    /// Insert or replace one entry.
    pub(crate) fn set(&mut self, entry: Entry) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|known| known.fingerprint == entry.fingerprint)
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
        self.entries
            .sort_by(|left, right| left.fingerprint.cmp(&right.fingerprint));
    }

    /// Remove one entry; returns whether it existed.
    pub(crate) fn remove(&mut self, fingerprint: &str) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|entry| entry.fingerprint != fingerprint);
        self.entries.len() != before
    }
}

/// Today as `YYYY-MM-DD`, from the system clock.
#[must_use]
pub(crate) fn today() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    date_from_days(i64::try_from(seconds / 86_400).unwrap_or(0))
}

/// A civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
fn date_from_days(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}")
}

/// Arguments for `plut triage`.
#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the triage entries.
    List {
        /// The triage file.
        #[arg(long, value_name = "FILE", default_value = DEFAULT)]
        file: PathBuf,
    },
    /// Record a decision for one finding fingerprint.
    Add {
        /// The fingerprint, printed by `--format json` or SARIF.
        fingerprint: String,
        /// The decision.
        #[arg(long, value_enum)]
        status: Status,
        /// Why the decision was made.
        #[arg(long)]
        reason: String,
        /// The rule that produced the finding, for `plut precision --triage`.
        #[arg(long, value_name = "ID")]
        rule: Option<String>,
        /// Who owns the decision.
        #[arg(long)]
        owner: Option<String>,
        /// Last day it applies, as YYYY-MM-DD.
        #[arg(long)]
        expires: Option<String>,
        /// The triage file.
        #[arg(long, value_name = "FILE", default_value = DEFAULT)]
        file: PathBuf,
    },
    /// Remove one entry.
    Remove {
        /// The fingerprint.
        fingerprint: String,
        /// The triage file.
        #[arg(long, value_name = "FILE", default_value = DEFAULT)]
        file: PathBuf,
    },
}

/// Run `plut triage`.
pub(crate) fn run(args: &Args) -> ExitCode {
    match &args.command {
        Command::List { file } => list(file),
        Command::Add {
            fingerprint,
            status,
            reason,
            rule,
            owner,
            expires,
            file,
        } => {
            let rule = match normalise_rule(rule.as_deref()) {
                Ok(rule) => rule,
                Err(message) => {
                    report_error(message);
                    return ExitCode::from(3);
                }
            };
            add(
                file,
                fingerprint,
                *status,
                reason,
                rule,
                owner.clone(),
                expires.clone(),
            )
        }
        Command::Remove { fingerprint, file } => remove(file, fingerprint),
    }
}

fn list(path: &Path) -> ExitCode {
    match Triage::load(path) {
        Ok(Some(document)) => {
            let today = today();
            let theme = theme();
            for entry in &document.entries {
                let state = if entry.active(&today) {
                    String::new()
                } else {
                    theme.paint(Role::Warn, true, " [expired]")
                };
                let rule = entry
                    .rule
                    .as_ref()
                    .map_or_else(String::new, |rule| format!(" [{rule}]"));
                outln!(
                    "{} {}{rule}{state}",
                    theme.paint(Role::Muted, false, &entry.fingerprint),
                    theme.paint(Role::Strong, true, entry.status.as_str()),
                );
                outln!("  {}", entry.reason);
            }
            ExitCode::SUCCESS
        }
        Ok(None) => {
            outln!(
                "{}",
                theme().paint(Role::Muted, false, &format!("no {}", path.display()))
            );
            ExitCode::SUCCESS
        }
        Err(error) => fail(error),
    }
}

fn normalise_rule(rule: Option<&str>) -> Result<Option<String>, String> {
    let Some(rule) = rule else {
        return Ok(None);
    };
    let rule = rule.trim();
    let valid = !rule.is_empty()
        && rule.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && rule.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        return Err(format!(
            "rule '{rule}' is not a rule ID such as GB101 or C001"
        ));
    }
    Ok(Some(rule.to_ascii_uppercase()))
}

fn add(
    path: &Path,
    fingerprint: &str,
    status: Status,
    reason: &str,
    rule: Option<String>,
    owner: Option<String>,
    expires: Option<String>,
) -> ExitCode {
    let mut document = match Triage::load(path) {
        Ok(document) => document.unwrap_or_default(),
        Err(error) => return fail(error),
    };
    document.set(Entry {
        fingerprint: fingerprint.to_owned(),
        status,
        reason: reason.to_owned(),
        rule,
        owner,
        expires,
    });
    save(path, &document)
}

fn remove(path: &Path, fingerprint: &str) -> ExitCode {
    let mut document = match Triage::load(path) {
        Ok(Some(document)) => document,
        Ok(None) => {
            outln!(
                "{}",
                theme().paint(Role::Muted, false, &format!("no {}", path.display()))
            );
            return ExitCode::SUCCESS;
        }
        Err(error) => return fail(error),
    };

    if !document.remove(fingerprint) {
        outln!(
            "{}",
            theme().paint(Role::Muted, false, "no entry with that fingerprint")
        );
        return ExitCode::SUCCESS;
    }
    save(path, &document)
}

fn save(path: &Path, document: &Triage) -> ExitCode {
    match document.save(path) {
        Ok(()) => {
            outln!(
                "{} {}",
                theme().paint(Role::Accent, true, "wrote"),
                theme().paint(Role::Muted, false, &path.display().to_string())
            );
            ExitCode::SUCCESS
        }
        Err(error) => fail(error),
    }
}

fn fail(error: Error) -> ExitCode {
    report_error(error);
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use plut_core::Finding;

    use super::{Entry, Status, Triage, date_from_days};

    fn entry(fingerprint: &str, expires: Option<&str>) -> Entry {
        Entry {
            fingerprint: fingerprint.to_owned(),
            status: Status::AcceptedRisk,
            reason: "reviewed".to_owned(),
            rule: None,
            owner: None,
            expires: expires.map(str::to_owned),
        }
    }

    #[test]
    fn an_active_entry_matches_its_fingerprint() {
        let document = Triage {
            entries: vec![entry("abc", None)],
        };
        let finding = Finding {
            context_hash: Some("abc".to_owned()),
            ..Finding::default()
        };
        assert!(document.find_active(&finding, "2026-12-19").is_some());
    }

    #[test]
    fn an_expired_entry_stops_matching() {
        let document = Triage {
            entries: vec![entry("abc", Some("2026-01-01"))],
        };
        let finding = Finding {
            context_hash: Some("abc".to_owned()),
            ..Finding::default()
        };
        assert!(document.find_active(&finding, "2026-12-19").is_none());
    }

    #[test]
    fn a_finding_without_a_fingerprint_never_matches() {
        let document = Triage {
            entries: vec![entry("abc", None)],
        };
        assert!(
            document
                .find_active(&Finding::default(), "2026-12-19")
                .is_none()
        );
    }

    #[test]
    fn setting_replaces_and_sorts() {
        let mut document = Triage::default();
        document.set(entry("b", None));
        document.set(entry("a", None));
        document.set(entry("b", Some("2027-01-01")));

        assert_eq!(document.entries.len(), 2);
        assert_eq!(document.entries[0].fingerprint, "a");
        assert_eq!(document.entries[1].expires.as_deref(), Some("2027-01-01"));
    }

    #[test]
    fn removing_reports_whether_it_existed() {
        let mut document = Triage {
            entries: vec![entry("a", None)],
        };
        assert!(document.remove("a"));
        assert!(!document.remove("a"));
    }

    #[test]
    fn dates_come_from_unix_days() {
        assert_eq!(date_from_days(0), "1970-01-01");
        assert_eq!(date_from_days(10_957), "2000-01-01");
        assert_eq!(date_from_days(19_723), "2024-01-01");
    }
    #[test]
    fn a_rule_field_round_trips_and_old_files_still_load() {
        let text = r#"{"entries":[{"fingerprint":"a","status":"accepted-risk","reason":"ok"}]}"#;
        let old: Triage = serde_json::from_str(text).expect("old file");
        assert_eq!(old.entries[0].rule, None);
        let mut document = old;
        let mut item = entry("a", None);
        item.rule = Some("GB101".to_owned());
        document.set(item);
        let written = serde_json::to_string(&document).expect("json");
        assert!(written.contains("\"rule\":\"GB101\""));
    }

    #[test]
    fn rule_ids_are_normalised_and_invalid_ids_are_rejected() {
        assert_eq!(
            super::normalise_rule(Some("gb101")).expect("valid"),
            Some("GB101".to_owned())
        );
        assert_eq!(super::normalise_rule(None).expect("none"), None);
        assert!(super::normalise_rule(Some("GB 101")).is_err());
        assert!(super::normalise_rule(Some("101")).is_err());
    }
}
