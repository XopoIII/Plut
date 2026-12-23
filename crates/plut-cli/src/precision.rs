//! `plut precision`: per-rule precision from reviewed findings.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::ValueEnum;
use plut_report::precision::{Review, Score, scores};
use plut_report::style::{Role, Theme};

use crate::color::{report_error, text as write_text, theme};

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Reviewed findings, one per line: `rule<TAB>verdict[<TAB>note]`.
    ///
    /// A verdict is `tp` (confirmed), `fp` (rejected) or `?` (not reviewed yet). Lines
    /// starting with `#` and blank lines are ignored.
    #[arg(long, value_name = "FILE", conflicts_with = "triage")]
    labels: Option<PathBuf>,

    /// Reviewed triage decisions from `plut triage add --rule` (accepted-risk is a
    /// confirmed finding, false-positive is rejected).
    #[arg(long, value_name = "FILE")]
    triage: Option<PathBuf>,

    /// Hide rules with fewer reviewed findings than this.
    #[arg(long, default_value_t = 0)]
    min_checked: usize,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    format: Format,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Human,
    Json,
    Markdown,
}

pub(crate) fn run(args: &Args) -> ExitCode {
    let (review_list, skipped) = match (&args.labels, &args.triage) {
        (Some(path), None) => {
            let text = match std::fs::read_to_string(path) {
                Ok(text) => text,
                Err(error) => {
                    report_error(format_args!("could not read '{}': {error}", path.display()));
                    return ExitCode::from(2);
                }
            };
            match parse(&text) {
                Ok(reviews) => (reviews, 0),
                Err(error) => {
                    report_error(format_args!("{}: {error}", path.display()));
                    return ExitCode::from(3);
                }
            }
        }
        (None, Some(path)) => {
            let document = match crate::triage::Triage::load(path) {
                Ok(Some(document)) => document,
                Ok(None) => {
                    report_error(format_args!(
                        "triage file '{}' does not exist",
                        path.display()
                    ));
                    return ExitCode::from(3);
                }
                Err(error) => {
                    report_error(error);
                    return ExitCode::from(2);
                }
            };
            reviews_from_triage(&document)
        }
        _ => {
            report_error(format_args!(
                "pass one of --labels <FILE> or --triage <FILE>"
            ));
            return ExitCode::from(3);
        }
    };
    if skipped > 0 {
        crate::color::report_note(format_args!(
            "{skipped} triage entr(y/ies) have no --rule and were skipped"
        ));
    }

    let mut table = scores(review_list);
    table.retain(|score| score.checked >= args.min_checked);

    write_text(format_args!("{}", render(args.format, &table, theme())));
    ExitCode::SUCCESS
}

/// Turn triage decisions with a rule into precision reviews.
fn reviews_from_triage(document: &crate::triage::Triage) -> (Vec<Review>, usize) {
    let mut reviews = Vec::new();
    let mut skipped = 0;
    for entry in &document.entries {
        let Some(rule) = &entry.rule else {
            skipped += 1;
            continue;
        };
        reviews.push(Review {
            rule: rule.to_ascii_uppercase(),
            confirmed: entry.status == crate::triage::Status::AcceptedRisk,
        });
    }
    (reviews, skipped)
}

/// Read the reviewed labels. The first two tab-separated fields are the rule and the
/// verdict; the rest of the line is a note and is ignored.
fn parse(text: &str) -> Result<Vec<Review>, String> {
    let mut reviews = Vec::new();

    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }

        let mut fields = line.split('\t');
        let rule = fields.next().unwrap_or_default().trim();
        let verdict = fields
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if rule.is_empty() {
            return Err(format!("line {number}: missing rule ID"));
        }

        match verdict.as_str() {
            "tp" | "true" | "confirmed" => reviews.push(Review {
                rule: rule.to_ascii_uppercase(),
                confirmed: true,
            }),
            "fp" | "false" | "rejected" => reviews.push(Review {
                rule: rule.to_ascii_uppercase(),
                confirmed: false,
            }),
            "?" | "" => {}
            other => {
                return Err(format!(
                    "line {number}: unknown verdict '{other}' (use tp, fp or ?)"
                ));
            }
        }
    }

    Ok(reviews)
}

fn render(format: Format, table: &[Score], theme: Theme) -> String {
    match format {
        Format::Json => {
            let rows: Vec<serde_json::Value> = table
                .iter()
                .map(|score| {
                    serde_json::json!({
                        "rule": score.rule,
                        "checked": score.checked,
                        "confirmed": score.confirmed,
                        "precision": score.precision(),
                        "interval": score.interval(),
                    })
                })
                .collect();
            serde_json::to_string_pretty(&rows).unwrap_or_default()
        }
        Format::Markdown => {
            let mut out = String::from("| Rule | Checked | Confirmed | Precision | 95% CI |\n");
            out.push_str("| --- | ---: | ---: | ---: | --- |\n");
            for score in table {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | {} |",
                    score.rule,
                    score.checked,
                    score.confirmed,
                    percent(score.precision()),
                    interval(score)
                );
            }
            out
        }
        Format::Human => {
            let mut out = theme.paint(
                Role::Strong,
                true,
                "RULE     CHECKED  CONFIRMED  PRECISION  95% CI\n",
            );
            for score in table {
                let _ = writeln!(
                    out,
                    "{} {}  {}  {}  {}",
                    theme.paint(Role::Accent, true, &format!("{:<8}", score.rule)),
                    theme.paint(Role::Muted, false, &format!("{:>7}", score.checked)),
                    theme.paint(Role::Muted, false, &format!("{:>9}", score.confirmed)),
                    theme.paint(
                        precision_role(score.precision()),
                        true,
                        &format!("{:>9}", percent(score.precision()))
                    ),
                    theme.paint(Role::Muted, false, &interval(score))
                );
            }
            out
        }
    }
}

/// The colour a precision is drawn in: confident, thin, or poor.
fn precision_role(value: Option<f64>) -> Role {
    match value {
        Some(value) if value >= 0.8 => Role::Accent,
        Some(value) if value >= 0.5 => Role::Warn,
        Some(_) => Role::Err,
        None => Role::Muted,
    }
}

fn percent(value: Option<f64>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| format!("{:.1}%", value * 100.0))
}

fn interval(score: &Score) -> String {
    score.interval().map_or_else(
        || "-".to_owned(),
        |(low, high)| format!("{} - {}", percent(Some(low)), percent(Some(high))),
    )
}

#[cfg(test)]
mod tests {
    use super::{parse, reviews_from_triage};

    #[test]
    fn labels_read_the_rule_and_the_verdict() {
        let reviews = parse(
            "GB101\ttp\tShop.server.luau:12\tprice write\n\
             GB201\tfp\n\
             GB403\t?\n\
             # a comment\n\
             \n",
        )
        .expect("labels");

        assert_eq!(reviews.len(), 2);
        assert_eq!(reviews[0].rule, "GB101");
        assert!(reviews[0].confirmed);
        assert_eq!(reviews[1].rule, "GB201");
        assert!(!reviews[1].confirmed);
    }

    #[test]
    fn an_unknown_verdict_is_an_error_with_its_line() {
        let error = parse("GB101\tmaybe\n").expect_err("error");
        assert!(error.contains("line 1"), "{error}");
        assert!(error.contains("maybe"), "{error}");
    }

    #[test]
    fn a_missing_rule_is_an_error() {
        let error = parse("\ttp\n").expect_err("error");
        assert!(error.contains("missing rule"), "{error}");
    }
    #[test]
    fn triage_reviews_map_status_to_confirmed_and_skip_entries_without_a_rule() {
        let document = crate::triage::Triage {
            entries: vec![
                crate::triage::Entry {
                    fingerprint: "a".to_owned(),
                    status: crate::triage::Status::AcceptedRisk,
                    reason: "real".to_owned(),
                    rule: Some("GB101".to_owned()),
                    owner: None,
                    expires: None,
                },
                crate::triage::Entry {
                    fingerprint: "b".to_owned(),
                    status: crate::triage::Status::FalsePositive,
                    reason: "noise".to_owned(),
                    rule: Some("GB201".to_owned()),
                    owner: None,
                    expires: None,
                },
                crate::triage::Entry {
                    fingerprint: "c".to_owned(),
                    status: crate::triage::Status::AcceptedRisk,
                    reason: "old entry".to_owned(),
                    rule: None,
                    owner: None,
                    expires: None,
                },
            ],
        };
        let (reviews, skipped) = reviews_from_triage(&document);
        assert_eq!(skipped, 1);
        assert_eq!(reviews.len(), 2);
        assert!(reviews[0].confirmed);
        assert_eq!(reviews[0].rule, "GB101");
        assert!(!reviews[1].confirmed);
    }
}
