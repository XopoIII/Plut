//! Inline suppression comments.
//!
//! Supported forms:
//!
//! - `-- nosec` and `-- plut-ignore` on the finding's line;
//! - `-- nosec GB101,GB201` and the same with `plut-ignore`;
//! - `-- plut-ignore-next-line [ids]` on the preceding line;
//! - `-- plut-ignore-file [ids]` anywhere in the file.
//!
//! `GB000` (a file that could not be read or parsed) is never suppressible.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use plut_core::Finding;
use plut_syntax::full_moon::LuaVersion;
use plut_syntax::full_moon::tokenizer::{Lexer, LexerResult, TokenKind};

#[derive(Debug, Clone, Default)]
struct Filter {
    rules: Option<BTreeSet<String>>,
    reason: Option<String>,
}

impl Filter {
    fn matches(&self, rule: &str) -> bool {
        self.rules.as_ref().is_none_or(|rules| rules.contains(rule))
    }
}

/// A finding removed by a suppression comment.
#[derive(Debug, Clone)]
pub(crate) struct Suppressed {
    /// The finding that was hidden.
    pub(crate) finding: Finding,
    /// The free-text reason after `--`, when present.
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Default)]
struct Suppressions {
    file: Vec<Filter>,
    lines: BTreeMap<usize, Vec<Filter>>,
    next_lines: BTreeMap<usize, Vec<Filter>>,
}

/// Drop findings suppressed by a comment in one in-memory source.
pub(crate) fn filter_source(source: &str, findings: &mut Vec<Finding>) {
    let suppressions = parse(source);
    findings.retain(|finding| {
        finding.rule == "GB000"
            || !matches!(
                suppression(&suppressions, finding.line, &finding.rule),
                Suppression::Suppressed(_)
            )
    });
}

/// Remove findings suppressed by a comment in their file. Returns the suppressed findings so
/// `--show-suppressed` can print them.
#[must_use]
pub(crate) fn apply(root: &Path, findings: &mut Vec<Finding>) -> Vec<Suppressed> {
    if findings.is_empty() {
        return Vec::new();
    }

    let mut sources: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    let mut suppressions: BTreeMap<PathBuf, Suppressions> = BTreeMap::new();
    let mut suppressed = Vec::new();

    findings.retain(|finding| {
        if finding.rule == "GB000" {
            return true;
        }

        let key = finding.path.clone();
        let source = sources
            .entry(key.clone())
            .or_insert_with(|| std::fs::read_to_string(root.join(&finding.path)).ok());
        let Some(source) = source else {
            return true;
        };
        let rules = suppressions.entry(key).or_insert_with(|| parse(source));

        match suppression(rules, finding.line, &finding.rule) {
            Suppression::Suppressed(reason) => {
                suppressed.push(Suppressed {
                    finding: finding.clone(),
                    reason,
                });
                false
            }
            Suppression::NotSuppressed => true,
        }
    });

    suppressed
}

enum Suppression {
    NotSuppressed,
    Suppressed(Option<String>),
}

fn suppression(suppressions: &Suppressions, line: usize, rule: &str) -> Suppression {
    if let Some(filter) = suppressions.file.iter().find(|filter| filter.matches(rule)) {
        return Suppression::Suppressed(filter.reason.clone());
    }
    if let Some(filter) = suppressions
        .lines
        .get(&line)
        .and_then(|filters| filters.iter().find(|filter| filter.matches(rule)))
    {
        return Suppression::Suppressed(filter.reason.clone());
    }
    suppressions
        .next_lines
        .get(&line)
        .and_then(|filters| filters.iter().find(|filter| filter.matches(rule)))
        .map_or(Suppression::NotSuppressed, |filter| {
            Suppression::Suppressed(filter.reason.clone())
        })
}

fn parse(source: &str) -> Suppressions {
    let mut out = Suppressions::default();
    let tokens = match Lexer::new(source, LuaVersion::luau()).collect() {
        LexerResult::Ok(tokens) | LexerResult::Recovered(tokens, _) => tokens,
        LexerResult::Fatal(_) => return out,
    };

    for token in tokens {
        if token.token_kind() != TokenKind::SingleLineComment {
            continue;
        }
        let start = token.start_position().bytes();
        let end = token.end_position().bytes();
        let Some(text) = source.get(start..end) else {
            continue;
        };
        let Some((kind, filter)) = directive(text) else {
            continue;
        };
        let line = token.start_position().line();

        match kind {
            Directive::File => out.file.push(filter),
            Directive::NextLine => out.next_lines.entry(line + 1).or_default().push(filter),
            Directive::SameLine => out.lines.entry(line).or_default().push(filter),
        }
    }

    out
}

#[derive(Debug, Clone, Copy)]
enum Directive {
    SameLine,
    NextLine,
    File,
}

fn directive(comment: &str) -> Option<(Directive, Filter)> {
    let text = comment.trim_start_matches('-').trim();
    let lower = text.to_ascii_lowercase();
    let (kind, rest) = if let Some(rest) = lower.strip_prefix("plut-ignore-file") {
        (Directive::File, &text[text.len() - rest.len()..])
    } else if let Some(rest) = lower.strip_prefix("plut-ignore-next-line") {
        (Directive::NextLine, &text[text.len() - rest.len()..])
    } else if let Some(rest) = lower.strip_prefix("plut-ignore") {
        (Directive::SameLine, &text[text.len() - rest.len()..])
    } else {
        let rest = lower.strip_prefix("nosec")?;
        (Directive::SameLine, &text[text.len() - rest.len()..])
    };

    let (head, reason) = rest
        .split_once("--")
        .map_or((rest, None), |(head, reason)| {
            (head, Some(reason.trim().to_owned()))
        });
    let reason = reason.filter(|value| !value.is_empty());
    let rules: BTreeSet<String> = head
        .split(|character: char| character.is_whitespace() || character == ',')
        .filter(|token| !token.is_empty())
        .map(|token| {
            token
                .trim_matches(|character: char| !character.is_ascii_alphanumeric())
                .to_ascii_uppercase()
        })
        .filter(|token| is_rule_id(token))
        .collect();

    Some((
        kind,
        Filter {
            // No IDs at all suppresses everything; text that is not an ID (a reason, or a typo
            // like `GB401:`) names no rule and suppresses nothing.
            rules: (!head.trim().is_empty()).then_some(rules),
            reason,
        },
    ))
}

/// Whether the token is a rule ID: letters, then digits, such as `GB401`, `LNB001` or `C001`.
/// Everything else beside a directive is a reason, never an ID.
fn is_rule_id(token: &str) -> bool {
    let letters = token.chars().take_while(char::is_ascii_alphabetic).count();
    letters > 0 && letters < token.len() && token[letters..].chars().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use plut_core::{Finding, Severity, Span};

    use super::apply;

    fn finding(rule: &str, line: usize) -> Finding {
        Finding {
            rule: rule.to_owned(),
            severity: Severity::Warning,
            path: "src/Shop.server.luau".into(),
            line,
            column: 1,
            span: Span::new(0, 0),
            message: "test".to_owned(),
            ..Default::default()
        }
    }

    fn project(source: &str, findings: Vec<Finding>) -> Vec<Finding> {
        let root = std::env::temp_dir().join(format!(
            "plut-suppress-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |value| value.as_nanos())
        ));
        std::fs::create_dir_all(root.join("src")).expect("project");
        std::fs::write(root.join("src/Shop.server.luau"), source).expect("source");
        let mut findings = findings;
        let _suppressed = apply(&root, &mut findings);
        std::fs::remove_dir_all(root).ok();
        findings
    }

    #[test]
    fn same_line_all() {
        assert!(project("print(1) -- nosec\n", vec![finding("GB201", 1)]).is_empty());
    }

    #[test]
    fn same_line_specific_rule() {
        assert_eq!(
            project("print(1) -- nosec GB201\n", vec![finding("GB201", 1)]).len(),
            0
        );
        assert_eq!(
            project("print(1) -- nosec GB101\n", vec![finding("GB201", 1)]).len(),
            1
        );
    }

    #[test]
    fn next_line() {
        assert!(
            project(
                "-- plut-ignore-next-line GB201\nprint(1)\n",
                vec![finding("GB201", 2)]
            )
            .is_empty()
        );
    }

    #[test]
    fn file_level() {
        assert!(project("-- plut-ignore-file\nprint(1)\n", vec![finding("GB201", 2)]).is_empty());
    }

    #[test]
    fn a_reason_after_dashes_is_not_read_as_rule_ids() {
        assert!(
            project(
                "-- plut-ignore-file GB201 -- reviewed: the payload is a literal\nprint(1)\n",
                vec![finding("GB201", 2)]
            )
            .is_empty()
        );
    }

    #[test]
    fn a_colon_after_an_id_still_names_the_rule() {
        assert!(
            project(
                "-- plut-ignore-file GB201: reviewed\nprint(1)\n",
                vec![finding("GB201", 2)]
            )
            .is_empty()
        );
    }

    #[test]
    fn prose_without_an_id_suppresses_nothing() {
        assert_eq!(
            project(
                "-- plut-ignore-file reviewed, and fine\nprint(1)\n",
                vec![finding("GB201", 2)]
            )
            .len(),
            1
        );
    }

    #[test]
    fn gb000_is_never_suppressed() {
        assert_eq!(project("-- nosec\n", vec![finding("GB000", 1)]).len(), 1);
    }

    #[test]
    fn strings_do_not_contain_directives() {
        assert_eq!(
            project(
                "local s = \"-- nosec\"\nprint(s)\n",
                vec![finding("GB201", 2)]
            )
            .len(),
            1
        );
    }

    #[test]
    fn a_missing_file_is_not_suppressed() {
        let mut findings = vec![Finding {
            path: Path::new("missing.luau").into(),
            ..finding("GB201", 1)
        }];
        assert!(apply(Path::new("."), &mut findings).is_empty());
        assert_eq!(findings.len(), 1);
    }
    #[test]
    fn a_reason_after_dashes_is_kept_on_the_suppressed_finding() {
        let root = std::env::temp_dir().join(format!(
            "plut-suppress-reason-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |value| value.as_nanos())
        ));
        std::fs::create_dir_all(root.join("src")).expect("project");
        std::fs::write(
            root.join("src/Shop.server.luau"),
            "-- nosec GB201 -- reviewed: the payload is a literal\n",
        )
        .expect("source");
        let mut findings = vec![finding("GB201", 1)];
        let suppressed = apply(&root, &mut findings);
        std::fs::remove_dir_all(root).ok();
        assert!(findings.is_empty());
        assert_eq!(suppressed.len(), 1);
        assert_eq!(
            suppressed[0].reason.as_deref(),
            Some("reviewed: the payload is a literal")
        );
    }
}
