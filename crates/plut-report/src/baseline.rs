//! The baseline file: a fingerprint per finding, so a codebase with a history can adopt
//! the tool without failing the build on day one (ADR-007).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use plut_core::Finding;
use serde::{Deserialize, Serialize};

/// The baseline schema version.
pub const VERSION: u32 = 2;

/// A baseline document.
#[derive(Debug, Serialize, Deserialize)]
pub struct Baseline {
    /// The schema version of this document.
    pub version: u32,
    /// The frozen findings.
    pub findings: Vec<Entry>,
}

/// One frozen finding.
#[derive(Debug, Serialize, Deserialize)]
pub struct Entry {
    /// The rule id.
    pub rule: String,
    /// The file path, relative to the project root.
    pub path: String,
    /// The normalized source line the finding sat on. Absent in a v1 baseline, which
    /// falls back to the span fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// The span fingerprint, kept so a v1 baseline keeps matching.
    pub hash: String,
}

impl Baseline {
    /// Load a baseline. `Ok(None)` when the file does not exist.
    pub fn load(path: &Path) -> std::io::Result<Option<Self>> {
        if !path.is_file() {
            return Ok(None);
        }

        let text = std::fs::read_to_string(path)?;
        let document: Self = serde_json::from_str(&text)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        if document.version > VERSION {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "baseline version {} is newer than the supported version {VERSION}",
                    document.version
                ),
            ));
        }
        Ok(Some(document))
    }

    /// Whether a finding was frozen in this baseline.
    ///
    /// A v2 entry matches on the normalized source line, so an edit above the finding
    /// does not unfreeze it. A v1 entry has no line and matches on the span.
    #[must_use]
    pub fn contains(&self, finding: &Finding) -> bool {
        let path = finding.path.to_string_lossy();

        self.findings.iter().any(|entry| {
            entry.rule == finding.rule
                && match (&entry.context, &finding.context_hash) {
                    (Some(frozen), Some(current)) => {
                        entry.path == path.as_ref() && frozen == current
                    }
                    _ => entry.hash == span_fingerprint(finding),
                }
        })
    }

    /// Build a baseline from current findings.
    #[must_use]
    pub fn from_findings(findings: &[Finding]) -> Self {
        let entries = findings
            .iter()
            .map(|finding| Entry {
                rule: finding.rule.clone(),
                path: finding.path.to_string_lossy().into_owned(),
                context: finding.context_hash.clone(),
                hash: span_fingerprint(finding),
            })
            .collect();

        Self {
            version: VERSION,
            findings: entries,
        }
    }

    /// Write the baseline to disk.
    pub fn write(&self, path: &Path) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        std::fs::write(path, text)
    }
}

/// Fill [`Finding::context_hash`] from the normalized source line, so a baseline and a
/// SARIF fingerprint survive edits above the finding.
///
/// Each file is read once. A file that cannot be read leaves its findings on the span
/// fallback rather than failing the run.
pub fn stabilize(findings: &mut [Finding], root: &Path) {
    let mut sources: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();

    for finding in findings {
        let source = sources
            .entry(finding.path.clone())
            .or_insert_with(|| std::fs::read_to_string(root.join(&finding.path)).ok());
        finding.context_hash = source
            .as_deref()
            .and_then(|text| line_fingerprint(text, finding.line));
    }
}

/// The fingerprint of one normalized source line, or `None` for a blank or missing line.
///
/// Indentation and runs of whitespace are ignored, so reformatting a line keeps its
/// fingerprint.
#[must_use]
pub fn line_fingerprint(source: &str, line: usize) -> Option<String> {
    let text = source.lines().nth(line.checked_sub(1)?)?;
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");

    if normalized.is_empty() {
        None
    } else {
        Some(plut_core::source_hash(&normalized))
    }
}

fn span_fingerprint(finding: &Finding) -> String {
    // Not a cryptographic fingerprint: it only has to be stable within a project.
    format!(
        "{}:{}:{}:{}",
        finding.rule,
        finding.path.to_string_lossy(),
        finding.span.start,
        finding.span.end
    )
}

#[cfg(test)]
mod tests {
    use plut_core::{Finding, Span};

    use super::{Baseline, Entry, line_fingerprint, span_fingerprint, stabilize};

    fn finding(span: Span, context: Option<&str>) -> Finding {
        Finding {
            rule: "GB101".to_owned(),
            path: "src/Shop.server.luau".into(),
            span,
            context_hash: context.map(str::to_owned),
            ..Finding::default()
        }
    }

    #[test]
    fn a_context_fingerprint_survives_a_span_shift() {
        let baseline = Baseline::from_findings(&[finding(Span::new(10, 20), Some("abc"))]);

        assert!(baseline.contains(&finding(Span::new(110, 120), Some("abc"))));
    }

    #[test]
    fn a_changed_line_does_not_match() {
        let baseline = Baseline::from_findings(&[finding(Span::new(10, 20), Some("abc"))]);

        assert!(!baseline.contains(&finding(Span::new(10, 20), Some("def"))));
    }

    #[test]
    fn a_v1_entry_still_matches_by_span() {
        let current = finding(Span::new(10, 20), Some("abc"));
        let legacy = Baseline {
            version: 1,
            findings: vec![Entry {
                rule: "GB101".to_owned(),
                path: "src/Shop.server.luau".to_owned(),
                context: None,
                hash: span_fingerprint(&current),
            }],
        };

        assert!(legacy.contains(&current));
    }

    #[test]
    fn line_fingerprint_ignores_indentation_and_trailing_space() {
        assert_eq!(
            line_fingerprint("    local price = remote.Price   \n", 1),
            line_fingerprint("local price = remote.Price", 1)
        );
    }

    #[test]
    fn a_blank_or_missing_line_has_no_fingerprint() {
        assert!(line_fingerprint("   \n", 1).is_none());
        assert!(line_fingerprint("local x = 1\n", 2).is_none());
    }

    #[test]
    fn stabilize_reads_the_line_from_the_root() {
        let root = std::env::temp_dir().join(format!("plut-baseline-{}", std::process::id()));
        std::fs::create_dir_all(root.join("src")).expect("temp dir");
        std::fs::write(
            root.join("src/Shop.server.luau"),
            "local a = 1\nlocal b = 2\n",
        )
        .expect("write the source");

        let mut findings = vec![Finding {
            rule: "GB101".to_owned(),
            path: "src/Shop.server.luau".into(),
            line: 2,
            ..Finding::default()
        }];
        stabilize(&mut findings, &root);

        assert_eq!(findings[0].context_hash, line_fingerprint("local b = 2", 1));

        std::fs::remove_dir_all(&root).expect("clean up");
    }
}
