//! Findings and their severity, confidence and locations.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::Target;

/// How loud a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational, never fails a run.
    #[default]
    Info,
    /// A likely issue.
    Warning,
    /// A definite issue.
    Error,
}

impl Severity {
    /// The lowercase name used in config and JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// How strongly the rule believes a finding is a real issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// The rule may be guessing.
    Low,
    /// The rule has solid evidence.
    #[default]
    Medium,
    /// The rule is certain.
    High,
}

impl Confidence {
    /// The lowercase name used in JSON and the terminal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Which family a rule belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Namespace {
    /// A built-in `GB` rule.
    #[default]
    Gb,
    /// A `LuneBlox` runtime rule.
    Luneblox,
    /// A Lute runtime rule.
    Lute,
    /// A project rule.
    Custom,
}

impl Namespace {
    /// The lowercase name used in JSON and SARIF.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gb => "gb",
            Self::Luneblox => "luneblox",
            Self::Lute => "lute",
            Self::Custom => "custom",
        }
    }
}

/// A byte range in a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Span {
    /// The first byte, inclusive.
    pub start: usize,
    /// The last byte, exclusive.
    pub end: usize,
}

impl Span {
    /// Build a span from two byte offsets.
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }
}

/// What one step of a source-to-sink path represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TraceStepKind {
    /// Where the client-controlled value entered.
    #[default]
    Source,
    /// A value carried the taint forward.
    Propagation,
    /// A check that removed part of the taint.
    Sanitizer,
    /// The operation that consumed the value.
    Sink,
}

impl TraceStepKind {
    /// The lowercase name used in JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Propagation => "propagation",
            Self::Sanitizer => "sanitizer",
            Self::Sink => "sink",
        }
    }
}

/// One step of the path a client-controlled value took to a sink.
///
/// A path can cross files, so every step carries its own path. The line and column are
/// resolved when the step is built, exactly like a finding's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TraceStep {
    /// What this step is.
    pub kind: TraceStepKind,
    /// The file the step is in, relative to the project root.
    pub path: PathBuf,
    /// 1-based line of `span.start`.
    pub line: usize,
    /// 1-based column of `span.start`.
    pub column: usize,
    /// The byte range in `path`.
    pub span: Span,
    /// What happened, such as `parameter 'price'` or `DataStore.SetAsync`.
    pub label: String,
}

/// One report from one rule.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Finding {
    /// Rule id, such as `GB201`.
    pub rule: String,
    /// Which family produced the rule.
    #[serde(default)]
    pub namespace: Namespace,
    /// The runtimes this finding applies to.
    #[serde(default)]
    pub targets: Vec<Target>,
    /// How loud the finding is.
    pub severity: Severity,
    /// Path relative to the project root.
    pub path: PathBuf,
    /// 1-based line of `span.start`. Zero when the finding is about the file as a whole.
    pub line: usize,
    /// 1-based column of `span.start`. Zero when the finding is about the file as a whole.
    pub column: usize,
    /// The byte range in the source file.
    pub span: Span,
    /// What the rule saw, in one sentence.
    pub message: String,
    /// How strongly the rule believes the finding.
    #[serde(default)]
    pub confidence: Confidence,
    /// The CWE this finding belongs to, when one applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<u32>,
    /// Extra context for the reader.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    /// Exploit scenario, for reviewers and agents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exploit: Option<String>,
    /// Step-by-step remediation guidance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// The path a client-controlled value took, when the rule can prove one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace: Vec<TraceStep>,
    /// Machine-applicable edits. Empty means "suggestion only".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edits: Vec<TextEdit>,
    /// How safe the edits are. Absent means review-required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_safety: Option<FixSafety>,
    /// Hash of the normalized source line the finding sits on. Internal to the
    /// baseline and SARIF fingerprints: it is not part of the report schema.
    #[serde(skip)]
    pub context_hash: Option<String>,
    /// Hash of the source the finding was produced from. Internal to `--fix`: it is
    /// not part of the report schema.
    #[serde(skip)]
    pub source_hash: Option<String>,
}

/// How safe it is to apply the edits without a human reading the diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixSafety {
    /// No behaviour change by construction.
    Safe,
    /// A mechanical API migration, such as `wait` to `task.wait`.
    Migration,
    /// A patch that needs a human or an agent to review it first.
    ReviewRequired,
}

/// A byte-range replacement suggested by a rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TextEdit {
    /// The first byte to replace, inclusive.
    pub start: usize,
    /// The last byte to replace, exclusive.
    pub end: usize,
    /// The text that replaces the range.
    pub replacement: String,
}

/// A stable hash of a source text, used to detect a file that changed between the
/// analysis and a fix. This is not a cryptographic hash; it only needs to change when
/// the bytes change, and to stay the same across processes.
#[must_use]
pub fn source_hash(source: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;

    for byte in source.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }

    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::{Finding, Span, TraceStep, TraceStepKind};

    fn step() -> TraceStep {
        TraceStep {
            kind: TraceStepKind::Sink,
            path: "src/Shop.server.luau".into(),
            line: 7,
            column: 2,
            span: Span::new(64, 92),
            label: "DataStore.SetAsync".to_owned(),
        }
    }

    #[test]
    fn a_trace_round_trips() {
        let finding = Finding {
            rule: "GB110".to_owned(),
            trace: vec![step()],
            ..Finding::default()
        };

        let text = serde_json::to_string(&finding).expect("serialize");
        let back: Finding = serde_json::from_str(&text).expect("deserialize");

        assert_eq!(back.trace, vec![step()]);
        assert_eq!(back.trace[0].kind.as_str(), "sink");
    }

    #[test]
    fn an_empty_trace_is_not_serialized() {
        let text = serde_json::to_string(&Finding::default()).expect("serialize");
        assert!(!text.contains("trace"));
    }
}
