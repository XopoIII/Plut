//! `GB605`: direct `DataStore` writes exist in the project without any `game:BindToClose`.
//!
//! When a Roblox server shuts down, active `DataStore` saves can be cut off before they
//! complete unless a `BindToClose` handler flushes pending writes. Data loss on shutdown
//! also enables rollback duplication glitches. Opt-in for CI, enabled by `--profile audit`
//! and `--profile economy`.

use std::collections::BTreeMap;

use plut_core::{Confidence, Dependency, Finding, RunContext, Severity, SourceFile, Target};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, RuleMeta, TargetMask, with_remediation};

const WRITE_METHODS: &[&str] = &["SetAsync", "UpdateAsync", "IncrementAsync"];

/// Metadata for `GB605`.
pub static GB605: RuleMeta = RuleMeta {
    id: "GB605",
    name: "datastore-missing-bind-to-close",
    severity: Severity::Warning,
    confidence: Confidence::Medium,
    cwe: Some(362),
    targets: TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "project writes directly to DataStore without registering game:BindToClose",
    default_enabled: false,
};

/// Whether `GB605` is enabled under these rule switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB605.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB605.default_enabled,
    }
}

/// Report direct `DataStore` writes when no server script in the project calls `BindToClose`.
#[must_use]
pub fn check_project(
    sources: &[(SourceFile, LexedFile)],
    dependencies: &[Dependency],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) || uses_managed_profile_store(dependencies) {
        return Vec::new();
    }

    let mut has_bind_to_close = false;
    let mut first_write: Option<(usize, plut_core::Span)> = None;

    for (file_index, (file, lexed)) in sources.iter().enumerate() {
        if file.run_context == RunContext::Client {
            continue;
        }
        let tokens = Significant::from_lexed(lexed);
        let mut mentions_datastore = false;

        for index in 0..tokens.len() {
            if tokens.identifier(index, "BindToClose") {
                has_bind_to_close = true;
            }
            if tokens.identifier(index, "DataStoreService")
                || tokens.identifier(index, "GetDataStore")
                || tokens.identifier(index, "GetOrderedDataStore")
                || tokens.identifier(index, "GetGlobalDataStore")
                || tokens
                    .string_literal_text(index)
                    .is_some_and(|text| text == "DataStoreService")
            {
                mentions_datastore = true;
            }
        }

        if mentions_datastore && first_write.is_none() {
            for index in 0..tokens.len() {
                if tokens.symbol(index, Symbol::Colon)
                    && WRITE_METHODS
                        .iter()
                        .any(|method| tokens.identifier(index + 1, method))
                    && tokens.symbol(index + 2, Symbol::LeftParen)
                    && let Some(close) = tokens.closing_paren(index + 2)
                    && let Some(span) = tokens.span(index, close)
                {
                    first_write = Some((file_index, span));
                    break;
                }
            }
        }
    }

    if has_bind_to_close {
        return Vec::new();
    }
    let Some((file_index, span)) = first_write else {
        return Vec::new();
    };
    let (file, lexed) = &sources[file_index];
    let (line, column) = lexed.line_index.line_col(span.start);

    vec![with_remediation(
        Finding {
            rule: GB605.id.to_owned(),
            namespace: plut_core::Namespace::Gb,
            targets: vec![Target::Roblox],
            severity: GB605.severity,
            confidence: GB605.confidence,
            cwe: GB605.cwe,
            path: file.relative.clone(),
            line,
            column,
            span,
            message: "project writes directly to DataStoreService without any game:BindToClose \
                      flush handler"
                .to_owned(),
            help: Some(
                "Register game:BindToClose to flush active player saves before server shutdown, \
                 or adopt a session-locking store such as ProfileStore or KeepBlox."
                    .to_owned(),
            ),
            ..Default::default()
        },
        "Without BindToClose, player saves can be dropped during server shutdowns or updates, \
         enabling rollback duplication glitches.",
        "Add a game:BindToClose handler that saves all active sessions, or migrate to \
         ProfileStore/KeepBlox.",
    )]
}

fn uses_managed_profile_store(dependencies: &[Dependency]) -> bool {
    dependencies.iter().any(|dep| {
        let name = dep.name.to_ascii_lowercase();
        name.contains("keepblox")
            || name.contains("profilestore")
            || name.contains("profileservice")
            || name.contains("lapis")
            || name.contains("datastore2")
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::check_project;

    fn entry(source: &str) -> (SourceFile, plut_syntax::LexedFile) {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        (
            SourceFile {
                path: "Save.server.luau".into(),
                relative: "Save.server.luau".into(),
                kind: FileKind::Luau,
                instance_path: "ServerScriptService/Save".to_owned(),
                class_name: "Script".to_owned(),
                run_context: RunContext::Server,
            },
            parsed.lexed(),
        )
    }

    #[test]
    fn flags_datastore_writes_without_bind_to_close() {
        let sources = vec![entry(
            "local ds = game:GetService(\"DataStoreService\"):GetDataStore(\"Main\")\n\
             ds:SetAsync(\"k\", 1)",
        )];
        let switches = BTreeMap::from([("GB605".to_owned(), "on".to_owned())]);
        assert_eq!(check_project(&sources, &[], &switches).len(), 1);
    }

    #[test]
    fn stays_quiet_when_bind_to_close_exists() {
        let sources = vec![entry(
            "local ds = game:GetService(\"DataStoreService\"):GetDataStore(\"Main\")\n\
             ds:SetAsync(\"k\", 1)\n\
             game:BindToClose(function() end)",
        )];
        let switches = BTreeMap::from([("GB605".to_owned(), "on".to_owned())]);
        assert_eq!(check_project(&sources, &[], &switches).len(), 0);
    }
}
