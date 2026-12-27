//! `GB604`: a server remote handler has no matching client caller in the project.
//!
//! When a game ships both server and client scripts, a `RemoteEvent.OnServerEvent` or
//! `RemoteFunction.OnServerInvoke` whose remote name never appears in any client script is
//! either dead attack surface (forgotten debug/admin endpoint) or a hidden backdoor remote.
//! Opt-in for CI, enabled by `--profile audit` and `--profile backdoor`.

use std::collections::{BTreeMap, BTreeSet};

use plut_core::{Confidence, Finding, RunContext, Severity, SourceFile, Target};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, RuleMeta, TargetMask, with_remediation};

/// Metadata for `GB604`.
pub static GB604: RuleMeta = RuleMeta {
    id: "GB604",
    name: "orphaned-remote-handler",
    severity: Severity::Info,
    confidence: Confidence::Low,
    cwe: Some(284),
    targets: TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a server remote handler has no visible client caller in the project",
    default_enabled: false,
};

/// Whether `GB604` is enabled under these rule switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB604.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB604.default_enabled,
    }
}

/// Find server remote handlers whose literal remote identifier never appears in client code.
#[must_use]
pub fn check_project(
    server_sources: &[(SourceFile, LexedFile)],
    client_sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) || client_sources.is_empty() {
        return Vec::new();
    }

    let mut client_tokens = BTreeSet::new();
    let mut has_client_fire = false;

    for (_, lexed) in client_sources {
        let tokens = Significant::from_lexed(lexed);
        for index in 0..tokens.len() {
            if let Some(name) = tokens.identifier_at(index) {
                if name == "FireServer" || name == "InvokeServer" {
                    has_client_fire = true;
                }
                client_tokens.insert(name.to_owned());
            } else if let Some(text) = tokens.string_literal_text(index) {
                client_tokens.insert(text.to_owned());
            }
        }
    }

    // Skip library repositories or games whose client code uses custom abstractions
    // without calling FireServer / InvokeServer directly.
    if !has_client_fire {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (file, lexed) in server_sources {
        if file.run_context != RunContext::Server {
            continue;
        }
        let tokens = Significant::from_lexed(lexed);
        for index in 0..tokens.len() {
            let is_remote = (tokens.identifier(index, "OnServerEvent")
                && tokens.symbol(index + 1, Symbol::Colon))
                || (tokens.identifier(index, "OnServerInvoke")
                    && tokens.symbol(index + 1, Symbol::Equal));
            if !is_remote || index < 2 || !tokens.symbol(index - 1, Symbol::Dot) {
                continue;
            }
            let Some(remote_name) = tokens.identifier_at(index - 2) else {
                continue;
            };
            // Skip generic wrapper variables (`remote`, `event`, `self`, `r`, `rf`, `re`).
            if is_generic_name(remote_name) || client_tokens.contains(remote_name) {
                continue;
            }
            let Some(span) = tokens.span(index - 2, index) else {
                continue;
            };
            let (line, column) = lexed.line_index.line_col(span.start);
            out.push(with_remediation(
                Finding {
                    rule: GB604.id.to_owned(),
                    namespace: plut_core::Namespace::Gb,
                    targets: vec![Target::Roblox],
                    severity: GB604.severity,
                    confidence: GB604.confidence,
                    cwe: GB604.cwe,
                    path: file.relative.clone(),
                    line,
                    column,
                    span,
                    message: format!(
                        "server remote '{remote_name}' has no matching reference in any client script"
                    ),
                    help: Some(
                        "Verify whether this remote is dead debug surface or an injected backdoor \
                         endpoint, and remove unused remotes."
                            .to_owned(),
                    ),
                    ..Default::default()
                },
                "Unreferenced server remotes remain callable by exploiters even when the \
                 official client UI no longer uses them.",
                "Delete obsolete debug/admin remotes or guard them with strict server-side \
                 authorization.",
            ));
        }
    }

    out
}

fn is_generic_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.len() <= 2
        || matches!(
            lower.as_str(),
            "remote"
                | "event"
                | "func"
                | "function"
                | "signal"
                | "self"
                | "child"
                | "obj"
                | "object"
                | "inst"
                | "instance"
                | "remoteevent"
                | "remotefunction"
        )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::check_project;

    fn entry(path: &str, ctx: RunContext, source: &str) -> (SourceFile, plut_syntax::LexedFile) {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        (
            SourceFile {
                path: path.into(),
                relative: path.into(),
                kind: FileKind::Luau,
                instance_path: path.to_owned(),
                class_name: "Script".to_owned(),
                run_context: ctx,
            },
            parsed.lexed(),
        )
    }

    #[test]
    fn flags_orphaned_server_remote() {
        let server = vec![entry(
            "Server.server.luau",
            RunContext::Server,
            "DebugGiveCash.OnServerEvent:Connect(function(player) end)\n\
             ShopBuy.OnServerEvent:Connect(function(player) end)",
        )];
        let client = vec![entry(
            "Client.client.luau",
            RunContext::Client,
            "ShopBuy:FireServer()",
        )];
        let switches = BTreeMap::from([("GB604".to_owned(), "on".to_owned())]);
        let findings = check_project(&server, &client, &switches);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("DebugGiveCash"));
    }
}
