//! `GB311`: the client reports a purchase-prompt result to the server and the server grants.
//!
//! `GB310` catches a grant inside the purchase-finished callback. Real projects often split
//! the flow in two: a `LocalScript` listens for `Prompt*PurchaseFinished` and calls a remote,
//! and a server Script grants from that remote without verifying the purchase. Both files
//! look harmless on their own; this project rule joins them by the remote name.

use std::collections::BTreeMap;
use std::path::PathBuf;

use plut_core::{Finding, Project, RunContext, Severity, SourceFile, Span};
use plut_syntax::LexedFile;

use crate::RuleMeta;
use crate::marketplace::{
    PurchaseEvent, connections, grants, has_server_verification, local_functions, remote_aliases,
    remote_sends, send_key, server_handlers,
};
use crate::tokens::Significant;

/// `GB311` is a project-level rule: it needs the client and the server side of a remote.
pub static GB311: RuleMeta = RuleMeta {
    id: "GB311",
    name: "client-reported-purchase-grant",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(807),
    targets: crate::TargetMask::ROBLOX,
    contexts: crate::ContextMask::SERVER,
    summary: "the server grants from a remote the client fires after a purchase prompt closes",
    default_enabled: true,
};

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB311.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB311.default_enabled,
    }
}

#[derive(Debug, Clone)]
struct Claim {
    event: PurchaseEvent,
    path: PathBuf,
    line: usize,
}

/// Find remotes the client fires from a purchase-finished handler whose server handler grants.
#[must_use]
pub fn check_project(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    check_project_with_clients(project, sources, &[], switches)
}

/// The project pass keeps client files in a separate slice; check both together.
#[must_use]
pub fn check_project_with_clients(
    _project: &Project,
    sources: &[(SourceFile, LexedFile)],
    client_sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    let all = sources.iter().chain(client_sources.iter());
    let mut claims: BTreeMap<String, Vec<Claim>> = BTreeMap::new();
    for (file, lexed) in all.clone() {
        if file.run_context != RunContext::Client {
            continue;
        }
        let tokens = Significant::from_lexed(lexed);
        collect_claims(file, lexed, &tokens, &mut claims);
    }
    if claims.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (file, lexed) in all {
        if file.run_context != RunContext::Server {
            continue;
        }
        let tokens = Significant::from_lexed(lexed);
        collect_server_findings(file, lexed, &tokens, &claims, &mut out);
    }
    out
}

fn collect_claims(
    file: &SourceFile,
    lexed: &LexedFile,
    tokens: &Significant<'_>,
    claims: &mut BTreeMap<String, Vec<Claim>>,
) {
    let functions = local_functions(tokens);
    let aliases = remote_aliases(tokens);

    for connection in connections(tokens) {
        let Some(callback) = connection.callback.as_ref() else {
            continue;
        };
        let sends = remote_sends(
            tokens,
            callback.start,
            callback.end,
            &functions,
            &mut std::collections::BTreeSet::new(),
        );
        for send in sends {
            let Some(key) = send_key(tokens, send, &aliases) else {
                continue;
            };
            let Some(span) = tokens.span(send, send) else {
                continue;
            };
            let (line, _) = lexed.line_index.line_col(span.start);
            claims.entry(key).or_default().push(Claim {
                event: connection.event,
                path: file.relative.clone(),
                line,
            });
        }
    }
}

fn collect_server_findings(
    file: &SourceFile,
    lexed: &LexedFile,
    tokens: &Significant<'_>,
    claims: &BTreeMap<String, Vec<Claim>>,
    out: &mut Vec<Finding>,
) {
    if has_server_verification(tokens) {
        return;
    }
    let functions = local_functions(tokens);
    let aliases = remote_aliases(tokens);

    for handler in server_handlers(tokens, &aliases) {
        let Some(key) = handler.key.as_ref() else {
            continue;
        };
        let Some(claim) = claims.get(key).and_then(|list| list.first()) else {
            continue;
        };
        if !grants(
            tokens,
            handler.callback.start,
            handler.callback.end,
            &functions,
            &mut std::collections::BTreeSet::new(),
        ) {
            continue;
        }
        let Some(span) = tokens.span(handler.span_start, handler.callback.end) else {
            continue;
        };
        out.push(finding(file, lexed, span, key, claim));
    }
}

fn finding(file: &SourceFile, lexed: &LexedFile, span: Span, key: &str, claim: &Claim) -> Finding {
    let (line, column) = lexed.line_index.line_col(span.start);
    Finding {
        rule: GB311.id.to_owned(),
        severity: GB311.severity,
        confidence: GB311.confidence,
        cwe: GB311.cwe,
        path: file.relative.clone(),
        line,
        column,
        span,
        message: format!(
            "the server grants from remote '{key}', which the client fires after {} at {}:{}",
            claim.event.name(),
            claim.path.display(),
            claim.line
        ),
        help: Some(format!(
            "The client can fire both the prompt-finished signal and remote '{key}'. {}",
            claim.event.remediation()
        )),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use plut_core::{FileKind, ModelSource, Project, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::{GB311, check_project};

    const CLIENT: &str = "local remote = game:GetService(\"ReplicatedStorage\"):WaitForChild(\"BuyProduct\")\n\
        MarketplaceService.PromptProductPurchaseFinished:Connect(function(_, productId, wasPurchased)\n\
        \tif wasPurchased then\n\
        \t\tremote:FireServer(productId)\n\
        \tend\n\
        end)";
    const SERVER: &str = "local remote = game:GetService(\"ReplicatedStorage\"):WaitForChild(\"BuyProduct\")\n\
        remote.OnServerEvent:Connect(function(player, productId)\n\
        \tplayer.leaderstats.Coins.Value += 100\n\
        end)";

    fn check(files: &[(&str, RunContext, &str)]) -> usize {
        let mut source_files = Vec::new();
        let mut lexed = Vec::new();
        for (name, context, source) in files {
            let parsed = ParsedFile::parse(source).expect("fixture must parse");
            let file = SourceFile {
                path: (*name).into(),
                kind: FileKind::Luau,
                relative: (*name).into(),
                instance_path: format!("ReplicatedStorage/{name}"),
                class_name: if *context == RunContext::Client {
                    "LocalScript".to_owned()
                } else {
                    "Script".to_owned()
                },
                run_context: *context,
            };
            lexed.push((file.clone(), parsed.lexed()));
            source_files.push(file);
        }
        let project = Project {
            root: ".".into(),
            files: source_files,
            generated: 0,
            dependencies: Vec::new(),
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        };
        check_project(&project, &lexed, &BTreeMap::new()).len()
    }

    #[test]
    fn fires_on_a_client_purchase_report_and_server_grant() {
        assert_eq!(
            check(&[
                ("Purchase.client.luau", RunContext::Client, CLIENT),
                ("Purchase.server.luau", RunContext::Server, SERVER),
            ]),
            1
        );
    }

    #[test]
    fn fires_with_direct_dotted_remote_names() {
        let client = "game.ReplicatedStorage.BuyRemote:FireServer()\n\
             MarketplaceService.PromptGamePassPurchaseFinished:Connect(function(_, id, ok)\n\
             \tif ok then game.ReplicatedStorage.BuyRemote:FireServer(id) end\n\
             end)";
        let server = "game.ReplicatedStorage.BuyRemote.OnServerEvent:Connect(function(player)\n\
             \tplayer.leaderstats.Coins.Value += 100\n\
             end)";
        assert_eq!(
            check(&[
                ("Purchase.client.luau", RunContext::Client, client),
                ("Purchase.server.luau", RunContext::Server, server),
            ]),
            1
        );
    }

    #[test]
    fn fires_on_a_remote_function() {
        let client = "local buy = ReplicatedStorage.Buy\n\
             MarketplaceService.PromptProductPurchaseFinished:Connect(function(_, id, ok)\n\
             \tif ok then buy:InvokeServer(id) end\n\
             end)";
        let server = "local buy = ReplicatedStorage.Buy\n\
             buy.OnServerInvoke = function(player, productId)\n\
             \tplayer.leaderstats.Coins.Value += 100\n\
             \treturn true\n\
             end";
        assert_eq!(
            check(&[
                ("Purchase.client.luau", RunContext::Client, client),
                ("Purchase.server.luau", RunContext::Server, server),
            ]),
            1
        );
    }

    #[test]
    fn ignores_a_server_that_verifies_the_purchase() {
        let server = "local remote = game:GetService(\"ReplicatedStorage\"):WaitForChild(\"BuyProduct\")\n\
             remote.OnServerEvent:Connect(function(player, productId)\n\
             \tif not MarketplaceService:UserOwnsGamePassAsync(player.UserId, productId) then return end\n\
             \tplayer.leaderstats.Coins.Value += 100\n\
             end)";
        assert_eq!(
            check(&[
                ("Purchase.client.luau", RunContext::Client, CLIENT),
                ("Purchase.server.luau", RunContext::Server, server),
            ]),
            0
        );
    }

    #[test]
    fn ignores_a_remote_with_a_different_name() {
        let server = "local other = game:GetService(\"ReplicatedStorage\"):WaitForChild(\"OtherRemote\")\n\
             other.OnServerEvent:Connect(function(player, productId)\n\
             \tplayer.leaderstats.Coins.Value += 100\n\
             end)";
        assert_eq!(
            check(&[
                ("Purchase.client.luau", RunContext::Client, CLIENT),
                ("Purchase.server.luau", RunContext::Server, server),
            ]),
            0
        );
    }

    #[test]
    fn ignores_a_server_handler_that_grants_nothing() {
        let server = "local remote = game:GetService(\"ReplicatedStorage\"):WaitForChild(\"BuyProduct\")\n\
             remote.OnServerEvent:Connect(function(player, productId)\n\
             \tprint(player.Name, productId)\n\
             end)";
        assert_eq!(
            check(&[
                ("Purchase.client.luau", RunContext::Client, CLIENT),
                ("Purchase.server.luau", RunContext::Server, server),
            ]),
            0
        );
    }

    #[test]
    fn ignores_client_ui_only() {
        let client = "MarketplaceService.PromptProductPurchaseFinished:Connect(function(_, productId, wasPurchased)\n\
             \tlabel.Text = if wasPurchased then \"Thanks\" else \"Maybe later\"\n\
             end)";
        assert_eq!(
            check(&[
                ("Purchase.client.luau", RunContext::Client, client),
                ("Purchase.server.luau", RunContext::Server, SERVER),
            ]),
            0
        );
    }

    #[test]
    fn can_be_switched_off() {
        let mut switches = BTreeMap::new();
        switches.insert(GB311.id.to_owned(), "off".to_owned());
        let client = ParsedFile::parse(CLIENT).expect("client");
        let server = ParsedFile::parse(SERVER).expect("server");
        let files = ["Purchase.client.luau", "Purchase.server.luau"];
        let sources = vec![
            (
                SourceFile {
                    path: files[0].into(),
                    kind: FileKind::Luau,
                    relative: files[0].into(),
                    instance_path: "ReplicatedStorage/Purchase".to_owned(),
                    class_name: "LocalScript".to_owned(),
                    run_context: RunContext::Client,
                },
                client.lexed(),
            ),
            (
                SourceFile {
                    path: files[1].into(),
                    kind: FileKind::Luau,
                    relative: files[1].into(),
                    instance_path: "ServerScriptService/Purchase".to_owned(),
                    class_name: "Script".to_owned(),
                    run_context: RunContext::Server,
                },
                server.lexed(),
            ),
        ];
        let project = Project {
            root: ".".into(),
            files: sources.iter().map(|(file, _)| file.clone()).collect(),
            generated: 0,
            dependencies: Vec::new(),
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        };
        assert!(check_project(&project, &sources, &switches).is_empty());
    }
}
