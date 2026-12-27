//! `GB123`: a remote handler performs an administrative or moderation action without any
//! server-side authorization check.
//!
//! Unlike `GB101` (which requires a client *argument* to reach a sink), an unauthenticated
//! admin remote is exploitable even with zero arguments or server-chosen parameters.
//! Any handler calling `BanAsync`, `UnbanAsync`, `MessagingService:PublishAsync`,
//! `InsertService:LoadAsset`, or kicking another player must first prove the caller is
//! authorized (`UserId`, `GetRankInGroup`, `GetRoleInGroup`, `CreatorId`, admin list).

use plut_core::{Finding, Severity, Span};
use plut_syntax::full_moon::ast::{Call, Expression, FunctionCall, Stmt, Suffix};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::{Binding, Cfg, Node, Sanitizer, condition};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB123",
    name: "unauthenticated-privileged-remote",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(306),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a remote handler executes an admin/moderation action without checking caller privileges",
    default_enabled: true,
};

/// Reports remote handlers calling moderation/admin APIs without an authorization check.
#[derive(Debug)]
pub struct Gb123;

impl Rule for Gb123 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        for handler in plut_taint::handlers_with(&ctx.parsed.ast, ctx.call_model) {
            let Some(player_name) = handler.player.as_ref() else {
                continue;
            };
            let player_binding = Binding::new(player_name.clone());
            let cfg = Cfg::build_with_player(handler.body.block(), Some(player_binding.clone()));
            let states = cfg.analyze_with(handler.initial_state(), ctx.call_model);

            for (id, state) in states.iter().enumerate() {
                let Some(state) = state.as_ref() else {
                    continue;
                };
                if state.is_sanitized(&player_binding, Sanitizer::Authorized) {
                    continue;
                }
                if let Some(hit) = inspect_node(ctx, cfg.node(id), player_name)
                    && !out.iter().any(|known: &Finding| known.span == hit.span)
                {
                    out.push(hit);
                }
            }
        }
        out
    }
}

fn inspect_node(ctx: &FileCtx<'_>, node: &Node<'_>, player_name: &str) -> Option<Finding> {
    let call = match node {
        Node::Stmt(Stmt::FunctionCall(call)) => Some(call),
        Node::Stmt(Stmt::LocalAssignment(assign)) => assign.expressions().iter().find_map(|expr| {
            if let Expression::FunctionCall(call) = expr {
                Some(call)
            } else {
                None
            }
        }),
        _ => None,
    }?;

    let action = admin_action(call, player_name)?;
    let span = span_of(call)?;
    Some(with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!(
                "remote handler executes privileged action {action} without checking caller \
                 authorization"
            ),
            Some(
                "Verify caller authority at the start of the handler using player.UserId, \
                 player:GetRankInGroup(groupId), or a server-side admin table."
                    .to_owned(),
            ),
        ),
        "Any player can fire this remote and trigger moderation or global server actions \
         (banning players, kicking others, publishing cross-server messages, or loading assets).",
        "Add a server-side authorization guard (`if not Admins[player.UserId] then return end`) \
         before executing the privileged action.",
    ))
}

fn admin_action(call: &FunctionCall, player_name: &str) -> Option<String> {
    let path = condition::call_path(call);
    let method = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => Some(method.name().token().to_string()),
        _ => None,
    })?;

    match method.as_str() {
        "BanAsync" | "UnbanAsync" => Some(format!("Players:{method}")),
        "LoadAsset" | "LoadAssetVersion" => Some(format!("InsertService:{method}")),
        "PublishAsync"
            if path
                .iter()
                .any(|part| part.eq_ignore_ascii_case("MessagingService")) =>
        {
            Some("MessagingService:PublishAsync".to_owned())
        }
        "Kick" => {
            // Kicking the calling player themselves (`player:Kick(...)`) is an anti-cheat
            // rejection, not an admin privilege escalation. Kicking ANOTHER player is!
            let receiver = path.first().map_or_default(String::as_str);
            if receiver.eq_ignore_ascii_case(player_name) {
                None
            } else {
                Some(format!("{receiver}:Kick"))
            }
        }
        _ => None,
    }
}

fn span_of(node: &impl NodeTrait) -> Option<Span> {
    Some(Span::new(
        node.start_position()?.bytes(),
        node.end_position()?.bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb123;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Admin.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Admin.server.luau".into(),
            instance_path: "ServerScriptService/Admin".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb123.check(&ctx).len()
    }

    #[test]
    fn fires_on_unauthenticated_ban_and_kick_other() {
        assert_eq!(
            check(
                "AdminRemote.OnServerEvent:Connect(function(player, targetId)\n\
                 \tPlayers:BanAsync({ UserIds = { targetId }, Duration = -1 })\n\
                 end)"
            ),
            1
        );
        assert_eq!(
            check(
                "KickRemote.OnServerEvent:Connect(function(player, target)\n\
                 \ttarget:Kick(\"bye\")\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_when_authorized_or_kicking_self() {
        assert_eq!(
            check(
                "AdminRemote.OnServerEvent:Connect(function(player, targetId)\n\
                 \tif not Admins[player.UserId] then return end\n\
                 \tPlayers:BanAsync({ UserIds = { targetId }, Duration = -1 })\n\
                 end)"
            ),
            0
        );
        assert_eq!(
            check(
                "AdminRemote.OnServerEvent:Connect(function(player, targetId)\n\
                 \tif player:GetRankInGroup(12345) < 200 then return end\n\
                 \tPlayers:BanAsync({ UserIds = { targetId }, Duration = -1 })\n\
                 end)"
            ),
            0
        );
        assert_eq!(
            check(
                "AntiCheat.OnServerEvent:Connect(function(player)\n\
                 \tplayer:Kick(\"invalid request\")\n\
                 end)"
            ),
            0
        );
    }
}
