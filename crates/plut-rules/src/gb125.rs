//! `GB125`: a remote handler grants physics ownership (`SetNetworkOwner`) on a
//! client-selected part or to a client-selected player without ownership validation.
//!
//! Physics ownership gives a client authoritative control over a part's position and
//! velocity. Allowing a client to choose which part (or which player) receives network
//! ownership enables fling, teleport and kill-all exploits.

use plut_core::{Finding, Severity, Span};
use plut_syntax::full_moon::ast::{Call, FunctionArgs, Stmt, Suffix};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::{Cfg, Node, Sanitizer, State, condition, transfer};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB125",
    name: "unvalidated-network-ownership",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(863),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "SetNetworkOwner is called with a client-selected part or target player",
    default_enabled: true,
};

/// Reports `SetNetworkOwner` calls controlled by remote arguments.
#[derive(Debug)]
pub struct Gb125;

impl Rule for Gb125 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        for handler in plut_taint::handlers_with(&ctx.parsed.ast, ctx.call_model) {
            let cfg = Cfg::build_with_player(
                handler.body.block(),
                handler.player.clone().map(plut_taint::Binding::new),
            );
            let states = cfg.analyze_with(handler.initial_state(), ctx.call_model);

            for (id, state) in states.iter().enumerate() {
                let Some(state) = state.as_ref() else {
                    continue;
                };
                if let Some(hit) = inspect_node(ctx, cfg.node(id), state)
                    && !out.iter().any(|known: &Finding| known.span == hit.span)
                {
                    out.push(hit);
                }
            }
        }
        out
    }
}

fn inspect_node(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State) -> Option<Finding> {
    let Node::Stmt(Stmt::FunctionCall(call)) = node else {
        return None;
    };

    let args = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method))
            if method.name().token().to_string() == "SetNetworkOwner" =>
        {
            Some(method.args())
        }
        _ => None,
    })?;

    let span = span_of(call)?;
    let path = condition::call_path(call);

    // Check 1: client-selected target player passed as argument (`part:SetNetworkOwner(target)`).
    if let FunctionArgs::Parentheses { arguments, .. } = args
        && let Some(first) = arguments.iter().next()
        && transfer::expression(first, state).is_tainted()
    {
        return Some(report(
            ctx,
            span,
            "SetNetworkOwner receives a client-controlled target player",
        ));
    }

    // Check 2: client-selected part as receiver (`part:SetNetworkOwner(player)`), without
    // ownership or container validation.
    if let Some(first_seg) = path.first() {
        let binding = plut_taint::Binding::new(first_seg.clone());
        if state.get(&binding).is_tainted()
            && !state.is_sanitized_any(&binding, Sanitizer::Owner)
            && !state.is_sanitized_any(&binding, Sanitizer::IsDescendantOf)
        {
            return Some(report(
                ctx,
                span,
                &format!(
                    "SetNetworkOwner is called on client-selected part '{first_seg}' without \
                     ownership validation"
                ),
            ));
        }
    }

    None
}

fn report(ctx: &FileCtx<'_>, span: Span, message: &str) -> Finding {
    with_remediation(
        finding(
            &META,
            ctx,
            span,
            message.to_owned(),
            Some(
                "Verify that the part belongs to the player (or an allowed container) before \
                 calling SetNetworkOwner(player), and never pass a client-selected player."
                    .to_owned(),
            ),
        ),
        "Granting network ownership of arbitrary parts lets an exploiter fling other players, \
         teleport objectives, or break map physics.",
        "Only assign network ownership to server-verified parts owned by `player`, or keep \
         ownership on the server with `SetNetworkOwner(nil)`.",
    )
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

    use super::Gb125;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Physics.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Physics.server.luau".into(),
            instance_path: "ServerScriptService/Physics".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb125.check(&ctx).len()
    }

    #[test]
    fn fires_on_client_part_or_client_target() {
        assert_eq!(
            check(
                "GrabRemote.OnServerEvent:Connect(function(player, part)\n\
                 \tpart:SetNetworkOwner(player)\n\
                 end)"
            ),
            1
        );
        assert_eq!(
            check(
                "GiveRemote.OnServerEvent:Connect(function(player, other)\n\
                 \tBall:SetNetworkOwner(other)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_when_owner_checked_or_server_part() {
        assert_eq!(
            check(
                "GrabRemote.OnServerEvent:Connect(function(player, part)\n\
                 \tif part.Owner.Value ~= player then return end\n\
                 \tpart:SetNetworkOwner(player)\n\
                 end)"
            ),
            0
        );
        assert_eq!(
            check(
                "GrabRemote.OnServerEvent:Connect(function(player)\n\
                 \tServerBall:SetNetworkOwner(player)\n\
                 end)"
            ),
            0
        );
    }
}
