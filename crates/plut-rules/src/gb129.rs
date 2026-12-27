//! `GB129`: client-controlled input chooses a `CollectionService:AddTag` tag or a
//! privileged `SetAttribute` key/value.
//!
//! Many Roblox games use `CollectionService:HasTag(player, "Admin")` or
//! `player:GetAttribute("VIP")` for permissions and economy state. Letting a client choose
//! the tag name, the attribute name, or the value of a privileged attribute is a direct
//! privilege-escalation vulnerability. Ordinary client settings (`SetAttribute("Volume", v)`)
//! stay quiet.

use plut_core::{Finding, Severity, Span};
use plut_syntax::full_moon::ast::{Call, Expression, FunctionArgs, Stmt, Suffix};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_syntax::full_moon::tokenizer::TokenType;
use plut_taint::{Cfg, Node, State, transfer};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const PRIVILEGED_ATTRIBUTES: &[&str] = &[
    "admin",
    "isadmin",
    "mod",
    "moderator",
    "staff",
    "vip",
    "owner",
    "rank",
    "role",
    "coins",
    "cash",
    "gold",
    "gems",
    "money",
    "balance",
    "currency",
    "level",
    "xp",
    "godmode",
    "invincible",
];

static META: RuleMeta = RuleMeta {
    id: "GB129",
    name: "client-controls-tag-or-attribute-privilege",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(269),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "client input controls a CollectionService tag or a privileged attribute",
    default_enabled: true,
};

/// Reports tainted tag names in `AddTag` and tainted attribute names or privileged values in
/// `SetAttribute`.
#[derive(Debug)]
pub struct Gb129;

impl Rule for Gb129 {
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

    let (method, args) = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => {
            Some((method.name().token().to_string(), method.args()))
        }
        _ => None,
    })?;
    let FunctionArgs::Parentheses { arguments, .. } = args else {
        return None;
    };
    let mut iter = arguments.iter();
    let first = iter.next()?;
    let second = iter.next();
    let span = span_of(call)?;

    if method == "AddTag" {
        let tag_arg = second?;
        if transfer::expression(tag_arg, state).is_tainted() {
            return Some(report(
                ctx,
                span,
                "CollectionService:AddTag receives a client-controlled tag name",
            ));
        }
        return None;
    }

    if method == "SetAttribute" {
        if transfer::expression(first, state).is_tainted() {
            return Some(report(
                ctx,
                span,
                "SetAttribute receives a client-controlled attribute name",
            ));
        }
        if let Some(attr) = string_literal(first)
            && is_privileged_attribute(&attr)
            && let Some(value) = second
            && transfer::expression(value, state).is_tainted()
        {
            return Some(report(
                ctx,
                span,
                &format!(
                    "SetAttribute writes a client-controlled value into privileged attribute '{attr}'"
                ),
            ));
        }
    }

    None
}

fn is_privileged_attribute(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PRIVILEGED_ATTRIBUTES.contains(&lower.as_str())
}

fn string_literal(expr: &Expression) -> Option<String> {
    let Expression::String(token) = expr else {
        return None;
    };
    match token.token().token_type() {
        TokenType::StringLiteral { literal, .. } => Some(literal.to_string()),
        _ => None,
    }
}

fn report(ctx: &FileCtx<'_>, span: Span, message: &str) -> Finding {
    with_remediation(
        finding(
            &META,
            ctx,
            span,
            message.to_owned(),
            Some(
                "Validate tag and attribute names against a fixed server allowlist, and never \
                 let clients write privileged or currency attributes directly."
                    .to_owned(),
            ),
        ),
        "Controlling a tag or attribute name lets an exploiter grant themselves Admin/VIP \
         flags or overwrite currency attributes read by server scripts.",
        "Restrict client-editable attributes to an explicit allowlist of cosmetic settings.",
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

    use super::Gb129;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "State.server.luau".into(),
            kind: FileKind::Luau,
            relative: "State.server.luau".into(),
            instance_path: "ServerScriptService/State".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb129.check(&ctx).len()
    }

    #[test]
    fn fires_on_tainted_tag_or_attr_name_or_privileged_attr() {
        assert_eq!(
            check(
                "TagRemote.OnServerEvent:Connect(function(player, tag)\n\
                 \tCollectionService:AddTag(player, tag)\n\
                 end)"
            ),
            1
        );
        assert_eq!(
            check(
                "AttrRemote.OnServerEvent:Connect(function(player, key, val)\n\
                 \tplayer:SetAttribute(key, val)\n\
                 end)"
            ),
            1
        );
        assert_eq!(
            check(
                "VipRemote.OnServerEvent:Connect(function(player, flag)\n\
                 \tplayer:SetAttribute(\"VIP\", flag)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_on_ordinary_client_setting_attribute() {
        assert_eq!(
            check(
                "SettingsRemote.OnServerEvent:Connect(function(player, volume)\n\
                 \tplayer:SetAttribute(\"MusicVolume\", volume)\n\
                 end)"
            ),
            0
        );
    }
}
