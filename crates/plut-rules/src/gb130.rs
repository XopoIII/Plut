//! `GB130`: unvalidated client input is written into `MemoryStoreService`.
//!
//! `MemoryStoreService` (`SortedMap`, Queue, `HashMap`) is shared globally across every active
//! server of an experience. Writing unvalidated client values into it lets an exploiter
//! poison global matchmaking/auctions or exhaust the shared memory quota.

use plut_core::{Finding, Severity, Span};
use plut_syntax::full_moon::ast::{Call, FunctionArgs, FunctionCall, Stmt, Suffix};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::{Cfg, Node, Sanitizer, State, condition, transfer};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

const WRITE_METHODS: &[&str] = &["SetAsync", "AddAsync", "UpdateAsync"];

static META: RuleMeta = RuleMeta {
    id: "GB130",
    name: "memorystore-unvalidated-client-data",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(20),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "unvalidated client input is written into a cross-server MemoryStore",
    default_enabled: true,
};

/// Reports remote handlers writing unvalidated client data into `MemoryStoreService`.
#[derive(Debug)]
pub struct Gb130;

impl Rule for Gb130 {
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
    if !is_memory_store(call) {
        return None;
    }

    let (method, args) = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method))
            if WRITE_METHODS.contains(&method.name().token().to_string().as_str()) =>
        {
            Some((method.name().token().to_string(), method.args()))
        }
        _ => None,
    })?;
    let FunctionArgs::Parentheses { arguments, .. } = args else {
        return None;
    };

    for argument in arguments {
        let taint = transfer::expression(argument, state);
        if !taint.is_tainted() {
            continue;
        }
        let validated = condition::binding_of(argument).is_some_and(|binding| {
            state.is_sanitized_any(&binding, Sanitizer::TypeNumber)
                || (state.is_sanitized_any(&binding, Sanitizer::TypeString)
                    && state.is_sanitized_any(&binding, Sanitizer::BoundedLength))
        });
        if validated {
            continue;
        }

        let span = span_of(argument).or_else(|| span_of(call))?;
        let name = condition::binding_of(argument).map_or_else(
            || argument.to_string().trim().to_owned(),
            |binding| binding.as_str().to_owned(),
        );
        return Some(with_remediation(
            finding(
                &META,
                ctx,
                span,
                format!("unvalidated client value '{name}' is written to MemoryStore:{method}"),
                Some(
                    "Validate the type and size of client values before inserting them into a \
                     shared MemoryStore map or queue."
                        .to_owned(),
                ),
            ),
            "MemoryStoreService is shared across all servers of the game; unvalidated client \
             payloads can corrupt global matchmaking/queues or exhaust memory quotas.",
            "Check `typeof(...)` and bound string/table sizes before calling MemoryStore writes.",
        ));
    }

    None
}

fn is_memory_store(call: &FunctionCall) -> bool {
    let text = call.to_string().to_ascii_lowercase();
    text.contains("memorystore")
        || text.contains("sortedmap")
        || text.contains("hashmap")
        || text.contains("getqueue")
        || text.contains("memoryqueue")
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

    use super::Gb130;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Matchmaking.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Matchmaking.server.luau".into(),
            instance_path: "ServerScriptService/Matchmaking".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb130.check(&ctx).len()
    }

    #[test]
    fn fires_on_unvalidated_memorystore_write() {
        assert_eq!(
            check(
                "QueueRemote.OnServerEvent:Connect(function(player, entry)\n\
                 \tMatchmakingSortedMap:SetAsync(player.UserId, entry, 60)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_when_type_and_length_validated() {
        assert_eq!(
            check(
                "QueueRemote.OnServerEvent:Connect(function(player, mode)\n\
                 \tif typeof(mode) ~= \"string\" or #mode > 32 then return end\n\
                 \tMatchmakingSortedMap:SetAsync(player.UserId, mode, 60)\n\
                 end)"
            ),
            0
        );
    }
}
