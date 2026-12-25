//! `GB119`: client text reaches other players without the platform text filter.
//!
//! Roblox requires user-generated text to pass `TextService` before it is shown to
//! someone other than its author. The rule follows a string from a remote handler to a
//! broadcast, a server chat message or a server-visible `.Text` write, and reports it
//! when the path has no filter result. Echoing the text back to the same player is not a
//! broadcast and stays quiet.

use std::collections::BTreeMap;

use plut_core::{Confidence, Finding, Project, Severity, SourceFile};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::ast::Stmt;
use plut_taint::{Binding, Cfg, Node, State, handlers_with};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, TargetMask, finding};

mod sink;
mod text;

#[cfg(test)]
mod tests;

static META: RuleMeta = RuleMeta {
    id: "GB119",
    name: "unfiltered-client-text",
    severity: Severity::Warning,
    confidence: Confidence::High,
    cwe: Some(116),
    targets: TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "client text reaches other players without a TextService filter",
    default_enabled: false,
};

/// Reports unfiltered client text at a broadcast, a chat message or a server UI write.
#[derive(Debug)]
pub struct Gb119;

impl Rule for Gb119 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut out = Vec::new();
        for handler in handlers_with(&ctx.parsed.ast, ctx.call_model) {
            let cfg = Cfg::build_with_player(
                handler.body.block(),
                handler.player.clone().map(Binding::new),
            );
            let states = cfg.analyze_with(handler.initial_state(), ctx.call_model);

            for (id, state) in states.iter().enumerate() {
                let Some(state) = state else {
                    continue;
                };
                let Some(item) = report(ctx, cfg.node(id), state) else {
                    continue;
                };
                if out.iter().any(|known: &Finding| known.span == item.span) {
                    continue;
                }
                out.push(item);
            }
        }
        out
    }
}

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(META.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => META.default_enabled,
    }
}

/// Follow a handler into the functions and modules it calls and check their sinks too.
#[must_use]
pub fn check_project(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    check_project_with(project, sources, switches, &plut_taint::CallModel::EMPTY)
}

/// Follow a handler with the project call model.
#[must_use]
pub fn check_project_with(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    model: &plut_taint::CallModel,
) -> Vec<Finding> {
    check_project_with_seeds(project, sources, switches, model, &[])
}

/// Follow a handler with the project call model and project-resolved handler seeds.
#[must_use]
pub fn check_project_with_seeds(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    model: &plut_taint::CallModel,
    seeds: &[Vec<crate::HandlerSeed>],
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    crate::flow::run_model(
        project,
        sources,
        |ctx, node, state, _guarded, _origins| report(ctx, node, state).into_iter().collect(),
        None,
        false,
        model,
        seeds,
    )
}

fn report(ctx: &FileCtx<'_>, node: &Node<'_>, state: &State) -> Option<Finding> {
    let hit = match node {
        Node::Stmt(Stmt::FunctionCall(call)) => sink::call_sink(call, state),
        Node::Stmt(Stmt::Assignment(assignment)) => sink::assignment_sink(assignment, state),
        _ => None,
    }?;

    Some(finding(
        &META,
        ctx,
        hit.span,
        format!(
            "the client text '{}' reaches {} without a TextService filter",
            hit.value, hit.sink
        ),
        Some(
            "Filter the text on the server and send the string from \
             `GetNonChatStringForBroadcastAsync`, or `GetChatForUserAsync` for chat."
                .to_owned(),
        ),
    ))
}
