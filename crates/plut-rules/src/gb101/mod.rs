//! `GB101`: a value the client sent reaches an operation the server trusts.
//!
//! This is the rule the whole project exists for. It follows one remote handler: the
//! parameters of `OnServerEvent:Connect(function(player, ...))` are tainted, locals
//! assigned from them stay tainted, and a tainted name reaching a privileged call or a
//! `.Value` write is reported.
//!
//! It does not claim the code is exploitable. It says the value crossed the boundary and
//! no check on it is visible in an enclosing condition, which is what a reviewer needs.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Severity, SourceFile};
use plut_syntax::LexedFile;
use plut_taint::CallModel;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, HandlerSeed, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB101",
    name: "client-value-reaches-authoritative-state",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::High,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a value from a remote handler reaches trusted state without a visible check",
    default_enabled: true,
};

/// Reports client values that reach authoritative state inside one handler.
#[derive(Debug)]
pub struct Gb101;

impl Rule for Gb101 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        Self::check_with(ctx, &[])
    }
}

impl Gb101 {
    fn check_with(ctx: &FileCtx<'_>, seeds: &[HandlerSeed]) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let functions = calls::collect(&tokens);
        let mut out: Vec<Finding> = Vec::new();

        let mut queue: Vec<Handler> = handler::handlers_for(&tokens, ctx.call_model, seeds);

        let mut seen: std::collections::HashSet<(usize, String)> = std::collections::HashSet::new();

        while let Some(body) = queue.pop() {
            let tainted = body.tainted(&tokens);

            for (span, sink, value) in body.sinks(&tokens, &tainted) {
                if out.iter().any(|known| known.span == span) {
                    continue;
                }
                out.push(finding(
                    &META,
                    ctx,
                    span,
                    format!("the client value '{value}' reaches {sink}"),
                    Some(
                        "A client can send any value here. Decide the amount, the price or the \
                         result on the server, and use the value only as a request."
                            .to_owned(),
                    ),
                ));
            }

            for call in calls::find(&tokens, &body, &functions, &tainted) {
                let target = &functions[call.target];
                let Some(param) = target.params.get(call.param) else {
                    continue;
                };
                if seen.insert((target.start, param.clone())) {
                    queue.push(Handler::from_parts(
                        vec![param.clone()],
                        target.start,
                        target.end,
                    ));
                }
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

/// Follow project-resolved handler bodies, such as a named handler in a required module
/// or a callback passed to a configured wrapper call.
#[must_use]
pub fn check_project(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    model: &CallModel,
    seeds: &[Vec<HandlerSeed>],
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    crate::check_seeded(project, sources, model, seeds, Gb101::check_with)
}

pub(crate) mod calls;
pub(crate) mod handler;
pub(crate) mod profile;
pub(crate) mod scan;

use handler::Handler;

#[cfg(test)]
mod tests;
