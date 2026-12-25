//! `GB905`: a client value is written into a saved `KeepBlox` profile.
//!
//! `GB101` sees `.Value` writes and the privileged `DataStore` methods; `GB901` and `GB903` see a
//! project that talks to the `DataStore` or to `ProcessReceipt` directly. None of them sees the
//! actual `KeepBlox` sink: a write below `profile.Data`. A project can pass a remote value into the
//! saved profile and `Plut` stays quiet, even though the write is permanent.
//!
//! The rule is opt-in until a real positive is measured. It is gated on a `KeepBlox` dependency,
//! because `.Data` is a common field name and the gate is the only cheap way to tell a profile
//! from an ordinary table.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Severity, SourceFile};
use plut_syntax::LexedFile;

use crate::gb101::calls;
use crate::gb101::handler::{self, Handler};
use crate::gb103::flow;
use crate::gb901::{dependencies_contain_keepblox, depends_on_keepblox};
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, HandlerSeed, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB905",
    name: "client-value-written-to-keepblox-profile",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client value is written into the saved KeepBlox profile",
    default_enabled: false,
};

/// Reports client values written below a `KeepBlox` profile's `Data` table.
#[derive(Debug)]
pub struct Gb905;

impl Rule for Gb905 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        Self::check_with(ctx, &[])
    }
}

impl Gb905 {
    fn check_with(ctx: &FileCtx<'_>, seeds: &[HandlerSeed]) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) || !depends_on_keepblox(ctx) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let functions = calls::collect(&tokens);
        let mut out: Vec<Finding> = Vec::new();

        let mut queue: Vec<Handler> = handler::handlers_for(&tokens, ctx.call_model, seeds);

        let mut seen: std::collections::HashSet<(usize, String)> = std::collections::HashSet::new();

        while let Some(body) = queue.pop() {
            let tainted = body.tainted(&tokens);

            for (span, sink, value) in body.profile_sinks(&tokens, &tainted) {
                if out.iter().any(|known| known.span == span) {
                    continue;
                }
                out.push(finding(
                    &META,
                    ctx,
                    span,
                    format!(
                        "the client value '{value}' is written into the saved profile at {sink}"
                    ),
                    Some(
                        "A profile is saved, so a value the client chose becomes permanent. \
                         Clamp it, or derive it from server state, before writing it."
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

/// Follow each handler into the modules it requires, and report profile writes there.
#[must_use]
pub fn check(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    check_with(
        project,
        sources,
        switches,
        &plut_taint::CallModel::EMPTY,
        &[],
    )
}

/// Follow the handler shapes a project declares, including a named handler body resolved
/// in another module.
#[must_use]
pub fn check_with(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
    model: &plut_taint::CallModel,
    seeds: &[Vec<HandlerSeed>],
) -> Vec<Finding> {
    if !enabled(switches) || !dependencies_contain_keepblox(&project.dependencies) {
        return Vec::new();
    }

    let mut out: Vec<Finding> = flow::walk(project, sources, Handler::profile_sinks, model, seeds)
        .into_iter()
        .map(|hit| {
            let (file, lexed) = &sources[hit.file];
            finding_at(file, lexed, hit.span, &hit.via, &hit.sink, &hit.value)
        })
        .collect();
    out.extend(crate::check_seeded(
        project,
        sources,
        model,
        seeds,
        Gb905::check_with,
    ));
    out
}

fn finding_at(
    file: &SourceFile,
    lexed: &LexedFile,
    span: plut_core::Span,
    via: &[String],
    sink: &str,
    value: &str,
) -> Finding {
    let (line, column) = lexed.line_index.line_col(span.start);
    let route = if via.is_empty() {
        String::new()
    } else {
        format!(" through {}", via.join(" -> "))
    };

    Finding {
        rule: META.id.to_owned(),
        severity: META.severity,
        path: file.relative.clone(),
        line,
        column,
        span,
        message: format!(
            "the client value '{value}' is written into the saved profile at {sink}{route}"
        ),
        help: Some(
            "The value crossed a module boundary without a visible bound. Clamp it, or \
             derive it from server state, before it reaches the saved profile."
                .to_owned(),
        ),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests;
