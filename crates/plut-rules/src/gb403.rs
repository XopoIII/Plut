//! `GB403`: a `pcall` whose result is thrown away.
//!
//! `pcall(fn)` as a statement catches the error and discards it. The code then continues as
//! if nothing happened, which is how a failed save becomes silent data loss.

use plut_core::{Finding, FixSafety, Severity, Span, TextEdit};
use plut_syntax::full_moon::ast::{Call, FunctionCall, Prefix, Stmt, Suffix};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_syntax::full_moon::visitors::Visitor;

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB403",
    name: "ignored-pcall-result",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: Some(703),
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "a pcall runs as a statement and its result is discarded",
    default_enabled: false,
};

/// Reports `pcall` called as a statement.
#[derive(Debug)]
pub struct Gb403;

impl Rule for Gb403 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let mut collect = Collect::default();
        collect.visit_ast(&ctx.parsed.ast);

        collect
            .spans
            .into_iter()
            .map(|span| {
                let mut item = finding(
                    &META,
                    ctx,
                    span,
                    "this pcall discards its result and its error".to_owned(),
                    Some(
                        "Bind the result and decide what to do with a failure: retry, report, or \
                         fail loudly. A swallowed error is the hardest kind to find in production."
                            .to_owned(),
                    ),
                );
                item.edits.push(TextEdit {
                    start: span.start,
                    end: span.start,
                    replacement: "local ok, err = ".to_owned(),
                });
                item.fix_safety = Some(FixSafety::ReviewRequired);
                item
            })
            .collect()
    }
}

#[derive(Default)]
struct Collect {
    spans: Vec<Span>,
}

impl Visitor for Collect {
    fn visit_stmt(&mut self, statement: &Stmt) {
        let Stmt::FunctionCall(call) = statement else {
            return;
        };
        if !is_pcall(call) {
            return;
        }
        let Some(span) = span_of(call) else {
            return;
        };
        self.spans.push(span);
    }
}

/// Whether the call is the free `pcall` function itself, not a method that happens to be
/// named `pcall` and not a nested call used as an argument.
fn is_pcall(call: &FunctionCall) -> bool {
    matches!(call.prefix(), Prefix::Name(token) if token.token().to_string() == "pcall")
        && matches!(
            call.suffixes().next(),
            Some(Suffix::Call(Call::AnonymousCall(_)))
        )
}

fn span_of(call: &FunctionCall) -> Option<Span> {
    let start = call.start_position()?.bytes();
    let end = call.end_position()?.bytes();
    Some(Span::new(start, end))
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb403;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            kind: FileKind::Luau,
            path: "Save.server.luau".into(),
            relative: "Save.server.luau".into(),
            instance_path: "ServerScriptService/Save".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb403.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_statement_pcall() {
        assert_eq!(check("pcall(function() save() end)"), 1);
    }

    #[test]
    fn ignores_a_bound_result() {
        assert_eq!(check("local ok = pcall(function() save() end)"), 0);
    }

    #[test]
    fn ignores_a_bound_result_on_the_next_line() {
        assert_eq!(
            check("local ok, result =\n\tpcall(function() save() end)"),
            0
        );
    }

    #[test]
    fn ignores_a_pcall_inside_an_expression() {
        assert_eq!(check("local value = pcall(fn) and 1 or 2"), 0);
    }

    #[test]
    fn fires_after_another_statement() {
        assert_eq!(check("save()\npcall(function() end)"), 1);
    }

    #[test]
    fn fires_inside_a_function_body() {
        assert_eq!(check("local function run()\n\tpcall(save)\nend"), 1);
    }

    #[test]
    fn ignores_a_method_named_pcall() {
        assert_eq!(check("pcall:run()"), 0);
    }
}
