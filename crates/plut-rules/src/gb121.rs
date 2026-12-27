//! `GB121`: a client-controlled value reaches an `HttpService` URL without an allowlist check.
//!
//! Passing client input into `HttpService:GetAsync`, `PostAsync`, or `RequestAsync` turns
//! the Roblox game server into an SSRF / open-proxy relay and lets attackers target
//! arbitrary external APIs or forge webhook calls.

use plut_core::{Finding, Severity, Span};
use plut_syntax::full_moon::ast::{
    Call, Expression, Field, FunctionArgs, FunctionCall, Stmt, Suffix,
};
use plut_syntax::full_moon::node::Node as NodeTrait;
use plut_taint::{Cfg, Node, Sanitizer, State, condition, transfer};

use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding, with_remediation};

static META: RuleMeta = RuleMeta {
    id: "GB121",
    name: "client-url-reaches-http-service",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(918),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a client-controlled value reaches an HttpService request URL",
    default_enabled: true,
};

/// Reports client-controlled URLs passed to `HttpService` request methods.
#[derive(Debug)]
pub struct Gb121;

impl Rule for Gb121 {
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
    let call = match node {
        Node::Stmt(Stmt::FunctionCall(call)) => Some(call),
        Node::Stmt(Stmt::LocalAssignment(assign)) => assign.expressions().iter().find_map(|expr| {
            if let Expression::FunctionCall(call) = expr {
                Some(call)
            } else {
                None
            }
        }),
        Node::Stmt(Stmt::Assignment(assign)) => assign.expressions().iter().find_map(|expr| {
            if let Expression::FunctionCall(call) = expr {
                Some(call)
            } else {
                None
            }
        }),
        _ => None,
    }?;

    let (method, url_expr) = http_url_argument(call)?;
    let taint = transfer::expression(url_expr, state);
    if !taint.is_tainted() {
        return None;
    }
    if condition::binding_of(url_expr)
        .is_some_and(|binding| state.is_sanitized_any(&binding, Sanitizer::UrlAllowlist))
    {
        return None;
    }

    let span = span_of(url_expr).or_else(|| span_of(call))?;
    let name = condition::binding_of(url_expr).map_or_else(
        || url_expr.to_string().trim().to_owned(),
        |binding| binding.as_str().to_owned(),
    );

    Some(with_remediation(
        finding(
            &META,
            ctx,
            span,
            format!("client-controlled value '{name}' reaches HttpService:{method} URL"),
            Some(
                "Validate the target against a strict server-side host/endpoint allowlist, \
                 or map a client key to a fixed server URL table."
                    .to_owned(),
            ),
        ),
        "An exploiter can supply an arbitrary URL or path segment to make the Roblox server \
         issue SSRF requests, abuse third-party webhooks, or exhaust HttpService rate limits.",
        "Never interpolate raw client strings into HttpService URLs. Use an explicit server-side \
         allowlist or lookup table of permitted endpoints.",
    ))
}

fn http_url_argument(call: &FunctionCall) -> Option<(String, &Expression)> {
    let path = condition::call_path(call);
    let is_http = path.iter().any(|part| {
        let lower = part.to_ascii_lowercase();
        lower == "httpservice" || lower == "http"
    });
    if !is_http {
        return None;
    }

    let (method, args) = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::MethodCall(method)) => {
            Some((method.name().token().to_string(), method.args()))
        }
        _ => None,
    })?;

    let FunctionArgs::Parentheses { arguments, .. } = args else {
        return None;
    };
    let first = arguments.iter().next()?;

    match method.as_str() {
        "GetAsync" | "PostAsync" => Some((method, first)),
        "RequestAsync" => {
            if let Expression::TableConstructor(table) = first {
                for field in table.fields() {
                    if let Field::NameKey { key, value, .. } = field
                        && key.token().to_string().eq_ignore_ascii_case("url")
                    {
                        return Some((method, value));
                    }
                }
                None
            } else {
                Some((method, first))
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

    use super::Gb121;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Api.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Api.server.luau".into(),
            instance_path: "ServerScriptService/Api".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb121.check(&ctx).len()
    }

    #[test]
    fn fires_on_tainted_get_and_request_async() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, url)\n\
                 \tHttpService:GetAsync(url)\n\
                 end)"
            ),
            1
        );
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, target)\n\
                 \tHttpService:RequestAsync({ Url = \"https://api.example.com/\" .. target, Method = \"GET\" })\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn stays_quiet_for_constant_url_or_allowlist() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, body)\n\
                 \tHttpService:PostAsync(\"https://api.example.com/hook\", body)\n\
                 end)"
            ),
            0
        );
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, url)\n\
                 \tif not table.find(AllowedUrls, url) then return end\n\
                 \tHttpService:GetAsync(url)\n\
                 end)"
            ),
            0
        );
    }
}
