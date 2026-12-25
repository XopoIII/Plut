//! `GB105`: a client value sets Humanoid state.
//!
//! This is the specific, high-signal half of GB101. A remote argument written into
//! `Humanoid.Health`, `WalkSpeed`, `JumpPower`, `JumpHeight` or `MaxHealth` lets the client
//! choose how the character moves or when it dies. GB101 keeps the generic `.Value` and
//! privileged-call cases; this rule owns the Humanoid properties.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Severity, SourceFile};
use plut_syntax::LexedFile;
use plut_taint::CallModel;

use crate::gb101::calls;
use crate::gb101::handler::{self, Handler};
use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, HandlerSeed, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB105",
    name: "remote-arg-sets-humanoid-state",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(862),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a remote argument is written into Humanoid state",
    default_enabled: true,
};

/// Reports client values that set Humanoid properties.
#[derive(Debug)]
pub struct Gb105;

impl Rule for Gb105 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        Self::check_with(ctx, &[])
    }
}

impl Gb105 {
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

            for (span, sink, value) in body.humanoid_sinks(&tokens, &tainted) {
                if out.iter().any(|known| known.span == span) {
                    continue;
                }
                out.push(finding(
                    &META,
                    ctx,
                    span,
                    format!("the client value '{value}' sets {sink}"),
                    Some(
                        "The client can send any number here. Clamp it on the server against \
                         the character's allowed range before writing the property."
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

    crate::check_seeded(project, sources, model, seeds, Gb105::check_with)
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb105;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Move.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Move.server.luau".into(),
            instance_path: "ServerScriptService/Move".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            call_model: &plut_taint::CallModel::EMPTY,
            dependencies: &[],
        };
        Gb105.check(&ctx).len()
    }

    #[test]
    fn fires_on_walkspeed() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, speed)\n\
                 \tplayer.Character.Humanoid.WalkSpeed = speed\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_health_through_a_local_function() {
        assert_eq!(
            check(
                "local function hurt(player, amount)\n\
                 \tplayer.Character.Humanoid.Health -= amount\n\
                 end\n\
                 Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \thurt(player, amount)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_jump() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, jump)\n\
                 \tplayer.Character.Humanoid.Jump = jump\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn fires_on_change_state() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, state)\n\
                 \tplayer.Character.Humanoid:ChangeState(state)\n\
                 end)"
            ),
            1
        );
    }

    #[test]
    fn ignores_a_server_constant() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player)\n\
                 \tplayer.Character.Humanoid.WalkSpeed = 16\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_guarded_write() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, speed)\n\
                 \tif speed > 50 then return end\n\
                 \tplayer.Character.Humanoid.WalkSpeed = speed\n\
                 end)"
            ),
            0
        );
    }

    #[test]
    fn leaves_a_value_write_to_gb101() {
        assert_eq!(
            check(
                "Remote.OnServerEvent:Connect(function(player, amount)\n\
                 \tplayer.leaderstats.Coins.Value += amount\n\
                 end)"
            ),
            0
        );
    }
}
