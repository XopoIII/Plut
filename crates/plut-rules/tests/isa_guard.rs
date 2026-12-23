#![expect(clippy::expect_used, reason = "test fixture fails loudly")]

//! `GB111` needs a real class check, not `IsA("Instance")`.

use plut_core::{FileKind, RunContext, SourceFile};
use plut_rules::gb111::Gb111;
use plut_rules::{FileCtx, Rule};
use plut_syntax::ParsedFile;

fn findings(source: &str) -> usize {
    let parsed = ParsedFile::parse(source).expect("fixture parses");
    let file = SourceFile {
        path: "Case.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Case.server.luau".into(),
        instance_path: "ServerScriptService/Case".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        dependencies: &[],
        call_model: &plut_taint::CallModel::EMPTY,
    };
    Gb111.check(&ctx).len()
}

fn remote(guard: &str) -> String {
    format!(
        "Remote.OnServerEvent:Connect(function(player, item)\n\
         \t{guard}\n\
         \titem:Destroy()\n\
         end)"
    )
}

#[test]
fn an_instance_check_does_not_silence_the_rule() {
    let source = remote(
        "if typeof(item) ~= \"Instance\" or not item:IsA(\"Instance\") or not item:IsDescendantOf(workspace.Drops) then return end",
    );
    assert_eq!(findings(&source), 1);
}

#[test]
fn a_computed_class_name_is_not_a_guard() {
    let source = remote(
        "if typeof(item) ~= \"Instance\" or not item:IsA(className) or not item:IsDescendantOf(workspace.Drops) then return end",
    );
    assert_eq!(findings(&source), 1);
}

#[test]
fn a_specific_literal_class_still_guards() {
    let source = remote(
        "if typeof(item) ~= \"Instance\" or not item:IsA(\"BasePart\") or not item:IsDescendantOf(workspace.Drops) then return end",
    );
    assert_eq!(findings(&source), 0);
}
