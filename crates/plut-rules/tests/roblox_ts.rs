//! Real roblox-ts output is analyzed unchanged.
//!
//! The fixture under `examples/roblox-ts-shop` is a roblox-ts project compiled with
//! `npx rbxtsc`. The compiled Luau keeps the runtime imports, the tab indentation and
//! the generated helper names, so this test proves Plut reads the output a roblox-ts
//! user actually has, not a hand-written approximation.

use plut_core::{FileKind, RunContext, SourceFile};
use plut_rules::gb101::Gb101;
use plut_rules::{FileCtx, Rule};
use plut_syntax::ParsedFile;

const SERVER: &str = include_str!("../../../examples/roblox-ts-shop/out/server/shop.server.luau");

fn server_file() -> SourceFile {
    SourceFile {
        path: "out/server/shop.server.luau".into(),
        kind: FileKind::Luau,
        relative: "out/server/shop.server.luau".into(),
        instance_path: "ServerScriptService/shop".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    }
}

#[test]
fn gb101_fires_once_on_compiled_roblox_ts() {
    let parsed = ParsedFile::parse(SERVER).expect("compiled roblox-ts output must parse");
    let file = server_file();
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &plut_taint::CallModel::EMPTY,
        dependencies: &[],
    };

    let findings = Gb101.check(&ctx);

    assert_eq!(
        findings.len(),
        1,
        "expected exactly the vulnerable handler to fire, got {findings:#?}"
    );
    assert_eq!(findings[0].line, 17);
    assert!(
        findings[0].message.contains("cost"),
        "the finding should name the client value, got {}",
        findings[0].message
    );
}
