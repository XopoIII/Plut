//! Real Haxe for Roblox output is analyzed unchanged.
//!
//! The fixture under `examples/haxe-shop` is a roblox-hx project compiled with
//! `roblox-hx compile` (Haxe 4.3.7). The signal is cast to a fixed arity in the Haxe
//! source, because the Lua target names a `Rest` parameter `...` but reads it by name.

use plut_core::{FileKind, RunContext, SourceFile};
use plut_rules::gb101::Gb101;
use plut_rules::{FileCtx, Rule};
use plut_syntax::ParsedFile;

const SERVER: &str = include_str!("../../../examples/haxe-shop/out/server/Server.lua");

fn server_file() -> SourceFile {
    SourceFile {
        path: "out/server/Server.lua".into(),
        kind: FileKind::Luau,
        relative: "out/server/Server.lua".into(),
        instance_path: "ServerScriptService/Server".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    }
}

#[test]
fn gb101_fires_once_on_compiled_haxe() {
    let parsed = ParsedFile::parse(SERVER).expect("compiled Haxe output must parse");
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
    assert_eq!(findings[0].line, 26);
    assert!(
        findings[0].message.contains("price"),
        "the finding should name the client value, got {}",
        findings[0].message
    );
}
