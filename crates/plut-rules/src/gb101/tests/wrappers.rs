//! Fixtures for a callback passed to a configured wrapper call.

use plut_core::{FileKind, RunContext, SourceFile};
use plut_syntax::ParsedFile;

use super::super::Gb101;
use crate::{FileCtx, Rule};

fn file() -> SourceFile {
    SourceFile {
        path: "Shop.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Shop.server.luau".into(),
        instance_path: "ServerScriptService/Shop".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    }
}

#[test]
fn fires_on_a_configured_wrapper_handler() {
    let parsed = ParsedFile::parse(
        "ShopNet.Register(\"buy\", function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end)",
    )
    .expect("fixture must parse");
    let file = file();
    let model = plut_taint::CallModel::empty().with_handler("ShopNet.Register");
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &model,
        dependencies: &[],
    };
    assert_eq!(Gb101.check(&ctx).len(), 1);
}

#[test]
fn ignores_a_wrapper_handler_without_the_model() {
    let parsed = ParsedFile::parse(
        "ShopNet.Register(\"buy\", function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end)",
    )
    .expect("fixture must parse");
    let file = file();
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &plut_taint::CallModel::EMPTY,
        dependencies: &[],
    };
    assert_eq!(Gb101.check(&ctx).len(), 0);
}
