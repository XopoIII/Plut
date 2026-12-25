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
fn fires_when_the_callback_is_not_the_last_argument() {
    let parsed = ParsedFile::parse(
        "ShopNet.Register(function(player, price)\n\
         \tplayer.leaderstats.Coins.Value -= price\n\
         end, \"buy\")",
    )
    .expect("fixture must parse");
    let file = file();
    let model = plut_taint::CallModel::empty().with_handler_shape(
        "ShopNet.Register",
        plut_taint::HandlerShape {
            callback: Some(1),
            player: Some(1),
        },
    );
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &model,
        dependencies: &[],
    };
    assert_eq!(Gb101.check(&ctx).len(), 1);
}

#[test]
fn fires_when_the_callback_has_no_player_parameter() {
    let parsed = ParsedFile::parse(
        "ShopNet.Register(function(price)\n\
         \tlocal coins = Owner.leaderstats.Coins\n\
         \tcoins.Value -= price\n\
         end, \"buy\")",
    )
    .expect("fixture must parse");
    let file = file();
    let model = plut_taint::CallModel::empty().with_handler_shape(
        "ShopNet.Register",
        plut_taint::HandlerShape {
            callback: Some(1),
            player: None,
        },
    );
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        call_model: &model,
        dependencies: &[],
    };
    assert_eq!(Gb101.check(&ctx).len(), 1);
}

#[test]
fn fires_when_the_player_is_not_the_first_callback_parameter() {
    let parsed = ParsedFile::parse(
        "ShopNet.Register(\"buy\", function(price, buyer)\n\
         \tbuyer.leaderstats.Coins.Value -= price\n\
         end)",
    )
    .expect("fixture must parse");
    let file = file();
    let model = plut_taint::CallModel::empty().with_handler_shape(
        "ShopNet.Register",
        plut_taint::HandlerShape {
            callback: None,
            player: Some(2),
        },
    );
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
