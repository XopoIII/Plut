use plut_syntax::ParsedFile;

use super::{HandlerTarget, handler_paths, handlers};
use crate::sanitizer::Sanitizer;
use crate::state::Binding;

#[test]
fn finds_an_on_server_event_handler() {
    let parsed = ParsedFile::parse(
        "Remote.OnServerEvent:Connect(function(player, amount, item)\n\
         end)",
    )
    .expect("parse");
    let handlers = handlers(&parsed.ast);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["amount", "item"]);
}

#[test]
fn an_owner_guard_marks_the_selection_key() {
    let parsed = ParsedFile::parse(
        "Remote.OnServerEvent:Connect(function(player, id)\n\
         \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
         \tif item.Owner.Value ~= player then return end\n\
         \tprint(item)\n\
         end)",
    )
    .expect("parse");
    let mut handlers = handlers(&parsed.ast);
    let handler = handlers.remove(0);
    let states = handler.analyze();
    let id = Binding::from("id");
    assert!(
        states
            .iter()
            .flatten()
            .any(|state| state.is_sanitized(&id, Sanitizer::OwnerKey)),
        "the selection key was not marked"
    );
}

#[test]
fn finds_an_on_server_invoke_assignment() {
    let parsed =
        ParsedFile::parse("Remote.OnServerInvoke = function(player, data)\nend").expect("parse");
    let handlers = handlers(&parsed.ast);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["data"]);
}

#[test]
fn finds_a_blink_wrapped_handler() {
    let parsed = ParsedFile::parse(
        "Net.Intent.On(Profile.wrap(\"Fish.Intent\", function(player, intent)\nend))",
    )
    .expect("parse");
    let handlers = handlers(&parsed.ast);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["intent"]);
}

#[test]
fn ignores_a_client_handler() {
    let parsed =
        ParsedFile::parse("Remote.OnClientEvent:Connect(function(amount)\nend)").expect("parse");
    assert!(handlers(&parsed.ast).is_empty());
}
#[test]
fn a_handler_keeps_the_parameter_tainted_and_the_guard_sanitized() {
    let parsed = ParsedFile::parse(
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         local value = amount\n\
         if amount ~= amount then return end\n\
         player.Coins.Value = value\n\
         end)",
    )
    .expect("parse");
    let handler = handlers(&parsed.ast).remove(0);
    let cfg = crate::cfg::Cfg::build(handler.body.block());
    let states = cfg.analyze(handler.initial_state());
    let assignment = (0..cfg.graph().node_count())
        .find(|id| {
            matches!(
                cfg.node(*id),
                crate::cfg::Node::Stmt(plut_syntax::full_moon::ast::Stmt::Assignment(_))
            )
        })
        .expect("assignment");
    let state = states[assignment].as_ref().expect("reachable");
    assert!(state.get(&Binding::from("amount")).is_tainted());
    assert!(state.is_sanitized(&Binding::from("amount"), Sanitizer::NotNan));
}
#[test]
fn finds_a_named_local_handler() {
    let parsed = ParsedFile::parse(
        "local function onMoney(player, amount)\n\
         end\n\
         Remote.OnServerEvent:Connect(onMoney)",
    )
    .expect("parse");
    let handlers = handlers(&parsed.ast);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["amount"]);
}

#[test]
fn finds_a_named_global_handler() {
    let parsed = ParsedFile::parse(
        "function onMoney(player, data)\n\
         end\n\
         Remote.OnServerEvent:Connect(onMoney)",
    )
    .expect("parse");
    let handlers = handlers(&parsed.ast);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["data"]);
}

#[test]
fn finds_a_named_function_expression() {
    let parsed = ParsedFile::parse(
        "local onMoney = function(player, amount)\n\
         end\n\
         Remote.OnServerEvent:Connect(onMoney)",
    )
    .expect("parse");
    let handlers = handlers(&parsed.ast);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["amount"]);
}

#[test]
fn configured_handler_can_take_the_callback_before_the_other_arguments() {
    let model = crate::CallModel::empty().with_handler_shape(
        "MyNet.Register",
        crate::HandlerShape {
            callback: Some(1),
            player: None,
        },
    );
    let parsed = ParsedFile::parse(
        "MyNet.Register(function(price)\n\
         end, \"buy\")",
    )
    .expect("parse");
    let handlers = crate::handlers_with(&parsed.ast, &model);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["price"]);
    assert_eq!(handlers[0].player, None);
}

#[test]
fn configured_handler_can_place_the_player_at_another_parameter() {
    let model = crate::CallModel::empty().with_handler_shape(
        "MyNet.Register",
        crate::HandlerShape {
            callback: None,
            player: Some(2),
        },
    );
    let parsed = ParsedFile::parse(
        "MyNet.Register(\"buy\", function(price, buyer)\n\
         end)",
    )
    .expect("parse");
    let handlers = crate::handlers_with(&parsed.ast, &model);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["price"]);
    assert_eq!(handlers[0].player.as_deref(), Some("buyer"));
}

#[test]
fn configured_named_handler_keeps_its_player_shape_for_the_project_layer() {
    let model = crate::CallModel::empty().with_handler_shape(
        "MyNet.Register",
        crate::HandlerShape {
            callback: Some(1),
            player: None,
        },
    );
    let parsed = ParsedFile::parse(
        "local Handlers = require(script.Parent.Handlers)\n\
         MyNet.Register(Handlers.onValue, \"buy\")",
    )
    .expect("parse");
    assert_eq!(
        crate::handler_paths_with(&parsed.ast, &model),
        [HandlerTarget::Path {
            path: vec!["Handlers".to_owned(), "onValue".to_owned()],
            player: None,
        }]
    );
}

#[test]
fn records_a_dotted_handler_for_the_project_layer() {
    let parsed = ParsedFile::parse(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerEvent:Connect(Handlers.onMoney)",
    )
    .expect("parse");

    assert!(handlers(&parsed.ast).is_empty());
    assert_eq!(
        handler_paths(&parsed.ast),
        [HandlerTarget::Path {
            path: vec!["Handlers".to_owned(), "onMoney".to_owned()],
            player: Some(1),
        }]
    );
}

#[test]
fn records_a_dotted_on_server_invoke_for_the_project_layer() {
    let parsed = ParsedFile::parse(
        "local Handlers = require(script.Parent.Handlers)\n\
         Remote.OnServerInvoke = Handlers.onMoney",
    )
    .expect("parse");

    assert_eq!(
        handler_paths(&parsed.ast),
        [HandlerTarget::Path {
            path: vec!["Handlers".to_owned(), "onMoney".to_owned()],
            player: Some(1),
        }]
    );
}

#[test]
fn records_an_inline_require_handler_for_the_project_layer() {
    let source = "Remote.OnServerEvent:Connect(require(script.Parent.Handlers).onMoney)";
    let parsed = ParsedFile::parse(source).expect("parse");

    let targets = handler_paths(&parsed.ast);
    let [
        HandlerTarget::Required {
            call,
            field,
            player,
        },
    ] = targets.as_slice()
    else {
        panic!("expected one inline require target");
    };
    assert_eq!(field, "onMoney");
    assert_eq!(*player, Some(1));
    assert_eq!(*call, source.find("require").expect("require"));
}

#[test]
fn finds_a_named_on_server_invoke() {
    let parsed = ParsedFile::parse(
        "local function onMoney(player, data)\n\
         end\n\
         Remote.OnServerInvoke = onMoney",
    )
    .expect("parse");
    let handlers = handlers(&parsed.ast);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["data"]);
}

#[test]
fn a_vararg_handler_taints_the_ellipsis_binding() {
    let parsed = ParsedFile::parse(
        "Remote.OnServerEvent:Connect(function(player, ...)\n\
         end)",
    )
    .expect("parse");
    let handlers = handlers(&parsed.ast);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, [crate::handler::VARARG]);
    let state = handlers[0].initial_state();
    assert!(
        state
            .get(&Binding::from(crate::handler::VARARG))
            .is_tainted()
    );
}

#[test]
fn a_named_handler_keeps_its_named_params_before_the_varargs() {
    let parsed = ParsedFile::parse(
        "local function onEvent(player, amount, ...)\n\
         end\n\
         Remote.OnServerEvent:Connect(onEvent)",
    )
    .expect("parse");
    let handlers = handlers(&parsed.ast);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0].params, ["amount", crate::handler::VARARG]);
}
