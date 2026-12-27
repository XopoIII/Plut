//! Find server-side remote handlers and prepare their initial taint state.
//!
//! The first parameter of a Roblox handler is the player the server owns; every
//! parameter after it came from the client. The same rule applies to
//! `OnServerEvent:Connect`, `OnServerInvoke =` and the `BlinkBlox` `.On(...)` shape.
//!
//! A handler can be anonymous or named: `Connect(function(player, value) ... end)` and
//! `Connect(onValue)` are both followed. A name is resolved in the same file, which
//! covers the common `local function onValue(player, value)` shape. A dotted target such
//! as `Connect(Handlers.onValue)` is returned by [`handler_paths`] so the project layer
//! can resolve it across a `require`.

use std::collections::BTreeMap;

use plut_syntax::full_moon::ast::{
    Ast, Expression, FunctionBody, FunctionCall, FunctionDeclaration, LocalAssignment,
    LocalFunction, Parameter,
};
use plut_syntax::full_moon::visitors::Visitor;

mod target;

use target::{Target, call_handler, is_server_invoke, target};

use crate::cfg::Cfg;
use crate::lattice::TaintValue;
use crate::model::{CallModel, HandlerShape, call_arguments, call_name};
use crate::state::{Binding, State};
use crate::tags::Tags;

/// The binding name for a function's `...` varargs, both as a parameter and as an
/// expression. It cannot collide with a Luau identifier.
pub const VARARG: &str = "...";

/// One handler body and the client-controlled parameters after `player`.
#[derive(Debug, Clone)]
pub struct Handler {
    /// The parameters the client can control. A trailing [`VARARG`] entry means the
    /// handler accepts `...` and every value in it is client-controlled.
    pub params: Vec<String>,
    /// The handler body.
    pub body: FunctionBody,
    /// The player parameter, which the engine injects and the client cannot choose.
    pub player: Option<String>,
}

impl Handler {
    /// The initial state: every parameter after the player is client-controlled.
    #[must_use]
    pub fn initial_state(&self) -> State {
        let tags = Tags::NUMBER | Tags::STRING | Tags::INSTANCE | Tags::TABLE | Tags::CLIENT_OWNED;
        let mut state = State::default();
        if let Some(player) = &self.player {
            let binding = Binding::new(player.clone());
            state.set_player(binding.clone());
            state.assign(&binding, TaintValue::tagged(Tags::SELF | Tags::INSTANCE));
        }
        for param in &self.params {
            state.assign(&Binding::new(param.clone()), TaintValue::tainted(tags));
        }
        state
    }

    /// The byte range of a parameter by name, the player parameter included.
    ///
    /// The range is resolved from the body, so a handler built by the project layer
    /// keeps the spans of the function it points at.
    #[must_use]
    pub fn parameter_range(&self, name: &str) -> Option<(usize, usize)> {
        self.body.parameters().iter().find_map(|parameter| {
            let token = match parameter {
                Parameter::Name(token) if token.token().to_string() == name => token,
                Parameter::Ellipsis(token) if name == VARARG => token,
                _ => return None,
            };
            Some((
                token.token().start_position().bytes(),
                token.token().end_position().bytes(),
            ))
        })
    }

    /// Build the function graph and run the transfer.
    #[must_use]
    pub fn analyze(&self) -> Vec<Option<State>> {
        Cfg::build_with_player(self.body.block(), self.player.clone().map(Binding::new))
            .analyze(self.initial_state())
    }
}

/// Every server handler in the file: anonymous bodies and named functions.
#[must_use]
pub fn handlers(ast: &Ast) -> Vec<Handler> {
    handlers_with(ast, &CallModel::EMPTY)
}

/// Every server handler, including callbacks registered through the project's model.
#[must_use]
pub fn handlers_with(ast: &Ast, model: &CallModel) -> Vec<Handler> {
    let mut definitions = Definitions::default();
    definitions.visit_ast(ast);

    let mut visitor = Collect::new(model);
    visitor.visit_ast(ast);

    for (name, shape) in std::mem::take(&mut visitor.named) {
        if let Some(body) = definitions.map.get(&name) {
            visitor.push(body, shape);
        }
    }

    visitor.handlers
}

/// A handler target that needs the project layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandlerTarget {
    /// `Handlers.onValue`: the first name is a local `require`.
    Path {
        /// The dotted name, such as `Handlers.onValue`.
        path: Vec<String>,
        /// The one-based callback parameter that is the player; `None` means no player.
        player: Option<usize>,
    },
    /// `require(script.Handlers).onValue`: the call start identifies the inline
    /// `require`, and `field` is the function on the module.
    Required {
        /// The start offset of the inline `require`.
        call: usize,
        /// The function on the required module.
        field: String,
        /// The one-based callback parameter that is the player; `None` means no player.
        player: Option<usize>,
    },
}

impl HandlerTarget {
    /// The one-based callback parameter that is the player; `None` means no player.
    #[must_use]
    pub fn player(&self) -> Option<usize> {
        match self {
            Self::Path { player, .. } | Self::Required { player, .. } => *player,
        }
    }
}

impl std::fmt::Display for HandlerTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Path { path, .. } => write!(formatter, "{}", path.join(".")),
            Self::Required { field, .. } => write!(formatter, "require(...).{field}"),
        }
    }
}

/// Dotted and inline-`require` handler targets, which a single file cannot resolve.
#[must_use]
pub fn handler_paths(ast: &Ast) -> Vec<HandlerTarget> {
    handler_paths_with(ast, &CallModel::EMPTY)
}

/// Handler targets, including callbacks registered through the project's model.
#[must_use]
pub fn handler_paths_with(ast: &Ast, model: &CallModel) -> Vec<HandlerTarget> {
    let mut visitor = Collect::new(model);
    visitor.visit_ast(ast);
    visitor.paths
}

/// The project-resolvable target of one handler expression, if it has a name.
///
/// An anonymous function returns `None`: its body is already in the caller's file.
#[must_use]
pub fn named_target(expression: &Expression) -> Option<HandlerTarget> {
    let shape = HandlerShape::default();
    match target(expression)? {
        Target::Body(_) => None,
        Target::Name(name) => Some(HandlerTarget::Path {
            path: vec![name],
            player: shape.player,
        }),
        Target::Path(path) => Some(HandlerTarget::Path {
            path,
            player: shape.player,
        }),
        Target::Required { call, field } => Some(HandlerTarget::Required {
            call,
            field,
            player: shape.player,
        }),
    }
}

struct Collect<'a> {
    handlers: Vec<Handler>,
    named: Vec<(String, HandlerShape)>,
    paths: Vec<HandlerTarget>,
    model: &'a CallModel,
}

impl<'a> Collect<'a> {
    fn new(model: &'a CallModel) -> Self {
        Self {
            handlers: Vec::new(),
            named: Vec::new(),
            paths: Vec::new(),
            model,
        }
    }

    fn push(&mut self, body: &FunctionBody, shape: HandlerShape) {
        let names: Vec<String> = body
            .parameters()
            .iter()
            .filter_map(|parameter| match parameter {
                Parameter::Name(token) => Some(token.token().to_string()),
                Parameter::Ellipsis(_) => Some(VARARG.to_owned()),
                _ => None,
            })
            .collect();
        let (params, player) = shape.split_params(&names);
        self.handlers.push(Handler {
            params,
            body: body.clone(),
            player,
        });
    }

    fn found(&mut self, target: Target<'_>, shape: HandlerShape) {
        match target {
            Target::Body(body) => self.push(body, shape),
            Target::Name(name) => self.named.push((name, shape)),
            Target::Path(path) => self.paths.push(HandlerTarget::Path {
                path,
                player: shape.player,
            }),
            Target::Required { call, field } => self.paths.push(HandlerTarget::Required {
                call,
                field,
                player: shape.player,
            }),
        }
    }
}

impl Visitor for Collect<'_> {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if let Some(target) = call_handler(call) {
            self.found(target, HandlerShape::default());
            return;
        }
        let Some(shape) = self.model.handler_shape(&call_name(call)) else {
            return;
        };
        let arguments = call_arguments(call);
        let index = shape
            .callback
            .map_or(arguments.len().saturating_sub(1), |index| index - 1);
        if let Some(argument) = arguments.get(index)
            && let Some(target) = target(argument)
        {
            self.found(target, shape);
        }
    }

    fn visit_assignment(&mut self, assignment: &plut_syntax::full_moon::ast::Assignment) {
        if !assignment.variables().iter().any(is_server_invoke) {
            return;
        }
        if let Some(target) = assignment.expressions().iter().find_map(target) {
            self.found(target, HandlerShape::default());
        }
    }

    fn visit_function_declaration(&mut self, node: &FunctionDeclaration) {
        // Knit exposes `function MyService.Client:Method(player, ...)` directly as a
        // RemoteFunction on the server. Require the `.Client:` segment AND a player-named
        // first parameter so ordinary table methods stay quiet.
        let names: Vec<String> = node
            .name()
            .names()
            .iter()
            .map(|token| token.token().to_string())
            .collect();
        let is_knit_client = node.name().method_name().is_some()
            && names.last().is_some_and(|segment| segment == "Client");
        if !is_knit_client {
            return;
        }
        let first_param = node
            .body()
            .parameters()
            .iter()
            .find_map(|param| match param {
                Parameter::Name(token) => Some(token.token().to_string()),
                _ => None,
            });
        let looks_like_player = first_param.as_deref().is_some_and(|name| {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "player" | "plr" | "sender" | "client" | "who"
            )
        });
        if looks_like_player {
            self.push(node.body(), HandlerShape::default());
        }
    }
}

#[derive(Default)]
struct Definitions {
    map: BTreeMap<String, FunctionBody>,
}

impl Visitor for Definitions {
    fn visit_function_declaration(&mut self, node: &FunctionDeclaration) {
        let Some(name) = node.name().names().iter().last() else {
            return;
        };

        self.map
            .insert(name.token().to_string(), node.body().clone());
    }

    fn visit_local_function(&mut self, node: &LocalFunction) {
        self.map
            .insert(node.name().token().to_string(), node.body().clone());
    }

    fn visit_local_assignment(&mut self, node: &LocalAssignment) {
        let Some(name) = node.names().iter().next() else {
            return;
        };
        let Some(Expression::Function(function)) = node.expressions().iter().next() else {
            return;
        };

        self.map
            .insert(name.token().to_string(), function.body().clone());
    }
}

#[cfg(test)]
mod tests;
