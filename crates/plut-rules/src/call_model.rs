//! Compile `[taint]` selectors into the engine's call model.

use plut_core::{Project, TaintConfig};
use plut_taint::CallModel;

/// Build the engine call model from the project's detected frameworks and `[taint]` config.
///
/// Explicit `[taint]` selectors come first so user overrides always take precedence over
/// framework defaults.
#[must_use]
pub fn from_project(project: &Project, config: &TaintConfig) -> CallModel {
    let base = from_config(config);
    let frameworks = crate::frameworks::detect(project);
    crate::frameworks::apply_to_call_model(base, &frameworks)
}

/// Build the engine call model from the validated configuration.
///
/// An unparsed selector is skipped here: `Config::load` already rejected it when the
/// project was read, and programmatic callers that construct a broken config get the
/// built-in behavior rather than a panic.
#[must_use]
pub fn from_config(config: &TaintConfig) -> CallModel {
    let mut model = CallModel::empty();

    for handler in config.handler_specs().unwrap_or_default() {
        model = model.with_handler_shape(
            handler.path,
            plut_taint::HandlerShape {
                callback: handler.callback,
                player: handler.player,
            },
        );
    }
    for selector in config.source_selectors().unwrap_or_default() {
        model = model.with_source(selector.path());
    }
    for selector in config.propagator_selectors().unwrap_or_default() {
        model = match selector {
            plut_core::Selector::Argument(path, index) => {
                model.with_argument_propagator(path, index)
            }
            plut_core::Selector::Receiver(path) => model.with_receiver_propagator(path),
            plut_core::Selector::Any(path) | plut_core::Selector::Return(path) => {
                model.with_result_propagator(path)
            }
        };
    }
    for selector in config.sanitizer_selectors().unwrap_or_default() {
        model = model.with_sanitizer(selector.path());
    }

    model
}
