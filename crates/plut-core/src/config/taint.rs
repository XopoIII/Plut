//! `[taint]`: project-specific handlers, sources, propagators, sinks and sanitizers.
//!
//! A selector names a call path and, optionally, one argument or the return value:
//!
//! - `Name` matches any tainted argument of the call;
//! - `Name:param:N` matches argument `N`, counting from one;
//! - `Name:return` matches the call's result, for a sanitizer or source;
//! - `Name:receiver` matches the method receiver, for a propagator.
//!
//! A path matches the full dotted path (`Services.handle`), the method (`handle`) or
//! the path alone (`Services`), case-insensitively, like `[trace] sinks`.

use serde::Deserialize;

/// One parsed `[taint] handlers` entry.
///
/// The default form `MyNet.Register` treats the last argument as the callback and the
/// callback's first parameter as the player. The optional suffix selectors adjust the
/// callback position and the player parameter:
///
/// - `MyNet.Register:callback:1` picks argument 1 as the callback;
/// - `MyNet.Register:player:0` means the callback has no player parameter, so every
///   parameter is client-controlled;
/// - `MyNet.Register:player:2` means the player is the callback's second parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandlerSpec {
    /// Dotted call path, such as `MyNet.Register`.
    pub path: String,
    /// The one-based argument that holds the callback; `None` means the last argument.
    pub callback: Option<usize>,
    /// The one-based callback parameter that is the player; `None` means no player.
    pub player: Option<usize>,
}

impl HandlerSpec {
    /// Parse `Name`, `Name:callback:N` and/or `Name:player:N`. `None` means invalid.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }

        let mut parts = text.split(':');
        let path = parts.next()?;
        let valid = !path.is_empty()
            && path.split('.').all(|part| {
                !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            });
        if !valid {
            return None;
        }

        let mut callback = None;
        let mut player = None;
        let mut player_set = false;
        while let Some(key) = parts.next() {
            let value = parts.next()?;
            let index: usize = value.parse().ok()?;
            match key {
                "callback" => {
                    if callback.is_some() || index == 0 {
                        return None;
                    }
                    callback = Some(index);
                }
                "player" => {
                    if player_set {
                        return None;
                    }
                    player_set = true;
                    player = (index > 0).then_some(index);
                }
                _ => return None,
            }
        }

        Some(Self {
            path: path.to_owned(),
            callback,
            player: if player_set { player } else { Some(1) },
        })
    }
}

/// One parsed `[taint]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// Any tainted argument of the call.
    Any(String),
    /// Only argument `N`, counting from one.
    Argument(String, usize),
    /// The call's return value.
    Return(String),
    /// The method receiver of the call.
    Receiver(String),
}

impl Selector {
    /// Parse `Name`, `Name:param:N` or `Name:return`. `None` means the entry is invalid.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }

        if let Some(name) = text.strip_suffix(":return") {
            return (!name.is_empty() && !name.contains(':'))
                .then(|| Self::Return(name.to_owned()));
        }

        if let Some(name) = text.strip_suffix(":receiver") {
            return (!name.is_empty() && !name.contains(':'))
                .then(|| Self::Receiver(name.to_owned()));
        }

        if let Some((name, index)) = text.rsplit_once(":param:") {
            let index: usize = index.parse().ok()?;
            return (index > 0 && !name.is_empty() && !name.contains(':'))
                .then(|| Self::Argument(name.to_owned(), index));
        }

        (!text.contains(':')).then(|| Self::Any(text.to_owned()))
    }

    /// The call path this selector names.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Any(path)
            | Self::Argument(path, _)
            | Self::Return(path)
            | Self::Receiver(path) => path,
        }
    }

    /// The argument index, zero-based, when the selector names one.
    #[must_use]
    pub fn argument(&self) -> Option<usize> {
        match self {
            Self::Argument(_, index) => Some(index - 1),
            Self::Any(_) | Self::Return(_) | Self::Receiver(_) => None,
        }
    }

    /// Whether the selector applies to this call path.
    #[must_use]
    pub fn matches(&self, path: &[String]) -> bool {
        matches_path(&self.path().to_ascii_lowercase(), path)
    }
}

/// The shared path matching: full path, first segment, or last segment.
fn matches_path(selector: &str, path: &[String]) -> bool {
    if selector.is_empty() {
        return false;
    }
    let parts: Vec<String> = path.iter().map(|part| part.to_ascii_lowercase()).collect();
    selector == parts.join(".")
        || parts.first().is_some_and(|first| first == selector)
        || parts.last().is_some_and(|last| last == selector)
}

/// `[taint]` from `plut.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TaintConfig {
    /// Calls that register a remote handler: by default the last argument is the
    /// callback, its first parameter is the player, and every later parameter is
    /// client-controlled. Add `:callback:N` or `:player:N` to a dotted path to describe
    /// another shape.
    pub handlers: Vec<String>,
    /// Calls whose result is client-controlled.
    pub sources: Vec<String>,
    /// Calls that pass taint through: result, argument or method receiver.
    pub propagators: Vec<String>,
    /// Calls whose tainted arguments `GB120` reports.
    pub sinks: Vec<String>,
    /// Calls whose result is safe even when an argument is tainted.
    pub sanitizers: Vec<String>,
}

impl TaintConfig {
    /// Whether nothing is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
            && self.sources.is_empty()
            && self.propagators.is_empty()
            && self.sinks.is_empty()
            && self.sanitizers.is_empty()
    }

    /// The configured handlers, validated and parsed.
    pub fn handler_specs(&self) -> Result<Vec<HandlerSpec>, String> {
        self.handlers
            .iter()
            .map(|entry| {
                HandlerSpec::parse(entry).ok_or_else(|| {
                    format!(
                        "[taint] handlers: '{}' is not a dotted Name such as MyNet.On, \
                         with optional :callback:N or :player:N",
                        entry.trim()
                    )
                })
            })
            .collect()
    }

    /// The configured sources, parsed. Only `Name` and `Name:return` are accepted.
    pub fn source_selectors(&self) -> Result<Vec<Selector>, String> {
        parse_all("sources", &self.sources, |selector| {
            matches!(selector, Selector::Any(_) | Selector::Return(_))
        })
    }

    /// The configured propagators, parsed.
    pub fn propagator_selectors(&self) -> Result<Vec<Selector>, String> {
        parse_all("propagators", &self.propagators, |_| true)
    }

    /// The configured sinks, parsed.
    pub fn sink_selectors(&self) -> Result<Vec<Selector>, String> {
        parse_all("sinks", &self.sinks, |selector| {
            !matches!(selector, Selector::Receiver(_))
        })
    }

    /// The configured sanitizers, parsed.
    pub fn sanitizer_selectors(&self) -> Result<Vec<Selector>, String> {
        parse_all("sanitizers", &self.sanitizers, |selector| {
            !matches!(selector, Selector::Receiver(_))
        })
    }

    /// Check every entry, so an invalid selector fails at load, not silently.
    pub fn validate(&self) -> Result<(), String> {
        self.handler_specs()?;
        self.source_selectors()?;
        self.propagator_selectors()?;
        self.sink_selectors()?;
        self.sanitizer_selectors()?;
        Ok(())
    }
}

fn parse_all(
    key: &str,
    entries: &[String],
    allowed: impl Fn(&Selector) -> bool,
) -> Result<Vec<Selector>, String> {
    entries
        .iter()
        .map(|entry| {
            let selector = Selector::parse(entry).ok_or_else(|| {
                format!(
                    "[taint] {key}: '{entry}' is not Name, Name:param:N, Name:return or Name:receiver"
                )
            })?;
            if allowed(&selector) {
                Ok(selector)
            } else {
                Err(format!(
                    "[taint] {key}: '{entry}' is not accepted for this key"
                ))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{HandlerSpec, Selector, TaintConfig};

    #[test]
    fn a_handler_spec_defaults_to_the_last_argument_and_the_first_parameter() {
        assert_eq!(
            HandlerSpec::parse("MyNet.Register"),
            Some(HandlerSpec {
                path: "MyNet.Register".to_owned(),
                callback: None,
                player: Some(1),
            })
        );
    }

    #[test]
    fn a_handler_spec_reads_the_callback_and_player_positions() {
        assert_eq!(
            HandlerSpec::parse("Net.Register:callback:1:player:0"),
            Some(HandlerSpec {
                path: "Net.Register".to_owned(),
                callback: Some(1),
                player: None,
            })
        );
        assert_eq!(
            HandlerSpec::parse("Net.Register:player:2"),
            Some(HandlerSpec {
                path: "Net.Register".to_owned(),
                callback: None,
                player: Some(2),
            })
        );
    }

    #[test]
    fn a_handler_spec_rejects_malformed_suffixes() {
        for entry in [
            "",
            "My Net",
            "Net.Register:callback:0",
            "Net.Register:callback:x",
            "Net.Register:player:",
            "Net.Register:player:1:player:2",
            "Net.Register:other:1",
            "Net.Register:callback:1:",
        ] {
            assert_eq!(HandlerSpec::parse(entry), None, "{entry:?}");
        }
    }

    #[test]
    fn handlers_reject_an_unknown_suffix() {
        let config = TaintConfig {
            handlers: vec!["Net.Register:bad:1".to_owned()],
            ..TaintConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_plain_name_is_any_argument() {
        assert_eq!(
            Selector::parse("Services.handle"),
            Some(Selector::Any("Services.handle".to_owned()))
        );
    }

    #[test]
    fn an_argument_is_one_based() {
        let selector = Selector::parse("Services.handle:param:2").expect("valid");
        assert_eq!(selector.argument(), Some(1));
    }

    #[test]
    fn a_return_is_its_own_shape() {
        assert_eq!(
            Selector::parse("isValid:return"),
            Some(Selector::Return("isValid".to_owned()))
        );
    }

    #[test]
    fn an_empty_or_malformed_entry_is_rejected() {
        assert_eq!(Selector::parse(""), None);
        assert_eq!(Selector::parse(":param:1"), None);
        assert_eq!(Selector::parse("Name:param:0"), None);
        assert_eq!(Selector::parse("Name:param:x"), None);
        assert_eq!(Selector::parse("Name:other"), None);
    }

    #[test]
    fn a_receiver_is_its_own_shape() {
        assert_eq!(
            Selector::parse("set:receiver"),
            Some(Selector::Receiver("set".to_owned()))
        );
    }

    #[test]
    fn the_config_validates_every_entry() {
        let config = TaintConfig {
            sinks: vec!["Services.handle".to_owned()],
            sanitizers: vec!["isValid".to_owned()],
            ..TaintConfig::default()
        };
        assert!(config.validate().is_ok());

        let config = TaintConfig {
            sinks: vec!["not a selector:".to_owned()],
            sanitizers: Vec::new(),
            ..TaintConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn sources_reject_argument_and_receiver_and_handlers_reject_bad_paths() {
        let sources = TaintConfig {
            sources: vec!["read:param:1".to_owned()],
            ..TaintConfig::default()
        };
        assert!(sources.validate().is_err());

        let propagator = TaintConfig {
            propagators: vec!["set:receiver".to_owned()],
            ..TaintConfig::default()
        };
        assert!(propagator.validate().is_ok());

        let handler = TaintConfig {
            handlers: vec!["My Net".to_owned()],
            ..TaintConfig::default()
        };
        assert!(handler.validate().is_err());

        let handler = TaintConfig {
            handlers: vec!["MyNet.On".to_owned()],
            ..TaintConfig::default()
        };
        assert!(handler.validate().is_ok());
    }

    #[test]
    fn a_path_matches_by_full_path_or_last_segment() {
        let path = vec!["Services".to_owned(), "handle".to_owned()];
        assert!(Selector::Any("services.handle".to_owned()).matches(&path));
        assert!(Selector::Any("handle".to_owned()).matches(&path));
        assert!(Selector::Any("Services".to_owned()).matches(&path));
        assert!(!Selector::Any("other".to_owned()).matches(&path));
    }
}
