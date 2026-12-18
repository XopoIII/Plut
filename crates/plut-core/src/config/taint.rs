//! `[taint]`: project-specific sinks and sanitizers.
//!
//! A selector names a call path and, optionally, one argument or the return value:
//!
//! - `Name` matches any tainted argument of the call;
//! - `Name:param:N` matches argument `N`, counting from one;
//! - `Name:return` matches the call's result, for a sanitizer.
//!
//! A path matches the full dotted path (`Services.handle`), the method (`handle`) or
//! the path alone (`Services`), case-insensitively, like `[trace] sinks`.

use serde::Deserialize;

/// One parsed `[taint]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// Any tainted argument of the call.
    Any(String),
    /// Only argument `N`, counting from one.
    Argument(String, usize),
    /// The call's return value.
    Return(String),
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
            Self::Any(path) | Self::Argument(path, _) | Self::Return(path) => path,
        }
    }

    /// The argument index, zero-based, when the selector names one.
    #[must_use]
    pub fn argument(&self) -> Option<usize> {
        match self {
            Self::Argument(_, index) => Some(index - 1),
            Self::Any(_) | Self::Return(_) => None,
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
    /// Calls whose tainted arguments `GB120` reports.
    pub sinks: Vec<String>,
    /// Calls whose result is safe even when an argument is tainted.
    pub sanitizers: Vec<String>,
}

impl TaintConfig {
    /// Whether nothing is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty() && self.sanitizers.is_empty()
    }

    /// The configured sinks, parsed.
    pub fn sink_selectors(&self) -> Result<Vec<Selector>, String> {
        parse_all("sinks", &self.sinks)
    }

    /// The configured sanitizers, parsed.
    pub fn sanitizer_selectors(&self) -> Result<Vec<Selector>, String> {
        parse_all("sanitizers", &self.sanitizers)
    }

    /// Check every entry, so an invalid selector fails at load, not silently.
    pub fn validate(&self) -> Result<(), String> {
        self.sink_selectors()?;
        self.sanitizer_selectors()?;
        Ok(())
    }
}

fn parse_all(key: &str, entries: &[String]) -> Result<Vec<Selector>, String> {
    entries
        .iter()
        .map(|entry| {
            Selector::parse(entry).ok_or_else(|| {
                format!("[taint] {key}: '{entry}' is not Name, Name:param:N or Name:return")
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Selector, TaintConfig};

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
    fn the_config_validates_every_entry() {
        let config = TaintConfig {
            sinks: vec!["Services.handle".to_owned()],
            sanitizers: vec!["isValid".to_owned()],
        };
        assert!(config.validate().is_ok());

        let config = TaintConfig {
            sinks: vec!["not a selector:".to_owned()],
            sanitizers: Vec::new(),
        };
        assert!(config.validate().is_err());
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
