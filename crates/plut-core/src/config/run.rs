//! `[run]` configuration: which files are analyzed and which built-in excludes apply.

use serde::{Deserialize, Deserializer};

/// Globs that are never analyzed unless the project turns the defaults off.
pub const DEFAULT_EXCLUDES: &[&str] = &[
    // Third-party code installed by a package manager. A finding in a dependency is
    // not the project's to fix.
    "**/roblox_packages/**",
    "**/roblox_server_packages/**",
    "**/Packages/**",
    "**/node_modules/**",
    "**/vendor/**",
    // Test code is not shipped with the game. Environment tricks and test vectors live
    // here by design, and flagging them is noise on real projects.
    "**/test/**",
    "**/tests/**",
    "**/spec/**",
    "**/*.spec.luau",
    "**/*.test.luau",
    // Benchmarks and examples are not shipped either.
    "**/benchmark/**",
    "**/benchmarks/**",
    "**/example/**",
    "**/examples/**",
    // Typedefs for the editor, not code that runs.
    "**/*.d.luau",
];

/// What to analyze.
#[derive(Debug, Clone)]
pub struct RunConfig {
    /// Glob patterns, relative to the project root, that are never analyzed. The
    /// configured patterns are appended to [`DEFAULT_EXCLUDES`] unless
    /// `exclude_defaults` is false.
    pub exclude: Vec<String>,
    /// Whether the built-in excludes still apply. `true` by default; set it to `false`
    /// to analyze tests, packages and examples as ordinary source.
    pub exclude_defaults: bool,
    /// Whether the per-file analysis is cached under `.plut/cache`. `true` by default;
    /// `--no-cache` turns it off for one run.
    pub cache: bool,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            exclude: DEFAULT_EXCLUDES
                .iter()
                .map(|pattern| (*pattern).to_owned())
                .collect(),
            exclude_defaults: true,
            cache: true,
        }
    }
}

/// The raw `[run]` table, before the defaults are merged in.
#[derive(Deserialize)]
#[serde(default)]
struct RawRunConfig {
    exclude: Vec<String>,
    exclude_defaults: bool,
    cache: bool,
}

impl Default for RawRunConfig {
    fn default() -> Self {
        Self {
            exclude: Vec::new(),
            exclude_defaults: true,
            cache: true,
        }
    }
}

impl<'de> Deserialize<'de> for RunConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawRunConfig::deserialize(deserializer)?;
        let mut exclude = if raw.exclude_defaults {
            RunConfig::default().exclude
        } else {
            Vec::new()
        };
        exclude.extend(raw.exclude);
        Ok(Self {
            exclude,
            exclude_defaults: raw.exclude_defaults,
            cache: raw.cache,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::RunConfig;

    #[derive(Deserialize)]
    struct Wrapper {
        run: RunConfig,
    }

    fn parse(source: &str) -> RunConfig {
        toml::from_str::<Wrapper>(source).expect("run config").run
    }

    #[test]
    fn configured_excludes_extend_the_defaults() {
        let config = parse("[run]\nexclude = [\"**/third_party/**\"]\n");
        assert!(
            config
                .exclude
                .iter()
                .any(|pattern| pattern == "**/third_party/**")
        );
        assert!(
            config
                .exclude
                .iter()
                .any(|pattern| pattern == "**/tests/**")
        );
        assert!(config.exclude_defaults);
    }

    #[test]
    fn an_empty_exclude_still_keeps_the_defaults() {
        let config = parse("[run]\nexclude = []\n");
        assert!(
            config
                .exclude
                .iter()
                .any(|pattern| pattern == "**/tests/**")
        );
    }

    #[test]
    fn exclude_defaults_can_be_disabled() {
        let config = parse("[run]\nexclude_defaults = false\nexclude = [\"custom/**\"]\n");
        assert_eq!(config.exclude, ["custom/**".to_owned()]);
        assert!(!config.exclude_defaults);
    }
}
