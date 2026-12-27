//! The small `[trace]`, `[semantics]` and `[rule]` tables of `plut.toml`.

use serde::Deserialize;

/// `[trace]` options for the coverage summary.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TraceConfig {
    /// Extra calls that count as authoritative sinks. An entry matches the call path
    /// (`Asked.route`) or the method name (`route`).
    pub sinks: Vec<String>,
}

/// `[semantics.luneblox]` and `[semantics.lute]` overrides.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SemanticsConfig {
    /// Overrides for the LuneBlox runtime.
    pub luneblox: RuntimeSemantics,
    /// Overrides for the Lute runtime.
    pub lute: RuntimeSemantics,
}

/// Extra source, sink and sanitizer paths for one runtime. Entries are added to the
/// built-in tables; they do not replace them.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RuntimeSemantics {
    /// Variables that carry external input, such as `process.args`.
    pub sources: Vec<String>,
    /// Calls that return external input.
    pub source_calls: Vec<String>,
    /// Calls that execute a program.
    pub command_sinks: Vec<String>,
    /// Calls whose first argument is a filesystem path.
    pub path_sinks: Vec<String>,
    /// Calls whose first argument is a network URL.
    pub url_sinks: Vec<String>,
    /// Calls that write to the console.
    pub log_sinks: Vec<String>,
    /// Calls whose result is safe even when an argument is tainted.
    pub sanitizers: Vec<String>,
}

/// Options for the rules that need a list rather than a switch.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RuleOptions {
    /// Options for the vehicle-remote rule.
    #[serde(rename = "GB117", alias = "gb117")]
    pub gb117: Gb117Options,
    /// Options for external numeric `require(assetId)` checks.
    #[serde(rename = "GB205", alias = "gb205")]
    pub gb205: Gb205Options,
}

/// `[rule.GB205]`: allowlisted asset IDs that may be passed to `require(id)`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Gb205Options {
    /// Numeric asset IDs the project explicitly trusts.
    pub allowed_asset_ids: Vec<u64>,
}

/// `[rule.GB117]`: the vehicle remotes and the checks that guard them.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Gb117Options {
    /// Remote names that belong to a vehicle chassis.
    pub remotes: Vec<String>,
    /// Substrings that prove an ownership check in the handler body.
    pub sanitizers: Vec<String>,
}

impl Default for Gb117Options {
    fn default() -> Self {
        Self {
            remotes: ["SmeersLightsHandler", "Horn", "Smoke_FE"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            sanitizers: ["owner", "vehicletokens", "isdescendantof"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        }
    }
}

/// Custom rules written in Luau, executed by a `LuneBlox` runtime.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CustomConfig {
    /// Directory of `*.luau` rule files, relative to the project root.
    pub dir: String,
    /// Extra rule directories, relative to the project root, such as a vendored pack.
    pub include: Vec<String>,
    /// The Luau runtime binary used to execute the rules.
    pub runtime: String,
    /// Seconds a custom-rule run may take before it is stopped.
    pub timeout: u64,
}

impl Default for CustomConfig {
    fn default() -> Self {
        Self {
            dir: ".plut/rules".to_owned(),
            include: Vec::new(),
            runtime: "luneblox".to_owned(),
            timeout: 60,
        }
    }
}
