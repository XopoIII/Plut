//! Command-line value enums, shared by the root command and the subcommands.

use clap::{Args, ValueEnum};
use plut_core::Severity;

/// Fix mode: show edits, apply them, or allow migrations.
#[derive(Debug, Args)]
pub(crate) struct FixArgs {
    /// Show the machine-readable edits attached to findings, without writing them.
    #[arg(long)]
    pub fix: bool,

    /// Apply the safe edits. Requires --fix.
    #[arg(long, requires = "fix")]
    pub fix_write: bool,

    /// Allow migration edits (such as wait -> task.wait) on write. Requires --fix-write.
    #[arg(long, requires = "fix_write")]
    pub allow_migration: bool,
}

/// Switches that only affect what is printed.
#[derive(Debug, Args)]
pub(crate) struct OutputArgs {
    /// Print each file's run context and exit.
    #[arg(long)]
    pub print_context: bool,

    /// Print findings removed by a suppression comment.
    #[arg(long)]
    pub show_suppressed: bool,

    /// Print where the project model came from.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ModelLevel {
    Auto,
    Rojo,
    Plain,
}

impl From<ModelLevel> for plut_core::Model {
    fn from(level: ModelLevel) -> Self {
        match level {
            ModelLevel::Auto => Self::Auto,
            ModelLevel::Rojo => Self::Rojo,
            ModelLevel::Plain => Self::Plain,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ContextsLevel {
    Suffixes,
    Paths,
}

impl From<ContextsLevel> for plut_core::Contexts {
    fn from(level: ContextsLevel) -> Self {
        match level {
            ContextsLevel::Suffixes => Self::Suffixes,
            ContextsLevel::Paths => Self::Paths,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TargetLevel {
    Roblox,
    Lute,
    Luneblox,
    Bare,
}

impl From<TargetLevel> for plut_core::Target {
    fn from(level: TargetLevel) -> Self {
        match level {
            TargetLevel::Roblox => Self::Roblox,
            TargetLevel::Lute => Self::Lute,
            TargetLevel::Luneblox => Self::Luneblox,
            TargetLevel::Bare => Self::Bare,
        }
    }
}

impl From<ConfidenceLevel> for plut_core::Confidence {
    fn from(level: ConfidenceLevel) -> Self {
        match level {
            ConfidenceLevel::Low => Self::Low,
            ConfidenceLevel::Medium => Self::Medium,
            ConfidenceLevel::High => Self::High,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Human,
    Json,
    Sarif,
    Markdown,
    Badge,
    Prompt,
    Gitlab,
    Codeclimate,
    Junit,
    Sonarqube,
    Html,
}

impl From<OutputFormat> for plut_report::Format {
    fn from(format: OutputFormat) -> Self {
        match format {
            OutputFormat::Human => Self::Human,
            OutputFormat::Json => Self::Json,
            OutputFormat::Sarif => Self::Sarif,
            OutputFormat::Markdown => Self::Markdown,
            OutputFormat::Badge => Self::Badge,
            OutputFormat::Prompt => Self::Prompt,
            OutputFormat::Gitlab => Self::GitLab,
            OutputFormat::Codeclimate => Self::CodeClimate,
            OutputFormat::Junit => Self::Junit,
            OutputFormat::Sonarqube => Self::SonarQube,
            OutputFormat::Html => Self::Html,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Level {
    Info,
    Warning,
    Error,
}

impl From<Level> for Severity {
    fn from(level: Level) -> Self {
        match level {
            Level::Info => Self::Info,
            Level::Warning => Self::Warning,
            Level::Error => Self::Error,
        }
    }
}
