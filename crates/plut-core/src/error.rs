//! The error type shared by every crate.

use std::path::PathBuf;

/// Everything that can go wrong before a rule runs.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No Rojo project or sourcemap was found under the given directory.
    #[error("no Rojo project or sourcemap found under {0}")]
    NoProject(PathBuf),

    /// A path that should exist does not.
    #[error("no such file or directory: {0}")]
    NotFound(PathBuf),

    /// Reading a file failed.
    #[error("failed to read {path}: {source}")]
    Read {
        /// The file that could not be read.
        path: PathBuf,
        /// The underlying I/O error.
        source: std::io::Error,
    },

    /// Writing a file failed.
    #[error("failed to write {path}: {source}")]
    Write {
        /// The file that could not be written.
        path: PathBuf,
        /// The underlying I/O error.
        source: std::io::Error,
    },

    /// A JSON file could not be parsed.
    #[error("failed to parse {path}: {source}")]
    ParseJson {
        /// The file that could not be parsed.
        path: PathBuf,
        /// The parser error.
        source: serde_json::Error,
    },

    /// A TOML file could not be parsed.
    #[error("failed to parse {path}: {source}")]
    ParseToml {
        /// The file that could not be parsed.
        path: PathBuf,
        /// The parser error.
        source: toml::de::Error,
    },

    /// Walking a directory tree failed.
    #[error("failed to walk {path}: {source}")]
    Walk {
        /// The directory that could not be walked.
        path: PathBuf,
        /// The walker error.
        source: ignore::Error,
    },

    /// A configuration value is invalid.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// An exclude glob from the configuration is invalid.
    #[error("invalid exclude glob {pattern}: {source}")]
    Glob {
        /// The glob as written in the configuration.
        pattern: String,
        /// The glob parser error.
        source: globset::Error,
    },

    /// `git` could not be started.
    #[error("could not run git: {0}")]
    Git(std::io::Error),

    /// `git` ran but exited unsuccessfully.
    #[error("git exited with {code}: {stderr}")]
    GitFailed {
        /// The process exit code.
        code: i32,
        /// What git wrote to stderr.
        stderr: String,
    },

    /// `rojo` could not be started.
    #[error("could not run rojo: {0}")]
    Rojo(std::io::Error),

    /// `rojo sourcemap` ran but exited unsuccessfully.
    #[error("rojo sourcemap exited with {code}: {stderr}")]
    RojoFailed {
        /// The process exit code.
        code: i32,
        /// What rojo wrote to stderr.
        stderr: String,
    },
}
