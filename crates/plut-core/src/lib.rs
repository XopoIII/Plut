//! Project model, run context and diagnostics shared by every `Plut` crate.
//!
//! This crate has no knowledge of rules or output formats. It answers one question: what
//! files exist in this project, and where does each of them run?

pub mod config;
pub mod error;
pub mod finding;
mod generated;
pub mod index;
pub mod project;
mod project_file;
pub mod run_context;
pub mod sourcemap;

pub use config::{
    Config, Contexts, Gb117Options, HandlerSpec, Model, RuleOptions, RuntimeSemantics, Selector,
    SemanticsConfig, TaintConfig, Target, TargetMask, TargetsConfig, TraceConfig,
};
pub use error::Error;
pub use finding::{
    Confidence, Finding, FixSafety, Namespace, Severity, Span, TextEdit, TraceStep, TraceStepKind,
    source_hash,
};
pub use generated::is_generated;
pub use project::{Alias, Dependency, FileKind, ModelSource, Project, SourceFile};
pub use run_context::RunContext;
