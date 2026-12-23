//! `plut trace`: explain what the taint engine sees in a project.
//!
//! The normal scan reports findings. This command reports the inputs to a finding: the
//! handlers, the taint on each call argument, and the sanitizers that are (or are not)
//! present. It is the tool for answering "why is this quiet?" without guessing.

mod render;

use std::path::{Path, PathBuf};

use clap::Args as ClapArgs;
use plut_report::style::Theme;

/// Arguments for `plut trace`.
#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Files or directories to trace. Defaults to the current directory.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Print a trust-boundary coverage summary instead of the handler trace.
    #[arg(long)]
    pub stats: bool,

    /// Print the effective [taint] model and exit.
    #[arg(long)]
    pub models: bool,

    /// Use this configuration file instead of `plut.toml`.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Never run `rojo sourcemap`; use only what is on disk.
    #[arg(long)]
    pub no_generate: bool,
}

/// Print the taint engine's view of every handler in the project.
pub(crate) fn run(args: &Args) -> Result<(), plut_core::Error> {
    let paths = if args.paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        args.paths.clone()
    };

    for path in paths {
        let text = render::project(
            &path,
            args.config.as_deref(),
            args.models,
            args.stats,
            args.no_generate,
            crate::color::theme(),
        )?;
        if !text.is_empty() {
            crate::color::text(format_args!("{text}"));
        }
    }
    Ok(())
}

/// Render the trace for one project as plain text, for another command or an agent.
pub(crate) fn render_path(path: &Path, theme: Theme) -> Result<String, plut_core::Error> {
    render::project(path, None, false, false, false, theme)
}
