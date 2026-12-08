//! `plut rules`: work with custom rules without scanning the project.
//!
//! The three subcommands cover the authoring loop: scaffold (`new`), validate (`check`)
//! and run against fixtures (`test`). They share the runtime and protocol the scan uses.

mod check;
mod new;
mod paths;
mod test;

use std::process::ExitCode;

use clap::{Args as ClapArgs, Subcommand};

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate every custom rule without analyzing the project.
    Check(check::Args),
    /// Scaffold a custom rule and its fixture directory.
    New(new::Args),
    /// Run custom rules against their fixtures.
    Test(test::Args),
}

pub(crate) fn run(args: &Args) -> ExitCode {
    match &args.command {
        Command::Check(args) => check::run(args),
        Command::New(args) => new::run(args),
        Command::Test(args) => test::run(args),
    }
}
