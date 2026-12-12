//! `plut rules check`: load and validate custom rules without scanning files.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args as ClapArgs, ValueEnum};
use plut_core::Config;
use serde_json::Value;

use crate::color::{outln, report_error, theme};
use crate::custom;
use plut_report::style::Role;

use super::paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Format {
    Human,
    Json,
}

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Rule files or directories. Defaults to `[custom].dir`.
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Configuration file instead of `plut.toml` in the current directory.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    format: Format,
}

pub(crate) fn run(args: &Args) -> ExitCode {
    let root = match std::fs::canonicalize(".") {
        Ok(root) => root,
        Err(error) => {
            report_error(format_args!(
                "could not resolve the current directory: {error}"
            ));
            return ExitCode::from(2);
        }
    };
    let config = match Config::load(args.config.as_deref(), &root) {
        Ok(config) => config,
        Err(error) => {
            report_error(error);
            return ExitCode::from(2);
        }
    };

    let rules = paths::resolve(&root, &config, &args.paths);

    if rules.is_empty() {
        outln!(
            "{}",
            theme().paint(Role::Muted, false, "no custom rules found")
        );
        return ExitCode::SUCCESS;
    }

    let document = match custom::validate(&root, &config, &rules, &[plut_core::Target::Roblox]) {
        Ok(document) => document,
        Err(note) => {
            report_error(note);
            return ExitCode::from(2);
        }
    };

    match args.format {
        Format::Json => print_json(&document),
        Format::Human => print_human(&document),
    }

    if failed(&document) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn failed(document: &Value) -> bool {
    document
        .get("errors")
        .and_then(Value::as_array)
        .is_some_and(|errors| !errors.is_empty())
}

fn print_json(document: &Value) {
    match serde_json::to_string_pretty(document) {
        Ok(text) => println!("{text}"),
        Err(error) => report_error(format_args!("could not serialize the report: {error}")),
    }
}

fn print_human(document: &Value) {
    for rule in document
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let theme = theme();
        let id = string(rule, "id").unwrap_or("?");
        let name = string(rule, "name").unwrap_or("-");
        let severity = string(rule, "severity").unwrap_or("warning");
        let path = string(rule, "path").unwrap_or("-");
        outln!(
            "{}  {}  [{}]  {}",
            theme.paint(Role::Accent, true, id),
            theme.paint(Role::Strong, true, name),
            theme.paint(crate::color::severity_role(severity), false, severity),
            theme.paint(Role::Muted, false, path)
        );

        let requires = list(rule, "requires");
        if !requires.is_empty() {
            outln!(
                "  {} {}",
                theme.paint(Role::Muted, false, "requires:"),
                requires.join(", ")
            );
        }
    }

    if let Some(capabilities) = document.get("capabilities") {
        let theme = theme();
        outln!(
            "{} ast={} taint={} astVersion={}",
            theme.paint(Role::Muted, false, "capabilities:"),
            capabilities
                .get("ast")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            capabilities
                .get("taint")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            capabilities
                .get("astVersion")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
    }

    for error in document
        .get("errors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let path = string(error, "path").unwrap_or("-");
        let message = string(error, "message").unwrap_or("unknown error");
        report_error(format_args!("custom rule: {path}: {message}"));
    }

    for skipped in document
        .get("skipped")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let theme = theme();
        let rule = string(skipped, "rule").unwrap_or("?");
        let reason = string(skipped, "reason").unwrap_or("unknown");
        outln!(
            "{} {}",
            theme.paint(Role::Accent, true, rule),
            theme.paint(Role::Warn, false, &format!("skipped ({reason})"))
        );
    }
}

fn string<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn list(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}
