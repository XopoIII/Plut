//! `plut rules new`: scaffold a rule from a template, plus an optional fixture.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args as ClapArgs, ValueEnum};
use plut_core::Config;
use plut_report::style::Role;

use crate::color::{outln, report_error, theme};

const TOKEN: &str = include_str!("../../assets/templates/rule_token.luau");
const AST: &str = include_str!("../../assets/templates/rule_ast.luau");
const TAINT: &str = include_str!("../../assets/templates/rule_taint.luau");

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Template {
    Token,
    Ast,
    Taint,
}

impl Template {
    fn source(self) -> &'static str {
        match self {
            Self::Token => TOKEN,
            Self::Ast => AST,
            Self::Taint => TAINT,
        }
    }
}

#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Rule id, such as `C001`. Must start with a letter and must not reuse a `GB` number.
    #[arg(value_name = "ID")]
    id: String,

    /// File name and rule name, in kebab-case. Defaults to the lowercased id.
    #[arg(long, value_name = "NAME")]
    name: Option<String>,

    /// Template the new rule starts from.
    #[arg(long, value_enum, default_value_t = Template::Token)]
    template: Template,

    /// Directory for the rule. Defaults to `[custom].dir`.
    #[arg(long, value_name = "DIR")]
    dir: Option<PathBuf>,

    /// Also create a fixture directory for `plut rules test`.
    #[arg(long)]
    fixture: bool,

    /// Configuration file instead of `plut.toml` in the current directory.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
}

pub(crate) fn run(args: &Args) -> ExitCode {
    if !valid_id(&args.id) {
        report_error(format_args!(
            "'{}' is not a valid rule id; use letters, digits and underscores, starting with a letter",
            args.id
        ));
        return ExitCode::from(3);
    }
    if is_builtin(&args.id) {
        report_error(format_args!(
            "'{}' is a built-in GB number; pick a project id such as C001",
            args.id
        ));
        return ExitCode::from(3);
    }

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

    let slug = slug(args.name.as_deref().unwrap_or(&args.id));
    let directory = args
        .dir
        .clone()
        .unwrap_or_else(|| root.join(&config.custom.dir));
    let rule = directory.join(format!("{slug}.luau"));

    if rule.exists() {
        report_error(format_args!("{} already exists", rule.display()));
        return ExitCode::from(2);
    }
    if let Err(error) = std::fs::create_dir_all(&directory) {
        report_error(format_args!(
            "could not create {}: {error}",
            directory.display()
        ));
        return ExitCode::from(2);
    }

    let source = args
        .template
        .source()
        .replace("%ID%", &args.id)
        .replace("%NAME%", &slug);
    if let Err(error) = std::fs::write(&rule, source) {
        report_error(format_args!("could not write {}: {error}", rule.display()));
        return ExitCode::from(2);
    }
    outln!(
        "wrote {}",
        theme().paint(Role::Strong, true, &rule.display().to_string())
    );

    if args.fixture {
        let fixture = directory.join(format!("{slug}.test"));
        if let Err(error) = write_fixture(&fixture, &slug) {
            report_error(error);
            return ExitCode::from(2);
        }
        outln!(
            "{} {}",
            theme().paint(Role::Muted, false, "fixture:"),
            theme().paint(Role::Muted, false, &fixture.display().to_string())
        );
    }

    ExitCode::SUCCESS
}

fn write_fixture(directory: &Path, slug: &str) -> Result<(), String> {
    std::fs::create_dir_all(directory)
        .map_err(|error| format!("could not create {}: {error}", directory.display()))?;

    let input = directory.join("input.luau");
    if !input.exists() {
        std::fs::write(
            &input,
            format!("-- Fixture input for {slug}. Add code that should trigger the rule.\n"),
        )
        .map_err(|error| format!("could not write {}: {error}", input.display()))?;
    }

    let expected = directory.join("expected.json");
    if !expected.exists() {
        std::fs::write(&expected, "[]\n")
            .map_err(|error| format!("could not write {}: {error}", expected.display()))?;
    }

    Ok(())
}

/// `^[A-Za-z][A-Za-z0-9_]*$`, the same shape the runner enforces.
fn valid_id(id: &str) -> bool {
    let mut characters = id.chars();
    match characters.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// A built-in id is `GB` followed by digits.
fn is_builtin(id: &str) -> bool {
    id.strip_prefix("GB").is_some_and(|rest| {
        !rest.is_empty() && rest.chars().all(|character| character.is_ascii_digit())
    })
}

/// A file name in kebab-case.
fn slug(name: &str) -> String {
    let mut slug = String::new();
    let mut previous_dash = false;
    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
            previous_dash = false;
        } else if !previous_dash && !slug.is_empty() {
            slug.push('-');
            previous_dash = true;
        }
    }
    let trimmed = slug.trim_end_matches('-');
    if trimmed.is_empty() {
        "rule".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::{is_builtin, slug, valid_id};

    #[test]
    fn ids_follow_the_runner_pattern() {
        assert!(valid_id("C001"));
        assert!(valid_id("project_rule"));
        assert!(!valid_id("1C"));
        assert!(!valid_id("has-dash"));
        assert!(!valid_id(""));
    }

    #[test]
    fn builtin_numbers_are_rejected() {
        assert!(is_builtin("GB101"));
        assert!(!is_builtin("GB101x"));
        assert!(!is_builtin("C001"));
    }

    #[test]
    fn names_become_kebab_case() {
        assert_eq!(slug("No Print"), "no-print");
        assert_eq!(slug("C001"), "c001");
        assert_eq!(slug("  "), "rule");
    }
}
