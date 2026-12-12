//! `plut init`: create the smallest useful configuration.

use std::path::PathBuf;

use clap::Args as ClapArgs;
use plut_report::style::Role;

use crate::color::{outln, theme};

/// Arguments for `plut init`.
#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Project directory. Defaults to the current directory.
    #[arg(value_name = "PATH", default_value = ".")]
    pub path: PathBuf,
}

/// Create `plut.toml` and `.plut/rules` when they do not exist.
pub(crate) fn run(args: &Args) -> Result<(), plut_core::Error> {
    let root = std::fs::canonicalize(&args.path)
        .map_err(|_| plut_core::Error::NotFound(args.path.clone()))?;
    let config = root.join("plut.toml");

    if config.is_file() {
        outln!(
            "{} already exists at {}",
            theme().paint(Role::Muted, false, "plut.toml"),
            theme().paint(Role::Muted, false, &config.display().to_string())
        );
    } else {
        let text = "[project]\n\
                    # auto generates a sourcemap with rojo when one is missing.\n\
                    sourcemap = \"auto\"\n\
                    model = \"auto\"\n\
                    targets = \"auto\"\n\
                    \n\
                    [custom]\n\
                    dir = \".plut/rules\"\n\
                    # Extra directories, such as a vendored rule pack.\n\
                    # include = [\"vendor/rules\"]\n\
                    runtime = \"luneblox\"\n\
                    timeout = 60\n";
        std::fs::write(&config, text).map_err(|source| plut_core::Error::Write {
            path: config.clone(),
            source,
        })?;
        outln!(
            "wrote {}",
            theme().paint(Role::Strong, true, &config.display().to_string())
        );
    }

    let rules = root.join(".plut/rules");
    std::fs::create_dir_all(&rules).map_err(|source| plut_core::Error::Write {
        path: rules.clone(),
        source,
    })?;
    outln!(
        "{} {}",
        theme().paint(Role::Muted, false, "custom rules:"),
        theme().paint(Role::Muted, false, &rules.display().to_string())
    );
    Ok(())
}
