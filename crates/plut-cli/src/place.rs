//! `plut place`: analyze the scripts inside a `.rbxl`, `.rbxlx`, `.rbxm` or `.rbxmx`
//! file without opening Studio.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args as ClapArgs;
use plut_core::{Config, ModelSource};
use plut_report::Tally;

use crate::analyze;
use crate::color::report_note;
use crate::place_read::read_with_audit;
use crate::virtual_project::{self, VirtualScript};

/// Arguments for `plut place`.
#[derive(Debug, ClapArgs)]
pub(crate) struct Args {
    /// Place or model file: `.rbxl`, `.rbxlx`, `.rbxm` or `.rbxmx`.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = crate::OutputFormat::Human)]
    pub format: crate::OutputFormat,

    /// Severity at which findings fail the run.
    #[arg(long, value_enum, default_value_t = crate::Level::Warning)]
    pub deny: crate::Level,

    /// Configuration file instead of `plut.toml` next to the place.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Turn every rule on, including the opt-in rules.
    #[arg(long)]
    pub all_rules: bool,

    /// Curated scan profile: ci, audit, backdoor, economy or strict.
    #[arg(long, value_enum, value_name = "NAME")]
    pub profile: Option<crate::switches::Profile>,

    /// Write the extracted scripts to this directory for inspection.
    #[arg(long, value_name = "DIR")]
    pub dump: Option<PathBuf>,

    /// Also analyze disabled scripts with the full rule set instead of backdoor-only checks.
    #[arg(long)]
    pub include_disabled: bool,
}

/// Extra security signals collected from the place's `DataModel`.
#[derive(Debug, Default)]
pub(crate) struct PlaceAudit {
    pub loadstring_enabled: bool,
    pub disabled_scripts: Vec<VirtualScript>,
}

/// Scripts that were found but not analyzed, and why.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Skipped {
    pub without_source: usize,
    pub disabled: usize,
}

/// What can go wrong while reading a place.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("could not read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("could not parse {path}: {message}")]
    Parse { path: PathBuf, message: String },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Core(#[from] plut_core::Error),
}

/// Run `plut place`.
pub(crate) fn run(args: &Args) -> Result<ExitCode, Error> {
    let started = std::time::Instant::now();
    let (mut scripts, skipped, audit) = read_with_audit(&args.file)?;
    if args.include_disabled {
        scripts.extend(audit.disabled_scripts.iter().cloned());
    }

    if scripts.is_empty() {
        report_note(format_args!(
            "place: no scripts with a Source property in {}",
            args.file.display()
        ));
    }
    if skipped.without_source > 0 {
        report_note(format_args!(
            "place: {} script(s) have no Source and were not analyzed",
            skipped.without_source
        ));
    }
    if skipped.disabled > 0 {
        report_note(format_args!(
            "place: {} disabled script(s) checked for backdoors",
            skipped.disabled
        ));
    }

    if let Some(directory) = &args.dump {
        dump(&scripts, directory)?;
        report_note(format_args!(
            "place: wrote {} scripts to {}",
            scripts.len(),
            directory.display()
        ));
    }

    let total = scripts.len();
    let place = virtual_project::build(scripts, ModelSource::Place)?;
    if place.project.generated > 0 {
        report_note(format_args!(
            "place: {} generated scripts were not analyzed",
            place.project.generated
        ));
    }

    let root = args.file.parent().unwrap_or_else(|| Path::new("."));
    let config = Config::load(args.config.as_deref(), root)?;
    let switches = crate::switches::switches_with_profile(&config, args.all_rules, args.profile);
    let rules = plut_rules::enabled_for(&switches, plut_rules::TargetMask::ROBLOX);
    let mut findings = analyze::project(
        &place.project,
        &rules,
        &switches,
        &config,
        plut_rules::TargetMask::ROBLOX,
    );
    if audit.loadstring_enabled && plut_rules::gb601::enabled(&switches) {
        let label = args
            .file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("place");
        findings.push(plut_rules::gb601::finding_at(args.file.clone(), label));
    }
    if !args.include_disabled {
        for script in &audit.disabled_scripts {
            let file = plut_core::SourceFile {
                path: PathBuf::from(&script.instance_path),
                relative: PathBuf::from(&script.instance_path),
                kind: plut_core::FileKind::Luau,
                instance_path: script.instance_path.clone(),
                class_name: script.class.clone(),
                run_context: script.run_context,
            };
            findings.extend(plut_rules::gb603::check_disabled_script(
                &file,
                &script.source,
                &switches,
                &config.rule.gb205.allowed_asset_ids,
            ));
        }
    }

    let files = place.project.files.len();
    let tally = Tally::new(files, &findings);
    crate::output::emit(crate::output::Emit {
        format: args.format.into(),
        files,
        findings: &findings,
        tally: &tally,
        elapsed: started.elapsed(),
        category: None,
        suppressed: &[],
        triaged: &[],
    });

    if files + skipped.without_source + skipped.disabled < total {
        report_note(format_args!(
            "place: {total} scripts discovered, {files} analyzed, \
             {} generated, {} disabled, {} without Source",
            place.project.generated, skipped.disabled, skipped.without_source
        ));
    }

    if tally.at_least(args.deny.into()) > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn dump(scripts: &[VirtualScript], directory: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(directory)?;

    for (index, script) in scripts.iter().enumerate() {
        let name = script.instance_path.replace('/', "__");
        let path = directory.join(format!("{index:03}_{name}.luau"));
        std::fs::write(&path, &script.source)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use plut_core::RunContext;

    use crate::place_read::read_with_audit;

    const PLACE: &str = r#"<roblox version="4">
  <Item class="DataModel" referent="RBX0">
    <Properties><string name="Name">Place</string></Properties>
    <Item class="ServerScriptService" referent="RBX1">
      <Properties>
        <string name="Name">ServerScriptService</string>
        <bool name="LoadStringEnabled">true</bool>
      </Properties>
      <Item class="Script" referent="RBX2">
        <Properties>
          <string name="Name">Shop</string>
          <ProtectedString name="Source"><![CDATA[Remote.OnServerEvent:Connect(function(player, amount)
	player.leaderstats.Coins.Value += amount
end)]]></ProtectedString>
        </Properties>
      </Item>
    </Item>
    <Item class="ReplicatedStorage" referent="RBX3">
      <Properties><string name="Name">ReplicatedStorage</string></Properties>
      <Item class="ModuleScript" referent="RBX4">
        <Properties>
          <string name="Name">Util</string>
          <ProtectedString name="Source"><![CDATA[return {}]]></ProtectedString>
        </Properties>
      </Item>
    </Item>
  </Item>
</roblox>"#;

    #[test]
    fn reads_scripts_and_loadstring_property() {
        let path = std::env::temp_dir().join(format!(
            "plut-place-{}-{}.rbxlx",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::write(&path, PLACE).expect("fixture");

        let (scripts, skipped, audit) = read_with_audit(&path).expect("place");
        assert_eq!(skipped.without_source, 0);
        assert_eq!(skipped.disabled, 0);
        assert!(audit.loadstring_enabled);
        assert_eq!(scripts.len(), 2);
        assert_eq!(scripts[0].instance_path, "ServerScriptService/Shop");
        assert_eq!(scripts[0].run_context, RunContext::Server);
        assert_eq!(scripts[1].instance_path, "ReplicatedStorage/Util");
        assert_eq!(scripts[1].run_context, RunContext::Shared);

        let _ = std::fs::remove_file(path);
    }
}
