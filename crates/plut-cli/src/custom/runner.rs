//! Start the runtime, feed it a manifest, and collect its standard output.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use plut_core::{Config, Project, Target};
use serde_json::Value;

use super::finding::{self, ScanOutput, parse};
use super::manifest;
use super::workspace::Workspace;

const RUNNER: &str = include_str!("../../assets/custom_runner.luau");

/// Run a full scan and turn the output back into findings.
pub(super) fn scan(
    project: &Project,
    config: &Config,
    switches: &BTreeMap<String, String>,
    rules: &[PathBuf],
    targets: &[Target],
) -> Result<ScanOutput, String> {
    let workspace = Workspace::new()?;
    let runner = workspace.write("custom_runner.luau", RUNNER)?;
    let document = manifest::scan(project, rules, switches, targets);
    let manifest = workspace.write("manifest.json", &document.to_string())?;
    let stdout = execute(config, &runner, &manifest, &project.root)?;
    parse(project, targets, &stdout)
}

/// Validate rules without analyzing project files.
pub(super) fn validate(
    root: &Path,
    config: &Config,
    rules: &[PathBuf],
    targets: &[Target],
) -> Result<Value, String> {
    let workspace = Workspace::new()?;
    let runner = workspace.write("custom_runner.luau", RUNNER)?;
    let manifest = workspace.write(
        "manifest.json",
        &manifest::validate(rules, targets).to_string(),
    )?;
    let stdout = execute(config, &runner, &manifest, root)?;

    let document = finding::document(&stdout)?;
    finding::check_protocol(&document)?;
    Ok(document)
}

fn execute(config: &Config, runner: &Path, manifest: &Path, root: &Path) -> Result<String, String> {
    let mut child = Command::new(&config.custom.runtime)
        .arg("run")
        .arg(runner)
        .arg(manifest)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            format!(
                "custom rules skipped: could not start `{}`: {error}",
                config.custom.runtime
            )
        })?;

    let stdout = child
        .stdout
        .take()
        .ok_or("custom rule runner has no stdout")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("custom rule runner has no stderr")?;
    let out_thread = std::thread::spawn(move || read(stdout));
    let err_thread = std::thread::spawn(move || read(stderr));

    let timeout = Duration::from_secs(config.custom.timeout.max(1));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(format!(
                        "custom rules timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_thread.join();
                let _ = err_thread.join();
                return Err(format!("custom rule runner failed: {error}"));
            }
        }
    };

    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();

    if !status.success() {
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("custom rule runner exited with {status}")
        } else {
            format!("custom rule runner exited with {status}: {detail}")
        });
    }

    Ok(stdout)
}

fn read(mut stream: impl Read) -> String {
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    text
}
