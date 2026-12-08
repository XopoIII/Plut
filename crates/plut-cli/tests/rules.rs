//! End-to-end tests for `plut rules`, using a stub runtime so they do not need `luneblox`.

#![cfg(unix)]
#![expect(
    clippy::expect_used,
    reason = "an integration test aborts when its setup fails"
)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Parallel tests share a clock; a counter keeps their temporary roots distinct.
static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

const TOOL: &str = env!("CARGO_BIN_EXE_plut");

const VALIDATE: &str = r#"{"protocol":2,"mode":"validate","rules":[{"id":"C001","name":"no-print","severity":"warning","confidence":"medium","contexts":[],"targets":[],"requires":[],"path":"/rule.luau"}],"errors":[],"skipped":[],"capabilities":{"ast":true,"taint":true,"astVersion":1}}"#;

const SCAN: &str = r#"{"protocol":2,"mode":"scan","findings":[{"rule":"C001","path":"input.luau","line":1,"column":1,"message":"fake finding","severity":"warning","confidence":"medium"}],"rules":[],"errors":[],"skipped":[],"capabilities":{}}"#;

fn workspace() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "plut-rules-cli-{}-{nanos}-{sequence}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).expect("workspace");
    path
}

/// A stand-in runtime: `plut` calls `<runtime> run <runner> <manifest>`, so the script
/// reads the manifest path from its third argument and answers in the same JSON shape.
fn stub_runtime(workspace: &Path) -> PathBuf {
    let path = workspace.join("stub-runtime");
    let script = format!(
        "#!/bin/sh\n\
         if grep -q '\"mode\":\"validate\"' \"$3\"; then\n\
         \tcat <<'JSON'\n{VALIDATE}\nJSON\n\
         else\n\
         \tcat <<'JSON'\n{SCAN}\nJSON\n\
         fi\n"
    );
    std::fs::write(&path, script).expect("stub runtime");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

fn configure(workspace: &Path, runtime: &Path) {
    std::fs::write(
        workspace.join("plut.toml"),
        format!(
            "[custom]\ndir = \".plut/rules\"\nruntime = \"{}\"\ntimeout = 10\n",
            runtime.display()
        ),
    )
    .expect("config");
}

fn run(workspace: &Path, args: &[&str]) -> Output {
    Command::new(TOOL)
        .args(args)
        .current_dir(workspace)
        .output()
        .expect("run plut")
}

#[test]
fn scaffold_check_and_test_a_rule() {
    let workspace = workspace();
    let runtime = stub_runtime(&workspace);
    configure(&workspace, &runtime);

    let new = run(
        &workspace,
        &["rules", "new", "C001", "--name", "No Print", "--fixture"],
    );
    assert!(new.status.success(), "{new:?}");
    let rule = workspace.join(".plut/rules/no-print.luau");
    assert!(rule.is_file());
    assert!(
        workspace
            .join(".plut/rules/no-print.test/input.luau")
            .is_file()
    );

    let check = run(&workspace, &["rules", "check"]);
    assert!(check.status.success(), "{check:?}");
    let stdout = String::from_utf8_lossy(&check.stdout);
    assert!(stdout.contains("C001"), "{stdout}");
    assert!(stdout.contains("capabilities: ast=true"), "{stdout}");

    let json = run(&workspace, &["rules", "check", "--format", "json"]);
    assert!(json.status.success(), "{json:?}");
    let document: serde_json::Value = serde_json::from_slice(&json.stdout).expect("json report");
    assert!(document["errors"].is_array(), "{document}");
    assert!(document["rules"].is_array(), "{document}");
    assert_eq!(document["rules"][0]["id"], "C001");

    let failing = run(&workspace, &["rules", "test"]);
    assert_eq!(failing.status.code(), Some(1), "{failing:?}");

    let update = run(&workspace, &["rules", "test", "--update"]);
    assert!(update.status.success(), "{update:?}");
    let expected =
        std::fs::read_to_string(workspace.join(".plut/rules/no-print.test/expected.json"))
            .expect("expected");
    assert!(expected.contains("fake finding"), "{expected}");

    let passing = run(&workspace, &["rules", "test"]);
    assert!(passing.status.success(), "{passing:?}");

    std::fs::remove_dir_all(&workspace).ok();
}

#[test]
fn a_bad_id_is_a_usage_error() {
    let workspace = workspace();
    let runtime = stub_runtime(&workspace);
    configure(&workspace, &runtime);

    let output = run(&workspace, &["rules", "new", "1C"]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");

    let builtin = run(&workspace, &["rules", "new", "GB101"]);
    assert_eq!(builtin.status.code(), Some(3), "{builtin:?}");

    std::fs::remove_dir_all(&workspace).ok();
}
