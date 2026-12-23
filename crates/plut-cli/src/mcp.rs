//! `plut mcp`: a Model Context Protocol server on stdio.
//!
//! An agent asks for a scan and gets the findings as JSON. The protocol is newline
//! delimited JSON-RPC 2.0: one request or notification per line, one response per request.

use std::io::{BufRead, Write};
use std::path::Path;

use plut_core::{Config, FileKind, Project, RunContext};
use plut_metrics::Report;
use plut_report::style::Theme;
use plut_syntax::ParsedFile;
use serde_json::{Value, json};

use crate::analyze;

const PROTOCOL: &str = "2024-11-05";

/// Serve MCP on stdin and stdout until the input closes.
pub(crate) fn serve() -> std::process::ExitCode {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();

    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }

        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };

        // A request without an id is a notification: no response, ever.
        let Some(id) = request.get("id").cloned() else {
            continue;
        };

        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();

        let response = match method {
            "initialize" => success(
                id,
                json!({
                    "protocolVersion": PROTOCOL,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "plut", "version": env!("CARGO_PKG_VERSION") }
                }),
            ),
            "ping" => success(id, json!({})),
            "tools/list" => success(id, json!({ "tools": tools() })),
            "tools/call" => call(id, &request),
            _ => error(id, -32601, "method not found"),
        };

        if writeln!(stdout, "{response}").is_err() || stdout.flush().is_err() {
            break;
        }
    }

    std::process::ExitCode::SUCCESS
}

fn tools() -> Value {
    json!([
        {
            "name": "plut_scan",
            "description": "Scan a Luau project for security findings. Returns JSON with the \
                            files analyzed, every active finding, suppression/triage/baseline \
                            counts and suggested fixes. Inline suppressions, plut-triage.json \
                            and plut-baseline.json next to the project are applied like the \
                            command line.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Project directory, relative to the server working directory."
                    },
                    "config": {
                        "type": "string",
                        "description": "Optional plut.toml path instead of the project default."
                    }
                },
                "required": ["path"]
            }
        },
        {
            "name": "plut_metrics",
            "description": "Measure a Luau project: raw lines, cyclomatic complexity per \
                            function, maintainability index and Halstead volume. This is an \
                            advisory report, not a list of findings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Project directory, relative to the server working directory."
                    }
                },
                "required": ["path"]
            }
        },
        {
            "name": "plut_explain_rule",
            "description": "Describe a built-in rule by ID: name, summary, severity, confidence, \
                            CWE, targets, contexts and whether it is on by default.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule": {
                        "type": "string",
                        "description": "Rule ID such as GB101, LNB003 or LT002."
                    }
                },
                "required": ["rule"]
            }
        },
        {
            "name": "plut_trace",
            "description": "Explain what the taint engine sees in a project: seeded handlers, \
                            call arguments with taint and tags, and sanitizers. Use it to answer \
                            why a finding is quiet.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Project directory, relative to the server working directory."
                    }
                },
                "required": ["path"]
            }
        }
    ])
}

fn call(id: Value, request: &Value) -> Value {
    let name = request
        .get("params")
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let arguments = request
        .get("params")
        .and_then(|params| params.get("arguments"));
    let string_arg = |key: &str| {
        arguments
            .and_then(|arguments| arguments.get(key))
            .and_then(Value::as_str)
    };

    let result = match name {
        "plut_scan" => match string_arg("path") {
            Some(path) => scan(Path::new(path), string_arg("config").map(Path::new)),
            None => return error(id, -32602, "plut_scan needs a path"),
        },
        "plut_metrics" => match string_arg("path") {
            Some(path) => metrics(Path::new(path)),
            None => return error(id, -32602, "plut_metrics needs a path"),
        },
        "plut_explain_rule" => match string_arg("rule") {
            Some(rule) => explain_rule(rule),
            None => return error(id, -32602, "plut_explain_rule needs a rule"),
        },
        "plut_trace" => match string_arg("path") {
            Some(path) => trace(Path::new(path)),
            None => return error(id, -32602, "plut_trace needs a path"),
        },
        _ => return error(id, -32602, "unknown tool"),
    };

    match result {
        Ok(document) => success(
            id,
            json!({
                "content": [{ "type": "text", "text": document.to_string() }],
                "isError": false
            }),
        ),
        Err(message) => success(
            id,
            json!({
                "content": [{ "type": "text", "text": message }],
                "isError": true
            }),
        ),
    }
}

fn metrics(path: &Path) -> Result<Value, String> {
    let root =
        std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let config = Config::load(None, &root).map_err(|error| error.to_string())?;
    let project = Project::load(&root, &config, None, true).map_err(|error| error.to_string())?;

    let mut report = Report::default();
    for file in &project.files {
        if file.kind != FileKind::Luau {
            continue;
        }
        let source = match std::fs::read_to_string(&file.path) {
            Ok(source) => source,
            Err(error) => {
                report.skip(&file.relative, format!("read: {error}"));
                continue;
            }
        };
        match ParsedFile::parse(&source) {
            Ok(parsed) => report.add(file, &source, &parsed),
            Err(error) => report.skip(&file.relative, format!("parse: {error}")),
        }
    }

    let text = report.to_json().map_err(|error| error.to_string())?;
    let document: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;

    Ok(json!({
        "root": root.to_string_lossy(),
        "files": project.files.len(),
        "generated": project.generated,
        "notes": project.notes,
        "metrics": document,
    }))
}

fn scan(path: &Path, config_path: Option<&Path>) -> Result<Value, String> {
    let root =
        std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let config = Config::load(config_path, &root).map_err(|error| error.to_string())?;
    let project = Project::load(&root, &config, None, true).map_err(|error| error.to_string())?;
    let targets = config
        .project
        .targets
        .resolve(matches!(project.model, plut_core::ModelSource::Plain));
    let target_mask = plut_rules::TargetMask::from_targets(&targets);
    let rules = plut_rules::enabled_for(&config.rules, target_mask);
    let mut findings = analyze::project(&project, &rules, &config.rules, &config, target_mask);
    findings.extend(crate::custom::check(
        &project,
        &config,
        &config.rules,
        &targets,
    ));

    let suppressed = crate::suppress::apply(&root, &mut findings);
    let triage_path = root.join(crate::triage::DEFAULT);
    let (triaged, findings) = crate::output::apply_triage(Some(&triage_path), findings)
        .map_err(|error| error.to_string())?;
    let baseline_path = root.join("plut-baseline.json");
    let (baselined, findings) = crate::output::apply_baseline(Some(&baseline_path), findings)
        .map_err(|error| error.to_string())?;

    Ok(json!({
        "root": root.to_string_lossy(),
        "files": project.files.len(),
        "generated": project.generated,
        "notes": project.notes,
        "suppressed": suppressed.len(),
        "triaged": triaged.len(),
        "baselined": baselined.len(),
        "findings": findings,
    }))
}

fn explain_rule(rule: &str) -> Result<Value, String> {
    let meta = plut_rules::all_meta()
        .into_iter()
        .find(|meta| meta.id.eq_ignore_ascii_case(rule))
        .ok_or_else(|| format!("unknown rule '{rule}'"))?;
    let contexts: Vec<&str> = [
        ("server", RunContext::Server),
        ("client", RunContext::Client),
        ("shared", RunContext::Shared),
        ("unknown", RunContext::Unknown),
    ]
    .into_iter()
    .filter(|(_, context)| meta.contexts.contains(*context))
    .map(|(name, _)| name)
    .collect();
    Ok(json!({
        "rule": meta.id,
        "name": meta.name,
        "summary": meta.summary,
        "severity": meta.severity.as_str(),
        "confidence": meta.confidence.as_str(),
        "cwe": meta.cwe,
        "targets": meta.targets.targets().iter().map(|target| target.as_str()).collect::<Vec<_>>(),
        "contexts": contexts,
        "default_enabled": meta.default_enabled,
    }))
}

fn trace(path: &Path) -> Result<Value, String> {
    let root =
        std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let text =
        crate::trace::render_path(&root, Theme::plain()).map_err(|error| error.to_string())?;
    Ok(Value::String(text))
}

fn success(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{call, error};

    #[test]
    fn a_missing_path_is_a_protocol_error() {
        let response = call(
            json!(1),
            &json!({ "params": { "name": "plut_scan", "arguments": {} } }),
        );
        assert_eq!(response["error"]["code"], -32602);
    }

    #[test]
    fn an_unknown_tool_is_a_protocol_error() {
        let response = call(
            json!(1),
            &json!({ "params": { "name": "plut_nope", "arguments": { "path": "." } } }),
        );
        assert_eq!(response["error"]["code"], -32602);
    }

    #[test]
    fn unknown_methods_are_rejected() {
        let response = error(json!(1), -32601, "method not found");
        assert_eq!(response["error"]["code"], -32601);
    }
    #[test]
    fn missing_rule_is_a_protocol_error() {
        let response = call(
            json!(1),
            &json!({ "params": { "name": "plut_explain_rule", "arguments": {} } }),
        );
        assert_eq!(response["error"]["code"], -32602);
    }

    #[test]
    fn explain_rule_returns_the_catalog_metadata() {
        let response = call(
            json!(1),
            &json!({ "params": { "name": "plut_explain_rule", "arguments": { "rule": "gb101" } } }),
        );
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        let document: serde_json::Value = serde_json::from_str(text).expect("json");
        assert_eq!(document["rule"], "GB101");
        assert_eq!(document["severity"], "warning");
        assert_eq!(document["contexts"], json!(["server"]));
        assert_eq!(document["default_enabled"], true);
    }

    #[test]
    fn an_unknown_rule_is_a_tool_error() {
        let response = call(
            json!(1),
            &json!({ "params": { "name": "plut_explain_rule", "arguments": { "rule": "GB999" } } }),
        );
        assert_eq!(response["result"]["isError"], true);
        assert!(
            response["result"]["content"][0]["text"]
                .as_str()
                .expect("text")
                .contains("unknown rule")
        );
    }

    #[test]
    fn scan_applies_inline_suppression_and_reports_the_count() {
        let root = std::env::temp_dir().join(format!(
            "plut-mcp-scan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |value| value.as_nanos())
        ));
        let source_dir = root.join("src");
        std::fs::create_dir_all(&source_dir).expect("project");
        std::fs::write(
            root.join("plut.toml"),
            "[project]\nmodel = \"plain\"\ntargets = [\"roblox\"]\n",
        )
        .expect("config");
        std::fs::write(
            source_dir.join("Shop.server.luau"),
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tplayer.leaderstats.Coins.Value += amount -- nosec GB101\n\
             end)\n",
        )
        .expect("source");

        let response = call(
            json!(1),
            &json!({ "params": { "name": "plut_scan", "arguments": { "path": root } } }),
        );
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        let document: serde_json::Value = serde_json::from_str(text).expect("json");
        std::fs::remove_dir_all(&root).ok();
        assert_eq!(document["suppressed"], 1);
        assert_eq!(document["findings"], json!([]));
    }

    #[test]
    fn trace_returns_the_engine_view() {
        let root = std::env::temp_dir().join(format!(
            "plut-mcp-trace-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |value| value.as_nanos())
        ));
        let source_dir = root.join("src");
        std::fs::create_dir_all(&source_dir).expect("project");
        std::fs::write(
            root.join("plut.toml"),
            "[project]\nmodel = \"plain\"\ntargets = [\"roblox\"]\n",
        )
        .expect("config");
        std::fs::write(
            source_dir.join("Shop.server.luau"),
            "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tlocal price = amount + 1\n\
             end)\n",
        )
        .expect("source");
        let response = call(
            json!(1),
            &json!({ "params": { "name": "plut_trace", "arguments": { "path": root } } }),
        );
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        let document: serde_json::Value = serde_json::from_str(text).expect("json string");
        let trace = document.as_str().expect("trace text");
        std::fs::remove_dir_all(&root).ok();
        assert!(trace.contains("handler"), "{trace}");
        assert!(trace.contains("amount"), "{trace}");
    }
}
