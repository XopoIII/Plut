//! `plut lsp`: a small stdio language server.
//!
//! The server is deliberately one file at a time. It re-parses the open document on
//! every change and runs the file-level rules in the document's run context. Project
//! rules that need the sourcemap are not part of this first version.
//!
//! The transport is the LSP base protocol: `Content-Length` headers and a JSON
//! payload. No language-server crate is needed for that.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use plut_core::{Config, FileKind, Finding, Project, RunContext, SourceFile};
use plut_rules::FileCtx;
use plut_syntax::ParsedFile;
use serde_json::{Value, json};

/// Serve LSP on stdin and stdout until `exit` or EOF.
pub(crate) fn serve() -> std::process::ExitCode {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut documents: BTreeMap<String, Document> = BTreeMap::new();
    let mut root: Option<PathBuf> = None;
    let mut published: BTreeSet<String> = BTreeSet::new();

    while let Ok(Some(message)) = read_message(&mut reader) {
        let Ok(request) = serde_json::from_str::<Value>(&message) else {
            continue;
        };
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let id = request.get("id").cloned();

        match method {
            "initialize" => {
                root = workspace_root(&request);
                if let Some(id) = id {
                    respond(&mut writer, id, initialize_result());
                }
            }
            "initialized" | "textDocument/didSave" => {
                if let Some(root) = &root {
                    scan_workspace(&mut writer, root, &mut published);
                }
            }
            "shutdown" => {
                if let Some(id) = id {
                    respond(&mut writer, id, Value::Null);
                }
            }
            "exit" => break,
            "textDocument/didOpen" => {
                if let Some(document) = open_document(&request) {
                    let diagnostics = document.diagnostics();
                    documents.insert(document.uri.clone(), document);
                    publish(&mut writer, &request, diagnostics);
                }
            }
            "textDocument/didChange" => {
                if let Some((uri, text)) = changed_document(&request)
                    && let Some(document) = documents.get_mut(&uri)
                {
                    document.text = text;
                    let diagnostics = document.diagnostics();
                    publish(&mut writer, &request, diagnostics);
                }
            }
            "textDocument/hover" => {
                if let Some(id) = id {
                    respond(&mut writer, id, hover(&documents, &request));
                }
            }
            "textDocument/codeAction" => {
                if let Some(id) = id {
                    respond(&mut writer, id, code_actions(&documents, &request));
                }
            }
            "textDocument/didClose" => {
                if let Some(uri) = request
                    .get("params")
                    .and_then(|params| params.get("textDocument"))
                    .and_then(|document| document.get("uri"))
                    .and_then(Value::as_str)
                {
                    documents.remove(uri);
                }
            }
            _ => {
                if let Some(id) = id {
                    let _ = write_message(
                        &mut writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": "method not found" }
                        }),
                    );
                }
            }
        }
    }

    std::process::ExitCode::SUCCESS
}

struct Document {
    uri: String,
    path: PathBuf,
    text: String,
}

impl Document {
    fn diagnostics(&self) -> Vec<Value> {
        let parsed = match ParsedFile::parse(&self.text) {
            Ok(parsed) => parsed,
            Err(error) => return vec![parse_diagnostic(&error.to_string())],
        };

        self.findings(&parsed)
            .iter()
            .map(|finding| diagnostic(&self.text, &parsed, finding))
            .collect()
    }

    /// The file-level findings for one parse, shared by diagnostics, hover and actions.
    fn findings(&self, parsed: &ParsedFile) -> Vec<Finding> {
        let relative = self
            .path
            .file_name()
            .map_or_else(|| self.path.clone(), PathBuf::from);
        let file = SourceFile {
            path: self.path.clone(),
            relative,
            kind: FileKind::Luau,
            instance_path: String::new(),
            class_name: "Script".to_owned(),
            run_context: RunContext::resolve(&self.path, ""),
        };
        let config = Config::default();
        let rules = plut_rules::enabled(&config.rules);
        let ctx = FileCtx {
            file: &file,
            parsed,
            dependencies: &[],
        };

        let mut findings = Vec::new();
        for rule in rules {
            if rule.meta().contexts.contains(file.run_context) {
                findings.extend(rule.check_with(&ctx, &config.semantics));
            }
        }
        findings
    }
}

/// Hover on a finding: the rule, its severity and the documentation link.
fn hover(documents: &BTreeMap<String, Document>, request: &Value) -> Value {
    let Some(document) = request_document(documents, request) else {
        return Value::Null;
    };
    let Some((line, character)) = request_position(request) else {
        return Value::Null;
    };
    let Ok(parsed) = ParsedFile::parse(&document.text) else {
        return Value::Null;
    };
    let offset = offset_at(&document.text, line, character);
    let Some(finding) = document.findings(&parsed).into_iter().find(|finding| {
        finding.span.start <= offset && offset < finding.span.end.max(finding.span.start + 1)
    }) else {
        return Value::Null;
    };

    let summary = plut_rules::all_meta()
        .into_iter()
        .find(|meta| meta.id == finding.rule)
        .map_or("", |meta| meta.summary);
    let url = format!(
        "https://xopoiii.github.io/Plut/rules/{}/",
        finding.rule.to_ascii_lowercase()
    );

    json!({
        "contents": {
            "kind": "markdown",
            "value": format!(
                "**{}** `{}`\n\n{summary}\n\n[Rule documentation]({url})",
                finding.rule,
                finding.severity.as_str()
            )
        },
        "range": finding_range(&document.text, &parsed, &finding),
    })
}

/// Quick fixes for the findings that overlap the requested range.
fn code_actions(documents: &BTreeMap<String, Document>, request: &Value) -> Value {
    let Some(document) = request_document(documents, request) else {
        return json!([]);
    };
    let Ok(parsed) = ParsedFile::parse(&document.text) else {
        return json!([]);
    };
    let range = request_range(&document.text, request);

    let actions: Vec<Value> = document
        .findings(&parsed)
        .iter()
        .filter(|finding| !finding.edits.is_empty())
        .filter(|finding| match range {
            Some((start, end)) => finding.span.start < end && start < finding.span.end,
            None => true,
        })
        .map(|finding| action(document, &parsed, finding))
        .collect();

    Value::Array(actions)
}

fn action(document: &Document, parsed: &ParsedFile, finding: &Finding) -> Value {
    let edits: Vec<Value> = finding
        .edits
        .iter()
        .map(|edit| {
            json!({
                "range": range_of(&document.text, parsed, edit.start, edit.end),
                "newText": edit.replacement,
            })
        })
        .collect();
    let safety = match finding.fix_safety {
        Some(plut_core::FixSafety::Safe) => "safe",
        Some(plut_core::FixSafety::Migration) => "migration",
        Some(plut_core::FixSafety::ReviewRequired) | None => "review",
    };

    json!({
        "title": format!("Plut {} ({safety}): {}", finding.rule, finding.message),
        "kind": if safety == "safe" { "quickfix" } else { "refactor.rewrite" },
        "diagnostics": [diagnostic(&document.text, parsed, finding)],
        "edit": { "changes": { document.uri.clone(): edits } },
    })
}

fn request_document<'a>(
    documents: &'a BTreeMap<String, Document>,
    request: &Value,
) -> Option<&'a Document> {
    let uri = request
        .get("params")?
        .get("textDocument")?
        .get("uri")?
        .as_str()?;
    documents.get(uri)
}

fn request_position(request: &Value) -> Option<(usize, usize)> {
    let position = request.get("params")?.get("position")?;
    Some((
        usize::try_from(position.get("line")?.as_u64()?).ok()?,
        usize::try_from(position.get("character")?.as_u64()?).ok()?,
    ))
}

fn request_range(source: &str, request: &Value) -> Option<(usize, usize)> {
    let range = request.get("params")?.get("range")?;
    let point = |value: &Value| -> Option<usize> {
        let line = usize::try_from(value.get("line")?.as_u64()?).ok()?;
        let character = usize::try_from(value.get("character")?.as_u64()?).ok()?;
        Some(offset_at(source, line, character))
    };
    Some((point(range.get("start")?)?, point(range.get("end")?)?))
}

/// A byte offset from an LSP position, counting UTF-16 units.
fn offset_at(source: &str, line: usize, character: usize) -> usize {
    let mut offset = 0;
    for (index, text) in source.split_inclusive('\n').enumerate() {
        if index == line {
            let mut utf16 = 0;
            for (byte, character_text) in text.char_indices() {
                if utf16 >= character {
                    return offset + byte;
                }
                utf16 += character_text.len_utf16();
            }
            return offset + text.len();
        }
        offset += text.len();
    }
    source.len()
}

/// The initialize result: the capabilities this server actually implements.
///
/// Diagnostics are pushed with `textDocument/publishDiagnostics`, so no
/// `diagnosticProvider` is advertised. A client that sees a pull provider calls
/// `textDocument/diagnostic`, which this server does not answer, and the editor shows
/// nothing.
fn initialize_result() -> Value {
    json!({
        "capabilities": {
            "textDocumentSync": 1,
            "hoverProvider": true,
            "codeActionProvider": true
        },
        "serverInfo": {
            "name": "plut",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

fn diagnostic(source: &str, parsed: &ParsedFile, finding: &Finding) -> Value {
    json!({
        "range": finding_range(source, parsed, finding),
        "severity": severity(finding.severity),
        "code": finding.rule,
        "source": "plut",
        "message": finding.message
    })
}

/// The LSP range of a finding.
fn finding_range(source: &str, parsed: &ParsedFile, finding: &Finding) -> Value {
    range_of(source, parsed, finding.span.start, finding.span.end)
}

/// The LSP range of a byte range, with UTF-16 columns.
fn range_of(source: &str, parsed: &ParsedFile, start: usize, end: usize) -> Value {
    let (start_line, start_column) = parsed.line_index.line_col(start);
    let (end_line, end_column) = parsed.line_index.line_col(end);
    json!({
        "start": {
            "line": start_line.saturating_sub(1),
            "character": utf16_column(source, start_line, start_column)
        },
        "end": {
            "line": end_line.saturating_sub(1),
            "character": utf16_column(source, end_line, end_column)
        }
    })
}

/// Convert a one-based byte column into the UTF-16 code units LSP positions use.
///
/// Rule spans are byte offsets. On a line with non-ASCII text - an emoji in a string, a
/// comment in another script - a byte column and a UTF-16 column differ, and the editor
/// underlines the wrong range.
fn utf16_column(source: &str, line: usize, column: usize) -> usize {
    let Some(text) = source.lines().nth(line.saturating_sub(1)) else {
        return column.saturating_sub(1);
    };
    let byte = column.saturating_sub(1);
    text.char_indices()
        .take_while(|(index, _)| *index < byte)
        .map(|(_, character)| character.len_utf16())
        .sum()
}

/// Run the full project analysis and return diagnostics grouped by project-relative path.
fn workspace_diagnostics(root: &Path) -> Vec<(PathBuf, Vec<Value>)> {
    let Ok(config) = Config::load(None, root) else {
        return Vec::new();
    };
    let Ok(project) = Project::load(root, &config, None, true) else {
        return Vec::new();
    };

    let switches = crate::switches::switches_with(&config, false);
    let targets = crate::rules_cli::resolve_targets(
        &config,
        matches!(project.model, plut_core::ModelSource::Plain),
        &[],
    );
    let target_mask = plut_rules::TargetMask::from_targets(&targets);
    let rules = plut_rules::enabled_for(&switches, target_mask);
    let findings = crate::analyze::project(&project, &rules, &switches, &config, target_mask);

    let mut by_path: BTreeMap<PathBuf, Vec<&Finding>> = BTreeMap::new();
    for finding in &findings {
        by_path
            .entry(finding.path.clone())
            .or_default()
            .push(finding);
    }

    by_path
        .into_iter()
        .filter_map(|(path, findings)| {
            let source = fs::read_to_string(project.root.join(&path)).ok()?;
            let parsed = ParsedFile::parse(&source).ok()?;
            let diagnostics = findings
                .into_iter()
                .map(|finding| diagnostic(&source, &parsed, finding))
                .collect();

            Some((path, diagnostics))
        })
        .collect()
}

fn scan_workspace(writer: &mut impl Write, root: &Path, published: &mut BTreeSet<String>) {
    let diagnostics = workspace_diagnostics(root);
    let mut seen = BTreeSet::new();

    for (path, items) in diagnostics {
        let uri = uri_from_path(&root.join(path));
        seen.insert(uri.clone());
        publish_uri(writer, &uri, items);
    }

    for uri in published.difference(&seen) {
        publish_uri(writer, uri, Vec::new());
    }

    *published = seen;
}

fn publish_uri(writer: &mut impl Write, uri: &str, diagnostics: Vec<Value>) {
    let _ = write_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": { "uri": uri, "diagnostics": diagnostics }
        }),
    );
}

fn workspace_root(request: &Value) -> Option<PathBuf> {
    let params = request.get("params")?;

    if let Some(uri) = params.get("rootUri").and_then(Value::as_str) {
        return Some(uri_path(uri));
    }

    if let Some(path) = params.get("rootPath").and_then(Value::as_str) {
        return Some(PathBuf::from(path));
    }

    params
        .get("workspaceFolders")?
        .as_array()?
        .first()?
        .get("uri")
        .and_then(Value::as_str)
        .map(uri_path)
}

fn uri_from_path(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    let mut out = if text.starts_with('/') {
        String::from("file://")
    } else {
        // Windows: C:/... needs file:///C:/...
        String::from("file:///")
    };

    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }

    out
}

fn respond(writer: &mut impl Write, id: Value, result: Value) {
    let _ = write_message(
        writer,
        &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    );
}

fn severity(severity: plut_core::Severity) -> u8 {
    match severity {
        plut_core::Severity::Error => 1,
        plut_core::Severity::Warning => 2,
        plut_core::Severity::Info => 3,
    }
}

fn parse_diagnostic(message: &str) -> Value {
    json!({
        "range": {
            "start": { "line": 0, "character": 0 },
            "end": { "line": 0, "character": 1 }
        },
        "severity": 1,
        "code": "GB000",
        "source": "plut",
        "message": message
    })
}

fn publish(writer: &mut impl Write, request: &Value, diagnostics: Vec<Value>) {
    let Some(uri) = request
        .get("params")
        .and_then(|params| params.get("textDocument"))
        .and_then(|document| document.get("uri"))
        .and_then(Value::as_str)
    else {
        return;
    };
    publish_uri(writer, uri, diagnostics);
}

fn open_document(request: &Value) -> Option<Document> {
    let document = request.get("params")?.get("textDocument")?.as_object()?;
    let uri = document.get("uri")?.as_str()?.to_owned();
    let text = document.get("text")?.as_str()?.to_owned();
    Some(Document {
        path: uri_path(&uri),
        uri,
        text,
    })
}

fn changed_document(request: &Value) -> Option<(String, String)> {
    let document = request.get("params")?.get("textDocument")?.as_object()?;
    let uri = document.get("uri")?.as_str()?.to_owned();
    let changes = request.get("params")?.get("contentChanges")?.as_array()?;
    let text = changes.first()?.get("text")?.as_str()?.to_owned();
    Some((uri, text))
}

fn uri_path(uri: &str) -> PathBuf {
    let path = uri.strip_prefix("file://").unwrap_or(uri);
    let path = if cfg!(windows) && path.starts_with('/') && path.as_bytes().get(2) == Some(&b':') {
        &path[1..]
    } else {
        path
    };
    PathBuf::from(percent_decode(path))
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex(bytes[index + 1]), hex(bytes[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn read_message(reader: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut length = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length:") {
            length = value.trim().parse::<usize>().ok();
        }
    }

    let Some(length) = length else {
        return Ok(None);
    };
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok(Some(String::from_utf8_lossy(&body).into_owned()))
}

fn write_message(writer: &mut impl Write, message: &Value) -> std::io::Result<()> {
    let body = serde_json::to_string(message).map_err(std::io::Error::other)?;
    write!(writer, "Content-Length: {}\r\n\r\n{body}", body.len())?;
    writer.flush()
}

#[cfg(test)]
mod tests;
