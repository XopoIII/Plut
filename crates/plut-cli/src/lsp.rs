//! `plut lsp`: a small stdio language server.
//!
//! The server is deliberately one file at a time. It re-parses the open document on
//! every change and runs the file-level rules in the document's run context. Project
//! rules that need the sourcemap are not part of this first version.
//!
//! The transport is the LSP base protocol: `Content-Length` headers and a JSON
//! payload. No language-server crate is needed for that.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use plut_core::Finding;
use plut_syntax::ParsedFile;
use serde_json::{Value, json};

mod features;
mod uri;
mod workspace;

use features::{code_actions, hover};
use uri::{uri_from_path, uri_path};
use workspace::Workspace;

/// Serve LSP on stdin and stdout until `exit` or EOF.
pub(crate) fn serve() -> std::process::ExitCode {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut documents: BTreeMap<String, Document> = BTreeMap::new();
    let mut workspace: Option<Workspace> = None;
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
                workspace = workspace_root(&request).map(|root| Workspace::load(&root));
                if let Some(id) = id {
                    respond(&mut writer, id, initialize_result());
                }
            }
            "initialized" => {
                if let Some(workspace) = &workspace {
                    scan_workspace(&mut writer, workspace, &mut published);
                }
            }
            "textDocument/didSave" | "workspace/didChangeWatchedFiles" => {
                if let Some(workspace) = workspace.as_mut() {
                    workspace.refresh();
                    scan_workspace(&mut writer, workspace, &mut published);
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
                    let diagnostics = document.diagnostics_in(workspace.as_ref());
                    documents.insert(document.uri.clone(), document);
                    publish(&mut writer, &request, diagnostics);
                }
            }
            "textDocument/didChange" => {
                if let Some((uri, text)) = changed_document(&request)
                    && let Some(document) = documents.get_mut(&uri)
                {
                    document.text = text;
                    let diagnostics = document.diagnostics_in(workspace.as_ref());
                    publish(&mut writer, &request, diagnostics);
                }
            }
            "textDocument/hover" => {
                if let Some(id) = id {
                    respond(
                        &mut writer,
                        id,
                        hover(&documents, &request, workspace.as_ref()),
                    );
                }
            }
            "textDocument/codeAction" => {
                if let Some(id) = id {
                    respond(
                        &mut writer,
                        id,
                        code_actions(&documents, &request, workspace.as_ref()),
                    );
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
    /// Diagnostics without a cached workspace, for isolated unit fixtures.
    #[cfg(test)]
    fn diagnostics(&self) -> Vec<Value> {
        self.diagnostics_in(None)
    }

    fn diagnostics_in(&self, workspace: Option<&Workspace>) -> Vec<Value> {
        let parsed = match ParsedFile::parse(&self.text) {
            Ok(parsed) => parsed,
            Err(error) => return vec![parse_diagnostic(&error.to_string())],
        };

        self.findings(&parsed, workspace)
            .iter()
            .map(|finding| diagnostic(&self.text, &parsed, finding))
            .collect()
    }

    /// The file-level findings for one parse, shared by diagnostics, hover and actions.
    fn findings(&self, parsed: &ParsedFile, workspace: Option<&Workspace>) -> Vec<Finding> {
        workspace::findings(workspace, self, parsed)
    }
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

/// Run the project scan and return diagnostics grouped by project-relative path.
#[cfg(test)]
fn workspace_diagnostics(root: &std::path::Path) -> Vec<(PathBuf, Vec<Value>)> {
    Workspace::load(root).diagnostics()
}

fn scan_workspace(
    writer: &mut impl Write,
    workspace: &Workspace,
    published: &mut BTreeSet<String>,
) {
    let diagnostics = workspace.diagnostics();
    let mut seen = BTreeSet::new();

    for (path, items) in diagnostics {
        let uri = uri_from_path(&workspace.root.join(path));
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
