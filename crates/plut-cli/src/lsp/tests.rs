#[test]
fn a_document_reports_a_server_finding() {
    let document = super::Document {
        uri: "file:///tmp/Shop.server.luau".to_owned(),
        path: std::path::PathBuf::from("/tmp/Shop.server.luau"),
        text: "Remote.OnServerEvent:Connect(function(player, amount)\n\
                   \tplayer.leaderstats.Coins.Value += amount\n\
                   end)"
            .to_owned(),
    };
    let diagnostics = document.diagnostics();
    assert!(diagnostics.iter().any(|item| item["code"] == "GB101"));
}

#[test]
fn initialize_advertises_push_diagnostics() {
    let result = super::initialize_result();
    assert_eq!(result["capabilities"]["textDocumentSync"], 1);
    assert!(result["capabilities"].get("diagnosticProvider").is_none());
    assert_eq!(result["capabilities"]["hoverProvider"], true);
    assert_eq!(result["capabilities"]["codeActionProvider"], true);
    assert_eq!(result["serverInfo"]["name"], "plut");
}

#[test]
fn an_offset_counts_utf16_units() {
    let source = "local s = \"\u{1F600}\"; print(1)\n";
    let print = source.find("print").expect("print");
    assert_eq!(super::features::offset_at(source, 0, 16), print);
}

#[test]
fn hover_explains_a_finding() {
    let document = super::Document {
        uri: "file:///tmp/Shop.server.luau".to_owned(),
        path: std::path::PathBuf::from("/tmp/Shop.server.luau"),
        text: "Remote.OnServerEvent:Connect(function(player, amount)\n\
               \tplayer.leaderstats.Coins.Value += amount\n\
               end)"
            .to_owned(),
    };
    let diagnostic = document
        .diagnostics()
        .into_iter()
        .find(|item| item["code"] == "GB101")
        .expect("a GB101 finding");
    let position = diagnostic["range"]["start"].clone();

    let mut documents = std::collections::BTreeMap::new();
    documents.insert(document.uri.clone(), document);
    let request = serde_json::json!({
        "params": {
            "textDocument": { "uri": "file:///tmp/Shop.server.luau" },
            "position": position,
        }
    });

    let result = super::hover(&documents, &request, None);
    assert_eq!(result["contents"]["kind"], "markdown");
    let value = result["contents"]["value"].as_str().expect("value");
    assert!(value.contains("GB101"));
    assert!(value.contains("rules/gb101"));
}

#[test]
fn a_diagnostic_position_counts_utf16_units() {
    let line = "Remote.OnServerEvent:Connect(function(player, amount) \
                player.leaderstats.Coins.Value += amount end)";

    let plain = super::Document {
        uri: "file:///tmp/Shop.server.luau".to_owned(),
        path: std::path::PathBuf::from("/tmp/Shop.server.luau"),
        text: format!("local s = \"\"; {line}"),
    };
    // The emoji is one character, two UTF-16 units and four bytes.
    let emoji = super::Document {
        uri: "file:///tmp/Shop.server.luau".to_owned(),
        path: std::path::PathBuf::from("/tmp/Shop.server.luau"),
        text: format!("local s = \"\u{1F600}\"; {line}"),
    };

    let character = |document: &super::Document| {
        document
            .diagnostics()
            .iter()
            .find(|item| item["code"] == "GB101")
            .expect("a GB101 finding")["range"]["end"]["character"]
            .as_u64()
            .expect("a character")
    };

    assert_eq!(character(&emoji) - character(&plain), 2);
}

#[test]
fn a_content_length_message_round_trips() {
    let message = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" });
    let mut bytes = Vec::new();
    super::write_message(&mut bytes, &message).expect("write");
    let mut reader = std::io::BufReader::new(bytes.as_slice());
    let decoded = super::read_message(&mut reader)
        .expect("read")
        .expect("one");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&decoded).expect("json"),
        message
    );
}
#[test]
fn a_workspace_scan_reports_a_server_file() {
    let root = std::env::temp_dir().join(format!(
        "plut-lsp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    std::fs::write(
        root.join("plut.toml"),
        "[project]\ntargets = [\"roblox\"]\n",
    )
    .expect("config");
    std::fs::write(
        root.join("Shop.server.luau"),
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end)\n",
    )
    .expect("file");

    let diagnostics = super::workspace_diagnostics(&root);
    assert!(diagnostics.iter().any(|(path, items)| {
        path.ends_with("Shop.server.luau") && items.iter().any(|item| item["code"] == "GB101")
    }));

    let _ = std::fs::remove_dir_all(root);
}

fn temp_project(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "plut-lsp-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    root
}

fn open(uri: &str, text: &str) -> super::Document {
    super::Document {
        uri: uri.to_owned(),
        path: super::uri_path(uri),
        text: text.to_owned(),
    }
}

#[test]
fn the_workspace_model_resolves_context_for_an_open_buffer() {
    let root = temp_project("model");
    std::fs::create_dir_all(root.join("src/ServerScriptService")).expect("dirs");
    std::fs::write(
        root.join("plut.toml"),
        "[project]\ntargets = [\"roblox\"]\n",
    )
    .expect("config");
    std::fs::write(
        root.join("default.project.json"),
        r#"{"name":"case","tree":{"$className":"DataModel","ServerScriptService":{"$path":"src/ServerScriptService"}}}"#,
    )
    .expect("project");
    let source = "Remote.OnServerEvent:Connect(function(player, amount)\n\
                  \tplayer.leaderstats.Coins.Value += amount\n\
                  end)\n";
    std::fs::write(root.join("src/ServerScriptService/Shop.luau"), source).expect("source");
    let workspace = super::Workspace::load(&root);
    let uri = super::uri::uri_from_path(&root.join("src/ServerScriptService/Shop.luau"));
    let document = open(&uri, source);
    let diagnostics = document.diagnostics_in(Some(&workspace));
    std::fs::remove_dir_all(&root).ok();
    assert!(
        diagnostics.iter().any(|item| item["code"] == "GB101"),
        "{diagnostics:?}"
    );
}

#[test]
fn the_workspace_config_enables_an_opt_in_rule_and_refreshes() {
    let root = temp_project("config");
    std::fs::create_dir_all(root.join("src")).expect("dirs");
    std::fs::write(
        root.join("plut.toml"),
        "[project]\ntargets = [\"roblox\"]\n",
    )
    .expect("config");
    let source = "local s = game:GetService(serviceName)\n";
    std::fs::write(root.join("src/Config.luau"), source).expect("source");
    let uri = super::uri::uri_from_path(&root.join("src/Config.luau"));
    let document = open(&uri, source);

    let mut workspace = super::Workspace::load(&root);
    let before = document.diagnostics_in(Some(&workspace));
    assert!(!before.iter().any(|item| item["code"] == "GB306"));

    std::fs::write(
        root.join("plut.toml"),
        "[project]\ntargets = [\"roblox\"]\n[rules]\nGB306 = \"on\"\n",
    )
    .expect("config");
    workspace.refresh();
    let after = document.diagnostics_in(Some(&workspace));
    std::fs::remove_dir_all(&root).ok();
    assert!(
        after.iter().any(|item| item["code"] == "GB306"),
        "{after:?}"
    );
}

#[test]
fn an_inline_suppression_hides_an_unsaved_buffer_finding() {
    let document = open(
        "file:///tmp/Shop.server.luau",
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tplayer.leaderstats.Coins.Value += amount -- nosec GB101\n\
         end)",
    );
    assert_eq!(document.diagnostics().len(), 0);
}

#[test]
fn the_workspace_scan_applies_suppression_and_baseline() {
    let root = temp_project("filters");
    std::fs::write(
        root.join("plut.toml"),
        "[project]\ntargets = [\"roblox\"]\n",
    )
    .expect("config");
    std::fs::write(
        root.join("Shop.server.luau"),
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
         \tplayer.leaderstats.Coins.Value += amount -- nosec GB101\n\
         end)\n",
    )
    .expect("source");
    let diagnostics = super::workspace_diagnostics(&root);
    std::fs::remove_dir_all(&root).ok();
    assert!(
        diagnostics
            .iter()
            .all(|(_, items)| items.iter().all(|item| item["code"] != "GB101")),
        "{diagnostics:?}"
    );
}
