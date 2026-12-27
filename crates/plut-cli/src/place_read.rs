//! Reading `.rbxl`, `.rbxlx`, `.rbxm` and `.rbxmx` files via `rbx-dom`.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use plut_core::RunContext;
use rbx_dom_weak::types::Variant;
use rbx_dom_weak::{WeakDom, ustr};

use crate::place::{Error, PlaceAudit, Skipped};
use crate::virtual_project::VirtualScript;

/// Extracted scripts, skip counters, and place-level audit signals.
pub(crate) type PlaceRead = (Vec<VirtualScript>, Skipped, PlaceAudit);

/// Read scripts and place-level security properties (`LoadStringEnabled`, disabled scripts).
pub(crate) fn read_with_audit(path: &Path) -> Result<PlaceRead, Error> {
    let file = File::open(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);

    let dom = match extension(path).as_str() {
        "rbxlx" | "rbxmx" => {
            rbx_xml::from_reader_default(reader).map_err(|error| Error::Parse {
                path: path.to_path_buf(),
                message: error.to_string(),
            })?
        }
        _ => rbx_binary::from_reader(reader).map_err(|error| Error::Parse {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?,
    };

    let mut scripts = Vec::new();
    let mut skipped = Skipped::default();
    let mut audit = PlaceAudit::default();

    for &child in dom.root().children() {
        walk(
            &dom,
            child,
            &mut Vec::new(),
            &mut scripts,
            &mut skipped,
            &mut audit,
        );
    }

    Ok((scripts, skipped, audit))
}

fn walk(
    dom: &WeakDom,
    reference: rbx_dom_weak::types::Ref,
    path: &mut Vec<String>,
    scripts: &mut Vec<VirtualScript>,
    skipped: &mut Skipped,
    audit: &mut PlaceAudit,
) {
    let Some(instance) = dom.get_by_ref(reference) else {
        return;
    };

    if instance.class.as_str() == "DataModel" && path.is_empty() {
        for &child in instance.children() {
            walk(dom, child, path, scripts, skipped, audit);
        }
        return;
    }

    let name = instance.name.as_str().to_owned();
    if path.is_empty()
        && matches!(
            name.as_str(),
            "CoreGui" | "CorePackages" | "Chat" | "RobloxReplicatedStorage"
        )
    {
        return;
    }

    path.push(name);
    let instance_path = path.join("/");
    let class = instance.class.as_str().to_owned();

    if class == "ServerScriptService"
        && matches!(
            instance.properties.get(&ustr("LoadStringEnabled")),
            Some(Variant::Bool(true))
        )
    {
        audit.loadstring_enabled = true;
    }

    if matches!(class.as_str(), "Script" | "LocalScript" | "ModuleScript") {
        let is_disabled = disabled(instance);
        match instance.properties.get(&ustr("Source")) {
            Some(Variant::String(source)) => {
                let run_context = run_context(instance, &class, &instance_path);
                let item = VirtualScript {
                    instance_path,
                    class,
                    source: source.clone(),
                    run_context,
                };
                if is_disabled {
                    skipped.disabled += 1;
                    audit.disabled_scripts.push(item);
                } else {
                    scripts.push(item);
                }
            }
            _ => {
                if is_disabled {
                    skipped.disabled += 1;
                } else {
                    skipped.without_source += 1;
                }
            }
        }
    }

    for &child in instance.children() {
        walk(dom, child, path, scripts, skipped, audit);
    }

    path.pop();
}

fn run_context(instance: &rbx_dom_weak::Instance, class: &str, instance_path: &str) -> RunContext {
    if class == "LocalScript" {
        return RunContext::Client;
    }

    if class == "Script"
        && let Some(Variant::Enum(value)) = instance.properties.get(&ustr("RunContext"))
    {
        match value.to_u32() {
            1 => return RunContext::Server,
            2 => return RunContext::Client,
            3 => return RunContext::Unknown,
            _ => {}
        }
    }

    RunContext::resolve(Path::new(&format!("{instance_path}.luau")), instance_path)
}

fn disabled(instance: &rbx_dom_weak::Instance) -> bool {
    matches!(
        instance.properties.get(&ustr("Disabled")),
        Some(Variant::Bool(true))
    )
}

fn extension(path: &Path) -> String {
    path.extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}
