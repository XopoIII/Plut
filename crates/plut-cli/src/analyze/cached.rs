//! Re-parse a cached file when a project rule needs its tokens.

use plut_core::{RunContext, SourceFile};
use plut_syntax::ParsedFile;

use super::ModuleSources;

pub(super) fn cached_modules(
    file: &SourceFile,
    source: &str,
    collect_modules: bool,
    collect_clients: bool,
) -> (ModuleSources, ModuleSources) {
    if !collect_modules && !collect_clients {
        return (Vec::new(), Vec::new());
    }
    let Ok(parsed) = ParsedFile::parse(source) else {
        return (Vec::new(), Vec::new());
    };
    if file.run_context == RunContext::Client {
        let clients = if collect_clients {
            vec![(file.clone(), parsed.lexed())]
        } else {
            Vec::new()
        };
        (Vec::new(), clients)
    } else {
        let modules = if collect_modules {
            vec![(file.clone(), parsed.lexed())]
        } else {
            Vec::new()
        };
        (modules, Vec::new())
    }
}
