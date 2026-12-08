//! A throwaway directory for the runner script and the manifest.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Two scans can run in the same process (the LSP, tests); a counter keeps their
/// temporary directories distinct even when the clock resolution is coarse.
static NEXT_WORKSPACE: AtomicU64 = AtomicU64::new(0);

pub(super) struct Workspace {
    path: PathBuf,
}

impl Workspace {
    pub(super) fn new() -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let sequence = NEXT_WORKSPACE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "plut-rules-{}-{nanos}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)
            .map_err(|error| format!("could not create {}: {error}", path.display()))?;
        Ok(Self { path })
    }

    pub(super) fn write(&self, name: &str, contents: &str) -> Result<PathBuf, String> {
        let path = self.path.join(name);
        std::fs::write(&path, contents)
            .map_err(|error| format!("could not write {}: {error}", path.display()))?;
        Ok(path)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
