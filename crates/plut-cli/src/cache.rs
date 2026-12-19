//! The per-file analysis cache.
//!
//! One JSON document per file under `.plut/cache/`, keyed by the file's relative
//! path. An entry is valid only when the Plut version, the enabled rule set, the
//! effective configuration and the source bytes all match. A cache write never
//! fails the scan: a stale or corrupt entry is a miss, not an error.

use std::path::{Path, PathBuf};

use plut_core::Finding;
use serde::{Deserialize, Serialize};

/// Where the cache lives, relative to the project root.
pub(crate) const DIR: &str = ".plut/cache";

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    version: String,
    key: String,
    source: String,
    findings: Vec<Finding>,
}

/// A handle for one project run.
#[derive(Debug, Clone)]
pub(crate) struct Cache {
    directory: PathBuf,
    key: String,
}

impl Cache {
    /// A cache for `root`, valid for one rule set and configuration.
    pub(crate) fn new(root: &Path, key: String) -> Self {
        Self {
            directory: root.join(DIR),
            key,
        }
    }

    /// The findings stored for this file and source, when every input matches.
    pub(crate) fn get(&self, relative: &Path, source: &str) -> Option<Vec<Finding>> {
        let text = std::fs::read_to_string(self.path(relative)).ok()?;
        let entry: Entry = serde_json::from_str(&text).ok()?;
        (entry.version == env!("CARGO_PKG_VERSION")
            && entry.key == self.key
            && entry.source == source)
            .then_some(entry.findings)
    }

    /// Store one file's findings. Errors are deliberately ignored.
    pub(crate) fn put(&self, relative: &Path, source: &str, findings: &[Finding]) {
        let entry = Entry {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            key: self.key.clone(),
            source: source.to_owned(),
            findings: findings.to_vec(),
        };
        let Ok(text) = serde_json::to_string(&entry) else {
            return;
        };
        let path = self.path(relative);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, text);
    }

    fn path(&self, relative: &Path) -> PathBuf {
        let digest = plut_core::source_hash(&relative.to_string_lossy());
        self.directory.join(format!("{digest}.json"))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use plut_core::Finding;

    use super::Cache;

    fn root() -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "plut-cache-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("root");
        root
    }

    #[test]
    fn a_round_trip_hits_and_a_changed_source_misses() {
        let root = root();
        let cache = Cache::new(&root, "rules".to_owned());
        let findings = vec![Finding {
            rule: "GB101".to_owned(),
            ..Finding::default()
        }];

        cache.put(Path::new("src/A.luau"), "hash1", &findings);
        let hit = cache.get(Path::new("src/A.luau"), "hash1").expect("hit");
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].rule, "GB101");

        assert!(cache.get(Path::new("src/A.luau"), "hash2").is_none());

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn another_rule_set_misses() {
        let root = root();
        let cache = Cache::new(&root, "rules".to_owned());
        cache.put(Path::new("A.luau"), "hash", &[]);

        let other = Cache::new(&root, "other".to_owned());
        assert!(other.get(Path::new("A.luau"), "hash").is_none());

        let _ = std::fs::remove_dir_all(root);
    }
}
