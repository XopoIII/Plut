//! Resolve the command-line paths into existing project roots.

use std::path::PathBuf;

use plut_core::Error;

/// Canonicalize each requested path. An empty list means the current directory.
pub(crate) fn resolve(paths: &[PathBuf]) -> Result<Vec<PathBuf>, Error> {
    let paths = if paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        paths.to_vec()
    };

    paths
        .into_iter()
        .map(|path| std::fs::canonicalize(&path).map_err(|_| Error::NotFound(path)))
        .collect()
}
