//! Command-line input checks that need more than clap's own syntax.

use std::path::Path;

/// An explicitly passed `--baseline` must exist: a missing file would silently hide
/// nothing while the caller believes the baseline is in force. The default path stays
/// optional, so a project without a baseline needs no flag.
pub(crate) fn missing_baseline(baseline: Option<&Path>, write_baseline: bool) -> Option<&Path> {
    if write_baseline {
        return None;
    }
    let path = baseline?;
    (!path.is_file()).then_some(path)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::missing_baseline;

    #[test]
    fn an_explicit_missing_baseline_is_reported() {
        assert_eq!(
            missing_baseline(Some(Path::new("/plut/missing-baseline.json")), false),
            Some(Path::new("/plut/missing-baseline.json"))
        );
    }

    #[test]
    fn the_default_baseline_may_be_absent() {
        assert_eq!(missing_baseline(None, false), None);
    }

    #[test]
    fn an_existing_baseline_is_accepted() {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert_eq!(missing_baseline(Some(&manifest), false), None);
    }

    #[test]
    fn writing_a_baseline_does_not_require_the_file() {
        assert_eq!(
            missing_baseline(Some(Path::new("/plut/new-baseline.json")), true),
            None
        );
    }
}
