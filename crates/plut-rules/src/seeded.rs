//! Project-resolved handler bodies for the token-based rules.

use plut_core::{Finding, Project, SourceFile};
use plut_syntax::{LexedFile, ParsedFile};

use crate::FileCtx;

/// A remote handler body resolved to this file by the project layer. The indices are
/// positions in the file's significant tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandlerSeed {
    /// The parameters after the player.
    pub params: Vec<String>,
    /// The first token of the body.
    pub start: usize,
    /// The closing `end` token of the body.
    pub end: usize,
}

/// Run `check` over every source file that has project-resolved handler seeds. Files are
/// re-parsed from disk only when a seed targets them.
pub(crate) fn check_seeded<F>(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    model: &plut_taint::CallModel,
    seeds: &[Vec<HandlerSeed>],
    mut check: F,
) -> Vec<Finding>
where
    F: FnMut(&FileCtx<'_>, &[HandlerSeed]) -> Vec<Finding>,
{
    let mut out = Vec::new();

    for (index, (file, _)) in sources.iter().enumerate() {
        let Some(file_seeds) = seeds.get(index) else {
            continue;
        };
        if file_seeds.is_empty() {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(&file.path) else {
            continue;
        };
        let Ok(parsed) = ParsedFile::parse(&source) else {
            continue;
        };
        let ctx = FileCtx {
            file,
            parsed: &parsed,
            call_model: model,
            dependencies: &project.dependencies,
        };
        out.extend(check(&ctx, file_seeds));
    }

    out
}
