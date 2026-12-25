//! Project-resolved handler bodies for the token-based and AST rules.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, SourceFile};
use plut_syntax::full_moon::ast::FunctionBody;
use plut_syntax::full_moon::visitors::Visitor;
use plut_syntax::{LexedFile, ParsedFile};

use crate::FileCtx;

/// A remote handler body resolved to this file by the project layer. The indices are
/// positions in the file's significant tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandlerSeed {
    /// The client-controlled parameters after the player.
    pub params: Vec<String>,
    /// The player parameter, when the callback has one.
    pub player: Option<String>,
    /// The first token of the body.
    pub start: usize,
    /// The closing `end` token of the body.
    pub end: usize,
    /// The byte offset of the parameter list's `(`, used to match the parsed AST body.
    pub open_byte: usize,
}

/// Turn token seeds into AST handlers for the flow engine and the trace command.
#[must_use]
pub fn ast_handlers(parsed: &ParsedFile, seeds: &[HandlerSeed]) -> Vec<plut_taint::Handler> {
    if seeds.is_empty() {
        return Vec::new();
    }

    let mut bodies = Bodies {
        map: BTreeMap::new(),
    };
    bodies.visit_ast(&parsed.ast);

    seeds
        .iter()
        .filter_map(|seed| {
            let body = bodies.map.get(&seed.open_byte)?.clone();
            Some(plut_taint::Handler {
                params: seed.params.clone(),
                body,
                player: seed.player.clone(),
            })
        })
        .collect()
}

struct Bodies {
    map: BTreeMap<usize, FunctionBody>,
}

impl Visitor for Bodies {
    fn visit_function_body(&mut self, node: &FunctionBody) {
        let open = node.parameters_parentheses().tokens().0.start_position();
        self.map.insert(open.bytes(), node.clone());
    }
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
