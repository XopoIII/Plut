//! Public trust-boundary coverage entry points.

use plut_core::{Project, SourceFile};
use plut_syntax::LexedFile;
use plut_taint::CallModel;

use crate::HandlerSeed;
use crate::flow::{self, Coverage};

/// Cross-module trust-boundary coverage for a project.
#[must_use]
pub fn trust_boundary_coverage(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    extra_sinks: &[String],
) -> Coverage {
    trust_boundary_coverage_with(project, sources, extra_sinks, &CallModel::EMPTY)
}

/// Cross-module trust-boundary coverage with the project call model.
#[must_use]
pub fn trust_boundary_coverage_with(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    extra_sinks: &[String],
    model: &CallModel,
) -> Coverage {
    trust_boundary_coverage_with_seeds(project, sources, extra_sinks, model, &[])
}

/// Cross-module trust-boundary coverage with the project call model and handler seeds.
#[must_use]
pub fn trust_boundary_coverage_with_seeds(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    extra_sinks: &[String],
    model: &CallModel,
    seeds: &[Vec<HandlerSeed>],
) -> Coverage {
    flow::coverage(project, sources, extra_sinks, model, seeds)
}
