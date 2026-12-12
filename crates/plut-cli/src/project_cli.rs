//! Project status lines for `--verbose` and `--print-context`.

use plut_core::{Project, RunContext, Target};
use plut_report::style::Role;

use crate::color::{outln, theme};

/// Print the model, contexts, generated count, rule count and targets.
pub(crate) fn print_model(project: &Project, targets: &[Target]) {
    let theme = theme();
    let label = |name: &str| theme.paint(Role::Muted, false, name);
    outln!("{} {}", label("model:"), project.model.describe());
    let counts = project.context_counts();
    outln!(
        "{} server {}, client {}, shared {}, unknown {}",
        label("contexts:"),
        counts[0],
        counts[1],
        counts[2],
        counts[3]
    );
    outln!(
        "{} {}",
        label("targets:"),
        targets
            .iter()
            .map(|target| target.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    if project.generated > 0 {
        outln!(
            "{} {} files not analyzed",
            label("generated:"),
            theme.paint(Role::Warn, false, &project.generated.to_string())
        );
    }
    outln!(
        "{} {} (engine {}), taint {}",
        label("rules:"),
        plut_rules::registry().len(),
        env!("CARGO_PKG_VERSION"),
        plut_taint::VERSION
    );
}

/// Print each file's run context.
pub(crate) fn print_context(project: &Project) {
    let theme = theme();
    let width = project
        .files
        .iter()
        .map(|file| file.relative.to_string_lossy().chars().count())
        .max()
        .unwrap_or(0);

    for file in &project.files {
        let relative = file.relative.to_string_lossy();
        let instance = if file.instance_path.is_empty() {
            "-"
        } else {
            file.instance_path.as_str()
        };
        let context = format!("{:<7}", file.run_context.as_str());
        outln!(
            "{} {}  {}",
            theme.paint(context_role(file.run_context), false, &context),
            theme.paint(Role::Text, false, &format!("{relative:<width$}")),
            theme.paint(Role::Muted, false, instance)
        );
    }
}

/// The colour a run context is drawn in.
fn context_role(context: RunContext) -> Role {
    match context {
        RunContext::Server => Role::Accent,
        RunContext::Client => Role::Info,
        RunContext::Shared => Role::Warn,
        RunContext::Unknown => Role::Faint,
    }
}
