//! The human metrics report, painted for a terminal.

use std::fmt::Write as _;

use plut_report::style::{Role, Theme};

use crate::{FileMetrics, Hotspot, Report, Skipped};

impl Report {
    /// Render the human report. `top` limits the functions shown per file.
    #[must_use]
    pub fn render_human(&self, top: Option<usize>) -> String {
        self.render_human_with(top, Theme::plain())
    }

    /// Render the human report painted for a terminal.
    ///
    /// The text is identical to [`Report::render_human`]; only the colour changes.
    #[must_use]
    pub fn render_human_with(&self, top: Option<usize>, theme: Theme) -> String {
        let mut out = String::new();

        for file in &self.files {
            render_file(&mut out, file, top, theme);
        }
        render_hotspots(&mut out, &self.hotspots, theme);
        render_skipped(&mut out, &self.skipped, theme);
        render_summary(&mut out, self, theme);

        out
    }
}

/// One file: raw lines, maintainability index and its most complex functions.
fn render_file(out: &mut String, file: &FileMetrics, top: Option<usize>, theme: Theme) {
    let label = |name: &str| theme.paint(Role::Accent, false, name);
    let muted = |value: &str| theme.paint(Role::Muted, false, value);

    let _ = writeln!(
        out,
        "{}",
        theme.paint(Role::Strong, true, &file.path.display().to_string())
    );
    let _ = writeln!(
        out,
        "  {}   {} {}   {} {}   {} {}   {} {}   {} {}",
        label("raw"),
        muted("LOC"),
        file.loc,
        muted("SLOC"),
        file.sloc,
        muted("comment"),
        file.comments,
        muted("blank"),
        file.blank,
        muted("LLOC"),
        file.lloc
    );
    let _ = writeln!(
        out,
        "  {}    {:.1} ({})",
        label("mi"),
        file.mi,
        theme.paint(
            rank_role(file.mi_rank.as_str()),
            true,
            file.mi_rank.as_str()
        )
    );

    let mut functions: Vec<&crate::FunctionMetrics> = file.functions.iter().collect();
    functions.sort_by(|left, right| {
        right
            .complexity
            .cmp(&left.complexity)
            .then(left.line.cmp(&right.line))
    });
    if let Some(top) = top {
        functions.truncate(top);
    }

    for function in functions {
        let _ = writeln!(
            out,
            "  {}    {} ({:>2})  {} {:<3}  {} {:<4}  {} {:<4}  {}",
            label("CC"),
            theme.paint(
                rank_role(function.rank.as_str()),
                true,
                function.rank.as_str()
            ),
            function.complexity,
            muted("COG"),
            function.cognitive,
            muted("LEN"),
            function.length,
            muted("line"),
            function.line,
            theme.paint(Role::Muted, false, &function.name)
        );
    }
}

/// The findings behind the hotspots, when they were collected.
fn render_hotspots(out: &mut String, hotspots: &[Hotspot], theme: Theme) {
    if hotspots.is_empty() {
        return;
    }

    let _ = writeln!(out, "{}", theme.paint(Role::Strong, true, "hotspots"));
    for hotspot in hotspots {
        let _ = writeln!(
            out,
            "  {:>4}  {}e {}w {}i  {} {}  {}",
            theme.paint(Role::Strong, true, &hotspot.score.to_string()),
            theme.paint(Role::Err, true, &hotspot.errors.to_string()),
            theme.paint(Role::Warn, true, &hotspot.warnings.to_string()),
            theme.paint(Role::Info, true, &hotspot.info.to_string()),
            theme.paint(Role::Muted, false, "max CC"),
            hotspot.max_complexity,
            theme.paint(Role::Muted, false, &hotspot.path.display().to_string())
        );
    }
}

/// Files that could not be measured, with the reason.
fn render_skipped(out: &mut String, skipped: &[Skipped], theme: Theme) {
    for file in skipped {
        let _ = writeln!(
            out,
            "{} {}: {}",
            theme.paint(Role::Warn, true, "skipped"),
            theme.paint(Role::Muted, false, &file.path.display().to_string()),
            file.reason
        );
    }
}

/// The one line after the files.
fn render_summary(out: &mut String, report: &Report, theme: Theme) {
    let summary = report.summary();
    let worst = summary.worst_rank.map_or("-", |rank| rank.as_str());
    let _ = writeln!(
        out,
        "{} files, {} functions, max {} ({}), max cognitive {}, average {}",
        theme.paint(Role::Strong, true, &summary.files.to_string()),
        theme.paint(Role::Strong, true, &summary.functions.to_string()),
        theme.paint(Role::Strong, true, &summary.max_complexity.to_string()),
        theme.paint(rank_role(worst), true, worst),
        theme.paint(Role::Strong, true, &summary.max_cognitive.to_string()),
        theme.paint(Role::Strong, true, &summary.average_complexity.to_string())
    );
}

/// The colour a Radon rank is drawn in.
fn rank_role(rank: &str) -> Role {
    match rank {
        "A" => Role::Accent,
        "B" => Role::Warn,
        _ => Role::Err,
    }
}
