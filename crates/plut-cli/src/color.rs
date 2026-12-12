//! Colour for the command-line output.
//!
//! Everything a person reads goes through anstream, which strips the escapes in a
//! pipe and adapts them to the Windows console, so the same painted string is safe
//! everywhere. Machine formats (JSON, SARIF, Markdown) never pass through here.

use std::io::Write;
use std::sync::OnceLock;

use plut_report::style::{Role, Theme};

static THEME: OnceLock<Theme> = OnceLock::new();

/// The theme for standard output, resolved once.
pub(crate) fn theme() -> Theme {
    *THEME.get_or_init(|| {
        let choice = anstream::AutoStream::choice(&std::io::stdout());
        Theme::new(choice != anstream::ColorChoice::Never)
    })
}

/// Write text to standard output without a trailing newline.
pub(crate) fn text(args: std::fmt::Arguments<'_>) {
    let _ = write!(anstream::stdout(), "{args}");
}

/// Print one line to standard output.
pub(crate) fn line(args: std::fmt::Arguments<'_>) {
    let _ = writeln!(anstream::stdout(), "{args}");
}

/// Print one line to standard error.
pub(crate) fn error(args: std::fmt::Arguments<'_>) {
    let _ = writeln!(anstream::stderr(), "{args}");
}

/// The role a severity name is drawn in.
pub(crate) fn severity_role(name: &str) -> Role {
    match name {
        "error" => Role::Err,
        "info" => Role::Info,
        _ => Role::Warn,
    }
}

/// Print one error line with the command prefix.
pub(crate) fn report_error(message: impl std::fmt::Display) {
    errln!("{} {message}", theme().paint(Role::Err, true, "plut:"));
}

/// Print one note line with the command prefix.
pub(crate) fn report_note(message: impl std::fmt::Display) {
    errln!("{} {message}", theme().paint(Role::Muted, false, "plut:"));
}

/// Print a line to standard output through the terminal-aware stream.
macro_rules! outln {
    ($($arg:tt)*) => { $crate::color::line(format_args!($($arg)*)) };
}

/// Print a line to standard error through the terminal-aware stream.
macro_rules! errln {
    ($($arg:tt)*) => { $crate::color::error(format_args!($($arg)*)) };
}

pub(crate) use {errln, outln};
