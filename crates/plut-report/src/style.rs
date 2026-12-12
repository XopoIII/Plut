//! Terminal styling for the human output.
//!
//! A role says what a piece of text means; the theme turns it into a colour for the
//! terminal that is attached. Whether colour is used at all is decided at the edge by
//! `anstream`, which also handles `NO_COLOR`, a pipe and the Windows console, so nothing
//! here has to guess.

use std::env;

use anstyle::{Ansi256Color, AnsiColor, Color, RgbColor, Style};

use plut_core::Severity;

/// What a piece of text is for, not what colour it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Normal text.
    Text,
    /// Emphasised text: a count, a label.
    Strong,
    /// The product accent: Plut blue.
    Accent,
    /// Something that needs attention.
    Warn,
    /// Something that failed.
    Err,
    /// Informational detail.
    Info,
    /// Secondary text: paths, hints, the words around a number.
    Muted,
    /// Decoration only: timing, zero counts.
    Faint,
}

impl Role {
    /// The role a finding severity is drawn in.
    #[must_use]
    pub const fn of_severity(severity: Severity) -> Role {
        match severity {
            Severity::Error => Role::Err,
            Severity::Warning => Role::Warn,
            Severity::Info => Role::Info,
        }
    }
}

/// One colour written for three terminals.
#[derive(Debug, Clone, Copy)]
struct Tone {
    /// 24-bit colour.
    rgb: (u8, u8, u8),
    /// Index in the 256-colour palette.
    index: u8,
    /// The sixteen-colour palette.
    basic: AnsiColor,
}

const ACCENT_DARK: Tone = Tone {
    rgb: (79, 143, 192),
    index: 74,
    basic: AnsiColor::Blue,
};
const ACCENT_LIGHT: Tone = Tone {
    rgb: (47, 111, 168),
    index: 25,
    basic: AnsiColor::Blue,
};
const WARN: Tone = Tone {
    rgb: (255, 175, 0),
    index: 214,
    basic: AnsiColor::Yellow,
};
const ERR: Tone = Tone {
    rgb: (255, 95, 95),
    index: 203,
    basic: AnsiColor::Red,
};
const INFO: Tone = Tone {
    rgb: (86, 182, 194),
    index: 80,
    basic: AnsiColor::Cyan,
};
const MUTED_DARK: Tone = Tone {
    rgb: (176, 176, 176),
    index: 250,
    basic: AnsiColor::White,
};
const MUTED_LIGHT: Tone = Tone {
    rgb: (88, 88, 88),
    index: 240,
    basic: AnsiColor::Black,
};
const FAINT_DARK: Tone = Tone {
    rgb: (110, 110, 110),
    index: 243,
    basic: AnsiColor::BrightBlack,
};
const FAINT_LIGHT: Tone = Tone {
    rgb: (140, 140, 140),
    index: 245,
    basic: AnsiColor::BrightBlack,
};

/// How many colours the attached terminal can show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Depth {
    /// No escape sequences at all.
    None,
    /// The sixteen ANSI colours.
    Basic,
    /// The 256-colour palette.
    X256,
    /// 24-bit colour.
    True,
}

/// Colour resolved for the attached terminal.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    depth: Depth,
    light: bool,
}

impl Theme {
    /// A theme with no escape codes at all, for tests and for a log file.
    #[must_use]
    pub const fn plain() -> Theme {
        Theme {
            depth: Depth::None,
            light: false,
        }
    }

    /// The theme the terminal can render, or a plain one when colour is off.
    #[must_use]
    pub fn new(color: bool) -> Theme {
        Theme {
            depth: if color { depth() } else { Depth::None },
            light: light_background(),
        }
    }

    /// Paints `text` in `role`, with no escape codes when colour is off.
    #[must_use]
    pub fn paint(self, role: Role, bold: bool, text: &str) -> String {
        let style = self.style(role, bold);
        format!("{}{text}{}", style.render(), style.render_reset())
    }

    /// The style for a role, empty when the terminal gets no escape codes.
    fn style(self, role: Role, bold: bool) -> Style {
        if self.depth == Depth::None {
            return Style::new();
        }
        let mut style = Style::new();
        if bold || role == Role::Strong {
            style = style.bold();
        }
        match role {
            Role::Text | Role::Strong => {}
            _ => style = style.fg_color(Some(self.color(tone_role(role, self.light)))),
        }
        style
    }

    /// The foreground colour of one tone at this depth.
    fn color(self, tone: Tone) -> Color {
        match self.depth {
            Depth::True => Color::Rgb(RgbColor(tone.rgb.0, tone.rgb.1, tone.rgb.2)),
            Depth::X256 => Color::Ansi256(Ansi256Color(tone.index)),
            Depth::Basic | Depth::None => Color::Ansi(tone.basic),
        }
    }
}

/// Maps a role to its tone.
fn tone_role(role: Role, light: bool) -> Tone {
    match role {
        Role::Accent => {
            if light {
                ACCENT_LIGHT
            } else {
                ACCENT_DARK
            }
        }
        Role::Warn => WARN,
        Role::Err => ERR,
        Role::Info => INFO,
        Role::Faint => {
            if light {
                FAINT_LIGHT
            } else {
                FAINT_DARK
            }
        }
        Role::Text | Role::Strong | Role::Muted => {
            if light {
                MUTED_LIGHT
            } else {
                MUTED_DARK
            }
        }
    }
}

/// The colour depth from the environment the terminal sets.
///
/// On Windows the classic console reports nothing useful here, so it gets the
/// sixteen-colour palette, which is exactly what the console can draw.
fn depth() -> Depth {
    let term = env::var("TERM").unwrap_or_default();
    if term == "dumb" {
        return Depth::None;
    }
    let true_color = env::var("COLORTERM").is_ok_and(|value| {
        let value = value.to_ascii_lowercase();
        value.contains("truecolor") || value.contains("24bit")
    });
    if true_color {
        Depth::True
    } else if term.contains("256") {
        Depth::X256
    } else {
        Depth::Basic
    }
}

/// True when the terminal background looks light, so the accent darkens.
fn light_background() -> bool {
    // The most portable hint: xterm sets `COLORFGBG=fg;bg`, and a background
    // above seven is a light one.
    env::var("COLORFGBG")
        .ok()
        .and_then(|value| value.rsplit(';').next()?.parse::<u8>().ok())
        .is_some_and(|background| background >= 7)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_theme_adds_no_escape_codes() {
        let theme = Theme::plain();
        assert_eq!(theme.paint(Role::Err, true, "error"), "error");
        assert_eq!(theme.paint(Role::Accent, false, "GB101"), "GB101");
    }

    #[test]
    fn the_accent_uses_the_blue_index_at_256_colours() {
        let theme = Theme {
            depth: Depth::X256,
            light: false,
        };
        assert_eq!(
            theme.paint(Role::Accent, true, "GB101"),
            "\x1b[1m\x1b[38;5;74mGB101\x1b[0m"
        );
    }

    #[test]
    fn a_basic_terminal_gets_the_sixteen_colour_palette() {
        let theme = Theme {
            depth: Depth::Basic,
            light: false,
        };
        assert_eq!(theme.paint(Role::Err, false, "x"), "\x1b[31mx\x1b[0m");
    }

    #[test]
    fn a_light_background_darkens_the_accent() {
        let theme = Theme {
            depth: Depth::X256,
            light: true,
        };
        assert_eq!(
            theme.paint(Role::Accent, false, "x"),
            "\x1b[38;5;25mx\x1b[0m"
        );
    }
}
