//! The color theme shared by every part of the CLI.
//!
//! Colors follow the terminal: the exact 24 bit value where true color is
//! supported, the nearest indexed color on terminals that stop at 256, and no
//! escapes at all when color is off or the stream is not a terminal. Every
//! element that carries color picks a role from [`Theme`], so headings, values,
//! notices, and messages read the same across the whole CLI.

use std::io::IsTerminal;
use std::sync::OnceLock;

use anstyle::{Ansi256Color, Color, RgbColor, Style};
use clap::ValueEnum;

/// When the CLI should emit color.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    /// Color when stdout or stderr is a terminal.
    #[default]
    Auto,
    /// Always color output.
    Always,
    /// Never color output.
    Never,
}

static COLOR_CHOICE: OnceLock<ColorChoice> = OnceLock::new();

/// Set the color choice for the whole process before rendering anything.
pub fn set_color(choice: ColorChoice) {
    let _ = COLOR_CHOICE.set(choice);
}

/// The color choice for this process.
#[must_use]
pub fn color_choice() -> ColorChoice {
    COLOR_CHOICE.get().copied().unwrap_or_default()
}

/// How much color the terminal can show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    None,
    Indexed,
    Truecolor,
}

/// One 24 bit color with its nearest indexed fallback.
type Role = ((u8, u8, u8), u8);

const WHITE: Role = ((0xFF, 0xFF, 0xFF), 231);
const TITLE: Role = ((0xE4, 0xE4, 0xE4), 254);
const GREEN: Role = ((0x23, 0xCF, 0x8A), 42);
const ACCENT: Role = ((0x29, 0xB9, 0xDD), 38);
const MUTED: Role = ((0xA8, 0xA8, 0xA8), 248);
const INFO: Role = ((0x58, 0xA6, 0xFF), 75);
const WARNING: Role = ((0xE3, 0xB3, 0x41), 179);
const ERROR: Role = ((0xF8, 0x51, 0x49), 203);

/// The color roles the CLI uses.
#[derive(Clone, Copy, Debug)]
pub struct Theme {
    /// The `mkbox:` prefix on a notice.
    pub brand: Style,
    /// A top level title.
    pub title: Style,
    /// A value, path, flag, or placeholder.
    pub accent: Style,
    /// A secondary key or hint.
    pub muted: Style,
    /// An informational notice.
    pub info: Style,
    /// A warning notice.
    pub warning: Style,
    /// An error notice.
    pub error: Style,
    /// A success message.
    pub success: Style,
}

impl Theme {
    /// Build the theme for a color level.
    #[must_use]
    pub fn new(level: Level) -> Self {
        Self {
            brand: role(level, WHITE),
            title: role(level, TITLE),
            accent: role(level, ACCENT),
            muted: role(level, MUTED),
            info: role(level, INFO),
            warning: role(level, WARNING),
            error: role(level, ERROR),
            success: role(level, GREEN),
        }
    }

    /// A `key: value` line with the key muted and the value accented.
    #[must_use]
    pub fn field(&self, key: &str, value: &str) -> String {
        format!("{}: {}", paint(self.muted, key), paint(self.accent, value))
    }
}

/// The color level for standard output.
#[must_use]
pub fn stdout_level() -> Level {
    stream_level(std::io::stdout().is_terminal())
}

/// The color level for standard error.
#[must_use]
pub fn stderr_level() -> Level {
    stream_level(std::io::stderr().is_terminal())
}

/// Wrap `text` in `style`, or return it unchanged when the style is plain.
#[must_use]
pub fn paint(style: Style, text: &str) -> String {
    if style.is_plain() {
        text.to_owned()
    } else {
        format!("{}{text}{}", style.render(), style.render_reset())
    }
}

fn stream_level(is_terminal: bool) -> Level {
    match color_choice() {
        ColorChoice::Never => return Level::None,
        ColorChoice::Always => {
            return if anstyle_query::truecolor() {
                Level::Truecolor
            } else {
                Level::Indexed
            };
        }
        ColorChoice::Auto => {}
    }
    let enabled = if anstyle_query::no_color() {
        false
    } else if anstyle_query::clicolor_force() {
        true
    } else {
        anstyle_query::clicolor()
            .unwrap_or_else(|| is_terminal && anstyle_query::term_supports_color())
    };
    if !enabled {
        return Level::None;
    }
    if anstyle_query::truecolor() {
        Level::Truecolor
    } else {
        Level::Indexed
    }
}

fn role(level: Level, (rgb, indexed): Role) -> Style {
    match level {
        Level::None => Style::new(),
        Level::Indexed => Style::new().fg_color(Some(Color::Ansi256(Ansi256Color(indexed)))),
        Level::Truecolor => Style::new().fg_color(Some(Color::Rgb(RgbColor(rgb.0, rgb.1, rgb.2)))),
    }
}

#[cfg(test)]
mod tests {
    use super::{Level, Theme, paint};

    #[test]
    fn no_color_stays_plain() {
        let theme = Theme::new(Level::None);
        assert!(theme.accent.is_plain());
        assert!(theme.brand.is_plain());
        assert_eq!(paint(theme.title, "x"), "x");
        assert_eq!(theme.field("k", "v"), "k: v");
    }

    #[test]
    fn indexed_and_truecolor_pick_their_forms() {
        let indexed = paint(Theme::new(Level::Indexed).accent, "x");
        assert!(indexed.contains("38;5;38"), "{indexed:?}");
        let truecolor = paint(Theme::new(Level::Truecolor).accent, "x");
        assert!(truecolor.contains("38;2;41;185;221"), "{truecolor:?}");
    }
}
