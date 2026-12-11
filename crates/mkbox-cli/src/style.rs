//! Terminal color selection shared by the help screen and the notices.
//!
//! Colors follow the terminal: the exact 24 bit value where true color is
//! supported, the nearest indexed color on terminals that stop at 256, and no
//! escapes at all when color is off or the stream is not a terminal.

use anstyle::{Ansi256Color, AnsiColor, Color, RgbColor, Style};

/// How much color the terminal can show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    None,
    Indexed,
    Truecolor,
}

/// Detect how much color the terminal can show.
pub fn level() -> Level {
    let enabled = if anstyle_query::no_color() {
        false
    } else if anstyle_query::clicolor_force() {
        true
    } else {
        anstyle_query::clicolor().unwrap_or_else(anstyle_query::term_supports_color)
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

/// A 24 bit color with its nearest indexed fallback.
pub fn color(level: Level, rgb: (u8, u8, u8), indexed: u8) -> Style {
    match level {
        Level::None => Style::new(),
        Level::Indexed => Style::new().fg_color(Some(Color::Ansi256(Ansi256Color(indexed)))),
        Level::Truecolor => Style::new().fg_color(Some(Color::Rgb(RgbColor(rgb.0, rgb.1, rgb.2)))),
    }
}

/// A basic ANSI color, for the semantic notice colors.
pub fn basic(level: Level, color: AnsiColor) -> Style {
    match level {
        Level::None => Style::new(),
        _ => Style::new().fg_color(Some(Color::Ansi(color))),
    }
}

/// Bold white, for the `mkbox:` brand.
pub fn white_bold(level: Level) -> Style {
    match level {
        Level::None => Style::new(),
        _ => Style::new()
            .bold()
            .fg_color(Some(Color::Ansi(AnsiColor::White))),
    }
}

/// Wrap `text` in `style`, or return it unchanged when the style is plain.
pub fn paint(style: Style, text: &str) -> String {
    if style.is_plain() {
        text.to_owned()
    } else {
        format!("{}{text}{}", style.render(), style.render_reset())
    }
}

#[cfg(test)]
mod tests {
    use anstyle::AnsiColor;

    use super::{Level, basic, color, paint};

    #[test]
    fn no_color_stays_plain() {
        assert!(color(Level::None, (1, 2, 3), 10).is_plain());
        assert!(basic(Level::None, AnsiColor::BrightRed).is_plain());
        assert_eq!(paint(color(Level::None, (1, 2, 3), 10), "x"), "x");
    }

    #[test]
    fn indexed_and_truecolor_pick_their_forms() {
        let indexed = paint(color(Level::Indexed, (0x29, 0xB9, 0xDD), 38), "x");
        assert!(indexed.contains("38;5;38"), "{indexed:?}");
        let truecolor = paint(color(Level::Truecolor, (0x29, 0xB9, 0xDD), 38), "x");
        assert!(truecolor.contains("38;2;41;185;221"), "{truecolor:?}");
    }
}
