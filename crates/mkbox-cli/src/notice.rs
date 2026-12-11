//! Colored one line notices on standard error.
//!
//! A notice reads `mkbox: (level) message`. `mkbox:` is bold white and the level
//! word is colored: blue for info, yellow for warning, red for error. The level
//! colors are the basic ANSI names, so they render on any terminal with color.

use std::io::{IsTerminal, Write as _};

use anstyle::AnsiColor;

use crate::style::{self, Level};

/// How serious a notice is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    Info,
    Warning,
    Error,
}

impl Notice {
    /// Print `message` on standard error with this notice's tag.
    pub fn emit(self, message: &str) {
        let level = style::level();
        let color = level != Level::None
            && (anstyle_query::clicolor_force() || std::io::stderr().is_terminal());
        let line = self.render(if color { level } else { Level::None }, message);
        #[cfg(windows)]
        if color {
            let _ = anstyle_query::windows::enable_ansi_colors();
        }
        let _ = writeln!(std::io::stderr(), "{line}");
    }

    fn word(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    fn color(self) -> AnsiColor {
        match self {
            Self::Info => AnsiColor::BrightBlue,
            Self::Warning => AnsiColor::BrightYellow,
            Self::Error => AnsiColor::BrightRed,
        }
    }

    fn render(self, level: Level, message: &str) -> String {
        let brand = style::paint(style::white_bold(level), "mkbox:");
        let tag = style::paint(
            style::basic(level, self.color()),
            &format!("({})", self.word()),
        );
        format!("{brand} {tag} {message}")
    }
}

#[cfg(test)]
mod tests {
    use super::Notice;
    use crate::style::Level;

    #[test]
    fn a_plain_notice_names_its_level() {
        assert_eq!(
            Notice::Info.render(Level::None, "hello"),
            "mkbox: (info) hello"
        );
        assert_eq!(
            Notice::Warning.render(Level::None, "careful"),
            "mkbox: (warning) careful"
        );
        assert_eq!(
            Notice::Error.render(Level::None, "bad"),
            "mkbox: (error) bad"
        );
    }

    #[test]
    fn a_colored_notice_adds_escapes() {
        let line = Notice::Warning.render(Level::Truecolor, "careful");
        assert!(line.contains('\u{1b}'), "{line:?}");
        assert!(line.contains("(warning)"), "{line:?}");
    }
}
