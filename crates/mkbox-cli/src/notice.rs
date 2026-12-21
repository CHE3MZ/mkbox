//! Colored one line notices on standard error.
//!
//! A notice reads `mkbox: (level) message`. `mkbox:` is white and the level
//! word is colored: blue for info, yellow for warning, red for error, green for
//! success. Every level picks its color from the shared [`crate::style::Theme`],
//! so notices and the rest of the CLI read as one voice.

use std::io::Write as _;

use anstyle::Style;

use crate::style::{self, Level, Theme};

/// How serious a notice is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    Info,
    Warning,
    Error,
    #[cfg(windows)]
    Success,
}

impl Notice {
    /// Print `message` on standard error with this notice's tag.
    pub fn emit(self, message: &str) {
        let level = style::stderr_level();
        let line = self.render(level, message);
        #[cfg(windows)]
        if level != Level::None {
            let _ = anstyle_query::windows::enable_ansi_colors();
        }
        let _ = writeln!(std::io::stderr(), "{line}");
    }

    fn word(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            #[cfg(windows)]
            Self::Success => "success",
        }
    }

    fn style(self, theme: &Theme) -> Style {
        match self {
            Self::Info => theme.info,
            Self::Warning => theme.warning,
            Self::Error => theme.error,
            #[cfg(windows)]
            Self::Success => theme.success,
        }
    }

    fn render(self, level: Level, message: &str) -> String {
        let theme = Theme::new(level);
        let brand = style::paint(theme.brand, "mkbox:");
        let tag = style::paint(self.style(&theme), &format!("({})", self.word()));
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
        #[cfg(windows)]
        assert_eq!(
            Notice::Success.render(Level::None, "done"),
            "mkbox: (success) done"
        );
    }

    #[test]
    fn a_colored_notice_adds_escapes() {
        let line = Notice::Warning.render(Level::Truecolor, "careful");
        assert!(line.contains('\u{1b}'), "{line:?}");
        assert!(line.contains("(warning)"), "{line:?}");
    }
}
