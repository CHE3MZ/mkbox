//! The styled help screen.
//!
//! The screen is built from reusable [`Section`] blocks, so the heading color
//! and the two column row shape live in one place instead of being spelled out
//! per heading. Colors come from [`crate::style`], which picks the exact values
//! for the terminal's color level.

use anstyle::Style;

use crate::style::{self, Level};

/// The one line description shown at the top of the help.
pub const ABOUT: &str = "Run commands in a sandbox";

/// The usage line under the description.
const USAGE: &str = "mkbox [OPTIONS] <COMMAND>...";

/// The exact colors, as 24 bit RGB.
mod rgb {
    pub const TITLE: (u8, u8, u8) = (0xE4, 0xE4, 0xE4);
    pub const HEADING: (u8, u8, u8) = (0x23, 0xCF, 0x8A);
    pub const ACCENT: (u8, u8, u8) = (0x29, 0xB9, 0xDD);
}

/// The nearest 256 color index for each color above, for terminals without true
/// color.
mod indexed {
    pub const TITLE: u8 = 254;
    pub const HEADING: u8 = 42;
    pub const ACCENT: u8 = 38;
}

/// A possible value, shown as `[values: name(default), ...]`.
struct Value {
    name: &'static str,
    default: bool,
}

/// One two column row: the flags on the left, the description on the right.
struct Entry {
    left: &'static str,
    help: &'static str,
    values: &'static [Value],
}

/// A headed block of entries. Every list in the help uses this one shape, so the
/// heading color and the row alignment are shared.
struct Section {
    heading: &'static str,
    entries: &'static [Entry],
}

const OPTIONS: Section = Section {
    heading: "Options",
    entries: &[
        Entry {
            left: "-v, --verbose",
            help: "Show verbose logging text",
            values: &[],
        },
        Entry {
            left: "-b, --backend <BACKEND>",
            help: "Backend for the sandbox",
            values: &[
                Value {
                    name: "auto",
                    default: true,
                },
                Value {
                    name: "bwrap",
                    default: false,
                },
                Value {
                    name: "seatbelt",
                    default: false,
                },
                Value {
                    name: "psec",
                    default: false,
                },
                Value {
                    name: "elevated",
                    default: false,
                },
                Value {
                    name: "restricted",
                    default: false,
                },
            ],
        },
        Entry {
            left: "-c, --config <CONFIG>",
            help: "Path to the config file",
            values: &[],
        },
        Entry {
            left: "-d, --dir <DIR>",
            help: "The working directory for the sandbox",
            values: &[],
        },
        Entry {
            left: "-i, --id <ID>",
            help: "An identifier for this command, used to attribute violations",
            values: &[],
        },
        Entry {
            left: "-P, --pty",
            help: "Run the command under a pseudo terminal",
            values: &[],
        },
        Entry {
            left: "-j, --json",
            help: "Use a JSON output format",
            values: &[],
        },
        Entry {
            left: "-p, --profile <PROFILE>",
            help: "Profile for the sandbox",
            values: &[],
        },
        Entry {
            left: "-t, --timeout <TIMEOUT>",
            help: "Timeout duration in seconds",
            values: &[],
        },
        Entry {
            left: "-h, --help",
            help: "Print help",
            values: &[],
        },
        Entry {
            left: "-V, --version",
            help: "Print version",
            values: &[],
        },
    ],
};

const ACTIONS: Section = Section {
    heading: "Actions",
    entries: &[
        Entry {
            left: "-H, --health",
            help: "Show the OS elevation status and health",
            values: &[],
        },
        Entry {
            left: "-S, --setup <SETUP>",
            help: "Run setups for OS",
            values: &[
                Value {
                    name: "install",
                    default: true,
                },
                Value {
                    name: "uninstall",
                    default: false,
                },
            ],
        },
        Entry {
            left: "-I, --init",
            help: "Create a new mkbox config file",
            values: &[],
        },
    ],
};

const SECTIONS: [&Section; 2] = [&OPTIONS, &ACTIONS];

/// The colors the screen is painted with.
struct Palette {
    title: Style,
    heading: Style,
    accent: Style,
}

impl Palette {
    fn for_level(level: Level) -> Self {
        Self {
            title: style::color(level, rgb::TITLE, indexed::TITLE),
            heading: style::color(level, rgb::HEADING, indexed::HEADING),
            accent: style::color(level, rgb::ACCENT, indexed::ACCENT),
        }
    }

    fn title(&self, text: &str) -> String {
        style::paint(self.title, text)
    }

    fn heading(&self, text: &str) -> String {
        style::paint(self.heading, text)
    }

    fn accent(&self, text: &str) -> String {
        style::paint(self.accent, text)
    }
}

/// Print the help screen to standard output.
pub fn print() {
    let text = render(style::level());
    let mut stdout = anstream::stdout();
    let _ = std::io::Write::write_all(&mut stdout, text.as_bytes());
    let _ = std::io::Write::flush(&mut stdout);
}

fn render(level: Level) -> String {
    let palette = Palette::for_level(level);
    let width = left_width();

    let mut out = String::new();
    out.push_str(&palette.title(ABOUT));
    out.push_str("\n\n");
    out.push_str(&palette.heading("Usage:"));
    out.push(' ');
    out.push_str(USAGE);
    out.push_str("\n\n");
    for (index, section) in SECTIONS.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(&palette.heading(&format!("{}:", section.heading)));
        out.push('\n');
        for entry in section.entries {
            push_row(&mut out, &palette, entry, width);
        }
    }
    out
}

fn left_width() -> usize {
    SECTIONS
        .iter()
        .flat_map(|section| section.entries)
        .map(|entry| entry.left.len())
        .max()
        .unwrap_or(0)
}

fn push_row(out: &mut String, palette: &Palette, entry: &Entry, width: usize) {
    out.push_str("  ");
    out.push_str(&palette.accent(entry.left));
    out.push_str(&" ".repeat(width - entry.left.len()));
    out.push_str("   ");
    out.push_str(entry.help);
    if !entry.values.is_empty() {
        out.push_str(" [values: ");
        for (index, value) in entry.values.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            out.push_str(&palette.accent(value.name));
            if value.default {
                out.push_str(&palette.accent("(default)"));
            }
        }
        out.push(']');
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::{Level, render};

    #[test]
    fn plain_help_matches_the_layout() {
        let text = render(Level::None);
        let expected = "\
Run commands in a sandbox

Usage: mkbox [OPTIONS] <COMMAND>...

Options:
  -v, --verbose             Show verbose logging text
  -b, --backend <BACKEND>   Backend for the sandbox [values: auto(default), bwrap, seatbelt, psec, elevated, restricted]
  -c, --config <CONFIG>     Path to the config file
  -d, --dir <DIR>           The working directory for the sandbox
  -i, --id <ID>             An identifier for this command, used to attribute violations
  -P, --pty                 Run the command under a pseudo terminal
  -j, --json                Use a JSON output format
  -p, --profile <PROFILE>   Profile for the sandbox
  -t, --timeout <TIMEOUT>   Timeout duration in seconds
  -h, --help                Print help
  -V, --version             Print version

Actions:
  -H, --health              Show the OS elevation status and health
  -S, --setup <SETUP>       Run setups for OS [values: install(default), uninstall]
  -I, --init                Create a new mkbox config file
";
        assert_eq!(text, expected);
    }

    #[test]
    fn colored_help_keeps_the_layout() {
        for level in [Level::Indexed, Level::Truecolor] {
            let text = render(level);
            assert!(text.contains('\u{1b}'), "expected escapes at {level:?}");
            assert_eq!(strip_ansi(&text), render(Level::None));
        }
    }

    fn strip_ansi(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars().peekable();
        while let Some(character) = chars.next() {
            if character == '\u{1b}' {
                for next in chars.by_ref() {
                    if next == 'm' {
                        break;
                    }
                }
            } else {
                out.push(character);
            }
        }
        out
    }
}
