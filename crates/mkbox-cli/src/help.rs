//! Clap styling and the one line description for the CLI.

use clap::builder::Styles;

use crate::style::{Level, Theme};

/// The one line description shown at the top of the help.
pub const ABOUT: &str = "Run commands in a sandbox";

/// Styles for clap's generated help and error output.
#[must_use]
pub fn styles() -> Styles {
    let theme = Theme::new(color_level());
    Styles::styled()
        .header(theme.title)
        .usage(theme.title)
        .literal(theme.accent)
        .placeholder(theme.muted)
        .valid(theme.accent)
        .invalid(theme.error)
        .error(theme.error)
}

fn color_level() -> Level {
    crate::style::stdout_level()
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, ValueEnum};

    use super::super::{BackendArg, Cli};

    #[test]
    fn generated_help_lists_every_backend_and_option() {
        let help = Cli::command().render_long_help().to_string();
        for backend in BackendArg::value_variants() {
            let name = backend
                .to_possible_value()
                .expect("backend value")
                .get_name()
                .to_string();
            assert!(help.contains(&name), "missing backend {name}");
        }
        for flag in [
            "--verbose",
            "--backend",
            "--config",
            "--dir",
            "--id",
            "--pty",
            "--json",
            "--profile",
            "--timeout",
            "--health",
            "--setup",
            "--init",
        ] {
            assert!(help.contains(flag), "missing flag {flag}");
        }
    }
}
