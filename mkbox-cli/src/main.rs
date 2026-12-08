//! The mkbox command line interface.

fn main() {
    print!("{}", banner());
}

/// The first line mkbox prints when it runs.
fn banner() -> String {
    let version = mkbox::VERSION;
    format!("mkbox {version}\n")
}

#[cfg(test)]
mod tests {
    use super::banner;

    #[test]
    fn banner_names_the_tool_and_version() {
        let text = banner();
        assert!(text.starts_with("mkbox "));
        assert!(text.contains(mkbox::VERSION));
    }
}
