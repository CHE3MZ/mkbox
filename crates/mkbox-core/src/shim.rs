//! Resolve a typed command into something the operating system can launch.
//!
//! On Windows, `CreateProcess` only starts executables. Package managers such as
//! npm and Scoop often install `.cmd` or `.ps1` shims instead, so a bare name
//! needs PATHEXT lookup and an interpreter wrapper. On Unix, resolving a bare
//! name to an absolute path keeps the command findable when the sandbox clears
//! or replaces `PATH`.

use std::ffi::OsStr;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

/// A program and its arguments after shim resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedCommand {
    /// The executable to start, including an interpreter when a shim is wrapped.
    pub program: String,
    /// Arguments for `program`.
    pub args: Vec<String>,
    /// A verbatim Windows command line for `cmd.exe` shims.
    ///
    /// When set, callers pass this as `lpCommandLine` and `program` as
    /// `lpApplicationName` instead of building a command line from `args`.
    pub command_line: Option<String>,
}

/// Resolve `program` using the current process environment.
#[must_use]
pub fn resolve_command(program: &str, args: &[String]) -> ResolvedCommand {
    #[cfg(windows)]
    {
        let paths = std::env::var_os("PATH").unwrap_or_default();
        let pathext =
            std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD;.PS1".to_owned());
        resolve_windows(program, args, &paths, &pathext)
    }
    #[cfg(unix)]
    {
        resolve_unix(program, args, &std::env::var_os("PATH").unwrap_or_default())
    }
}

/// Resolve a bare name or path against explicit search paths.
///
/// On Windows `pathext` is the semicolon separated extension list used by the
/// shell. On Unix it is ignored.
#[must_use]
pub fn resolve_in_path(
    program: &str,
    args: &[String],
    paths: &OsStr,
    pathext: &str,
) -> ResolvedCommand {
    #[cfg(windows)]
    {
        resolve_windows(program, args, paths, pathext)
    }
    #[cfg(unix)]
    {
        let _ = pathext;
        resolve_unix(program, args, paths)
    }
}

#[cfg(unix)]
fn resolve_unix(program: &str, args: &[String], paths: &OsStr) -> ResolvedCommand {
    let unchanged = ResolvedCommand {
        program: program.to_owned(),
        args: args.to_vec(),
        command_line: None,
    };
    if program.contains('/') {
        return unchanged;
    }
    for dir in std::env::split_paths(paths) {
        let candidate = dir.join(program);
        if executable_file(&candidate) {
            return ResolvedCommand {
                program: candidate.to_string_lossy().into_owned(),
                args: args.to_vec(),
                command_line: None,
            };
        }
    }
    unchanged
}

#[cfg(unix)]
fn executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(windows)]
fn resolve_windows(
    program: &str,
    args: &[String],
    paths: &OsStr,
    pathext: &str,
) -> ResolvedCommand {
    let unchanged = ResolvedCommand {
        program: program.to_owned(),
        args: args.to_vec(),
        command_line: None,
    };
    let extensions = pathext
        .split(';')
        .map(str::trim)
        .filter(|ext| ext.starts_with('.'))
        .collect::<Vec<_>>();

    let candidate = if has_separator(program) {
        let path = Path::new(program);
        if path.is_file() {
            Some(path.to_path_buf())
        } else {
            extensions
                .iter()
                .map(|ext| PathBuf::from(format!("{program}{ext}")))
                .find(|candidate| candidate.is_file())
        }
    } else {
        let mut dirs = Vec::new();
        if let Some(exe_dir) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
        {
            dirs.push(exe_dir);
        }
        if let Ok(cwd) = std::env::current_dir() {
            dirs.push(cwd);
        }
        dirs.extend(std::env::split_paths(paths));
        find_in_dirs(program, &dirs, &extensions)
    };

    match candidate {
        Some(path) => wrap_if_shim(&path, args),
        None => unchanged,
    }
}

#[cfg(windows)]
fn has_separator(program: &str) -> bool {
    program.contains(['\\', '/', ':'])
}

#[cfg(windows)]
fn find_in_dirs(program: &str, dirs: &[PathBuf], extensions: &[&str]) -> Option<PathBuf> {
    for dir in dirs {
        if program.contains('.') {
            let exact = dir.join(program);
            if exact.is_file() {
                return Some(exact);
            }
        }
        for ext in extensions {
            let candidate = dir.join(format!("{program}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(windows)]
fn wrap_if_shim(path: &Path, args: &[String]) -> ResolvedCommand {
    let full = absolute_path(path);
    let extension = full
        .extension()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    match extension.as_str() {
        "cmd" | "bat" => wrap_cmd(&full, args),
        "ps1" => wrap_powershell(&full, args),
        _ => ResolvedCommand {
            program: full.to_string_lossy().into_owned(),
            args: args.to_vec(),
            command_line: None,
        },
    }
}

#[cfg(windows)]
fn absolute_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    let plain = Path::new(text.strip_prefix(r"\\?\").unwrap_or(&text));
    if plain.is_absolute() {
        plain.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(plain)
    }
}

#[cfg(windows)]
fn system32() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
        .join("System32")
}

#[cfg(windows)]
fn wrap_cmd(shim: &Path, args: &[String]) -> ResolvedCommand {
    let mut inner = format!("\"{}\"", shim.display());
    for arg in args {
        inner.push(' ');
        inner.push_str(&cmd_quote(arg));
    }
    let cmd = system32().join("cmd.exe");
    ResolvedCommand {
        program: cmd.to_string_lossy().into_owned(),
        args: Vec::new(),
        command_line: Some(format!("\"{}\" /d /s /c \"{inner}\"", cmd.display())),
    }
}

#[cfg(windows)]
fn cmd_quote(value: &str) -> String {
    if !value.is_empty() && !value.contains([' ', '\t', '"']) {
        return value.to_owned();
    }
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[cfg(windows)]
fn wrap_powershell(shim: &Path, args: &[String]) -> ResolvedCommand {
    let powershell = system32()
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let mut wrapped = vec![
        "-NoProfile".to_owned(),
        "-ExecutionPolicy".to_owned(),
        "Bypass".to_owned(),
        "-File".to_owned(),
        shim.display().to_string(),
    ];
    wrapped.extend(args.iter().cloned());
    ResolvedCommand {
        program: powershell.to_string_lossy().into_owned(),
        args: wrapped,
        command_line: None,
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_in_path;

    #[cfg(unix)]
    #[test]
    fn a_bare_unix_name_resolves_to_an_executable_path() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("mkbox-stub");
        std::fs::write(&path, "#!/bin/sh\n").expect("write stub");
        let mut permissions = std::fs::metadata(&path).expect("metadata").permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&path, permissions).expect("chmod");

        let args = vec!["-v".to_owned()];
        let resolved = resolve_in_path("mkbox-stub", &args, dir.path().as_os_str(), "");
        assert_eq!(resolved.program, path.to_string_lossy());
        assert_eq!(resolved.args, args);
        assert_eq!(resolved.command_line, None);
    }

    #[cfg(unix)]
    #[test]
    fn a_unix_path_stays_relative() {
        let resolved = resolve_in_path("./mkbox-stub", &[], std::ffi::OsStr::new(""), "");
        assert_eq!(resolved.program, "./mkbox-stub");
    }

    #[cfg(windows)]
    #[test]
    fn a_cmd_shim_is_wrapped_with_cmd_exe() {
        let dir = tempfile::tempdir().expect("temp dir");
        let shim = dir.path().join("tool.cmd");
        std::fs::write(&shim, "@echo off\n").expect("write shim");
        let args = vec!["--flag".to_owned(), "two words".to_owned()];
        let resolved =
            resolve_in_path("tool", &args, dir.path().as_os_str(), ".COM;.EXE;.BAT;.CMD");
        assert!(
            resolved.program.ends_with("cmd.exe"),
            "{:?}",
            resolved.program
        );
        assert_eq!(resolved.args, Vec::<String>::new());
        let line = resolved.command_line.expect("cmd command line");
        assert!(line.contains("/d /s /c"), "{line}");
        assert!(line.to_ascii_lowercase().contains("tool.cmd"), "{line}");
        assert!(line.contains("\"two words\""), "{line}");
    }

    #[cfg(windows)]
    #[test]
    fn a_powershell_shim_is_wrapped_with_powershell() {
        let dir = tempfile::tempdir().expect("temp dir");
        let shim = dir.path().join("tool.ps1");
        std::fs::write(&shim, "Write-Host hi\n").expect("write shim");
        let resolved = resolve_in_path(
            "tool",
            &["-x".to_owned()],
            dir.path().as_os_str(),
            ".COM;.EXE;.BAT;.CMD;.PS1",
        );
        assert!(
            resolved.program.ends_with("powershell.exe"),
            "{:?}",
            resolved.program
        );
        assert!(resolved.args.contains(&"-File".to_owned()));
        assert!(resolved.args.contains(&"-x".to_owned()));
        assert_eq!(resolved.command_line, None);
    }

    #[cfg(windows)]
    #[test]
    fn an_extensionless_shim_resolves_through_pathext() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("tool"), "#!/bin/sh\n").expect("write shim");
        std::fs::write(dir.path().join("tool.cmd"), "@echo off\n").expect("write cmd");
        let resolved = resolve_in_path("tool", &[], dir.path().as_os_str(), ".COM;.EXE;.BAT;.CMD");
        assert!(resolved.command_line.is_some());
    }

    #[cfg(windows)]
    #[test]
    fn an_exe_wins_over_a_cmd_shim() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("tool.exe"), "binary").expect("write exe");
        std::fs::write(dir.path().join("tool.cmd"), "@echo off\n").expect("write cmd");
        let resolved = resolve_in_path("tool", &[], dir.path().as_os_str(), ".EXE;.CMD");
        assert!(
            resolved.program.to_ascii_lowercase().ends_with("tool.exe"),
            "{:?}",
            resolved.program
        );
        assert_eq!(resolved.command_line, None);
    }
}
