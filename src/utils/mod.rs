//! Shared utilities: errors, validation, logging, formatting and path helpers.

pub mod error;
pub mod format;
pub mod logger;
pub mod validator;
pub mod winpath;

pub use error::{Error, Result};

/// Create a symbolic link (directory or file) for the tests that verify link handling.
/// On Windows this needs the symlink privilege (Developer Mode or an elevated prompt).
/// Create a directory link for tests: a symbolic link where the privilege is available,
/// otherwise (Windows) a junction, which needs no privilege and behaves like a reparse
/// point for every check in this crate.
#[cfg(test)]
pub(crate) fn create_symlink(
    original: &std::path::Path,
    link: &std::path::Path,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(original, link)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        let result = if original.is_dir() {
            symlink_dir(original, link)
        } else {
            symlink_file(original, link)
        };
        if result.is_err() && original.is_dir() {
            return create_junction(original, link);
        }
        result
    }
}

/// Create a junction for tests on Windows. `mklink /J` (a cmd builtin) is tried first,
/// then PowerShell's `New-Item -ItemType Junction`; a failed spawn is retried once with a
/// minimal environment (oversized CI environment blocks can exceed the CreateProcess
/// limit). Every failure lands in the returned error so a skipped test explains itself.
#[cfg(all(test, windows))]
pub(crate) fn create_junction(
    target: &std::path::Path,
    link: &std::path::Path,
) -> std::io::Result<()> {
    fn describe(output: &std::process::Output) -> String {
        let text = [
            String::from_utf8_lossy(&output.stderr).trim(),
            String::from_utf8_lossy(&output.stdout).trim(),
        ]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
        if text.is_empty() {
            output.status.to_string()
        } else {
            format!("{}: {text}", output.status)
        }
    }

    fn try_run(tag: &str, build: impl Fn() -> std::process::Command) -> Result<(), String> {
        match build().output() {
            Ok(output) if output.status.success() => Ok(()),
            Ok(output) => Err(format!("{tag}: {}", describe(&output))),
            Err(spawn_error) => {
                // `Command` is not `Clone` on Windows, so the command is rebuilt.
                let mut minimal = build();
                minimal.env_clear();
                if let Ok(root) = std::env::var("SystemRoot") {
                    minimal.env("SystemRoot", root);
                }
                if let Ok(path) = std::env::var("PATH") {
                    minimal.env("PATH", path);
                }
                match minimal.output() {
                    Ok(output) if output.status.success() => Ok(()),
                    Ok(output) => Err(format!(
                        "{tag}: {spawn_error}; retry with a minimal environment: {}",
                        describe(&output)
                    )),
                    Err(retry_error) => Err(format!(
                        "{tag}: {spawn_error}; minimal retry: {retry_error}"
                    )),
                }
            }
        }
    }

    /// Whether `link` exists and really is a reparse point (guards against a tool
    /// reporting success without having created the junction).
    fn junction_created(link: &std::path::Path) -> bool {
        crate::windows::filesystem::entry_kind(link)
            .map(|kind| kind == crate::windows::filesystem::EntryKind::Link)
            .unwrap_or(false)
    }

    let mut errors: Vec<String> = Vec::new();

    match try_run("mklink", || {
        let mut command = std::process::Command::new("cmd");
        command.args(["/C", "mklink", "/J"]).arg(link).arg(target);
        command
    }) {
        Ok(()) if junction_created(link) => return Ok(()),
        Ok(()) => errors.push("mklink reported success but no reparse point exists".to_string()),
        Err(error) => errors.push(error),
    }

    // `-ErrorAction Stop` matters: a non-terminating cmdlet error would otherwise leave
    // the process exit code at 0 and look like success.
    let script = format!(
        "New-Item -ItemType Junction -Path '{}' -Value '{}' -ErrorAction Stop | Out-Null",
        link.display(),
        target.display()
    );
    match try_run("powershell", || {
        let mut command = std::process::Command::new("powershell");
        command.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
        command
    }) {
        Ok(()) if junction_created(link) => return Ok(()),
        Ok(()) => {
            errors.push("powershell reported success but no reparse point exists".to_string())
        }
        Err(error) => errors.push(error),
    }

    Err(std::io::Error::other(format!(
        "cannot create a junction {} -> {}: {}",
        link.display(),
        target.display(),
        errors.join("; ")
    )))
}

/// Error predicates that are used across layers.
impl Error {
    /// Whether the error denotes a missing registry key/value or file.
    pub fn is_not_found(&self) -> bool {
        match self {
            Error::RegistryNotFound(_) => true,
            Error::Io { source, .. } => source.kind() == std::io::ErrorKind::NotFound,
            Error::Windows { code, .. } => *code == 2 || *code == 3,
            Error::Other(message) => message.contains("not found"),
            _ => false,
        }
    }

    /// Whether the process lacks the rights to perform the operation as-is.
    pub fn requires_elevation(&self) -> bool {
        self.is_access_denied()
    }
}

/// Expand `%NAME%` environment references in a registry string (`REG_EXPAND_SZ`
/// and uninstall commands often contain `%SystemRoot%` or `%ProgramFiles%`).
/// Unknown variables are left untouched. Returns the expanded string plus a flag
/// telling whether anything was expanded.
pub fn expand_env(text: &str) -> (String, bool) {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut expanded = false;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if let Some(end) = text[index + 1..].find('%') {
                let name = &text[index + 1..index + 1 + end];
                let is_name = !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'(' || b == b')')
                    && !name.starts_with(|c: char| c.is_ascii_digit());
                if is_name {
                    if let Ok(value) = std::env::var(name) {
                        out.push_str(&value);
                        expanded = true;
                        index += end + 2;
                        continue;
                    }
                }
            }
        }
        let ch = text[index..]
            .chars()
            .next()
            .expect("index on char boundary");
        out.push(ch);
        index += ch.len_utf8();
    }
    (out, expanded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_known_variables_only() {
        std::env::set_var("DEEP_UNINSTALLER_TEST_VAR", r"C:\Program Files");
        let (text, expanded) = expand_env(r"%DEEP_UNINSTALLER_TEST_VAR%\App\x.exe");
        assert_eq!(text, r"C:\Program Files\App\x.exe");
        assert!(expanded);
        let (text, expanded) = expand_env(r"%UNKNOWN_VARIABLE%\x and %DEEP_UNINSTALLER_TEST_VAR%");
        assert_eq!(text, r"%UNKNOWN_VARIABLE%\x and C:\Program Files");
        assert!(expanded);
        let (text, expanded) = expand_env("100% done, no variables");
        assert_eq!(text, "100% done, no variables");
        assert!(!expanded);
        std::env::remove_var("DEEP_UNINSTALLER_TEST_VAR");
    }

    #[test]
    fn error_predicates() {
        assert!(Error::RegistryNotFound("x".into()).is_not_found());
        assert!(Error::from(std::io::Error::from(std::io::ErrorKind::NotFound)).is_not_found());
        assert!(Error::windows("f", 2, "no").is_not_found());
        assert!(!Error::Cancelled.is_not_found());
        assert!(Error::AccessDenied("k".into()).requires_elevation());
    }
}
