//! Shared utilities: errors, validation, logging, formatting and path helpers.

pub mod error;
pub mod format;
pub mod logger;
pub mod validator;
pub mod winpath;

pub use error::{Error, Result};

/// Create a symbolic link (directory or file) for the tests that verify link handling.
/// On Windows this needs the symlink privilege (Developer Mode or an elevated prompt).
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
        if original.is_dir() {
            symlink_dir(original, link)
        } else {
            symlink_file(original, link)
        }
    }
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
