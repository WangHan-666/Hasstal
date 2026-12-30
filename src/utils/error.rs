//! Application-wide error type built with `thiserror`.
//!
//! Every fallible operation in the core, storage and Windows layers returns
//! [`Result`]. Errors carry enough context (path, registry key, API function) to be
//! actionable in the UI and in the operation log.

use thiserror::Error;

/// Convenient alias used throughout the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// The single error enum for all non-UI layers.
#[derive(Debug, Error)]
pub enum Error {
    /// File-system failure, annotated with the path that was being touched.
    #[error("I/O error on \"{path}\": {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// Registry API failure, annotated with the root and key.
    #[error("registry error on {root}\\{key}: {message}")]
    Registry {
        root: String,
        key: String,
        message: String,
    },

    /// The requested registry key or value does not exist.
    #[error("registry key or value not found: {0}")]
    RegistryNotFound(String),

    /// Access was denied (insufficient privileges or ACL).
    #[error("access denied: {0}")]
    AccessDenied(String),

    /// A path failed validation (traversal, relative path, wildcards, ...).
    #[error("invalid path \"{0}\"")]
    InvalidPath(String),

    /// A destructive operation was refused by the safety policy.
    #[error("safety policy refused the operation: {0}")]
    Protected(String),

    /// The user cancelled the operation, or the cancellation token was set.
    #[error("operation cancelled")]
    Cancelled,

    /// Not available on this platform, view or build configuration.
    #[error("not supported: {0}")]
    Unsupported(String),

    /// Input failed validation (arguments, identifiers, names).
    #[error("invalid input: {0}")]
    Validation(String),

    /// Process launch / wait / termination failure.
    #[error("process error: {0}")]
    Process(String),

    /// SQLite or migration failure.
    #[error("database error: {0}")]
    Database(String),

    /// JSON (de)serialisation failure.
    #[error("data format error: {0}")]
    Format(String),

    /// Win32 / COM failure, annotated with the calling function.
    #[error("Windows API {function} failed: {message} (code 0x{code:08X})")]
    Windows {
        function: String,
        message: String,
        code: u32,
    },

    /// A service / task / startup component operation failure.
    #[error("system component error: {0}")]
    Component(String),

    /// Anything else that is better described by a free-form message.
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Annotate an I/O error with the path that was being accessed.
    pub fn io(path: impl Into<String>, source: std::io::Error) -> Self {
        Error::Io {
            path: path.into(),
            source,
        }
    }

    /// Build a registry error from a root, a key and a message.
    pub fn registry(root: &str, key: &str, message: impl Into<String>) -> Self {
        Error::Registry {
            root: root.to_string(),
            key: key.to_string(),
            message: message.into(),
        }
    }

    /// Build a Win32 error (used by the Windows layer; `code` is `GetLastError` or HRESULT).
    pub fn windows(function: &str, code: u32, message: impl Into<String>) -> Self {
        Error::Windows {
            function: function.to_string(),
            message: message.into(),
            code,
        }
    }

    /// A free-form validation failure.
    pub fn validation(message: impl Into<String>) -> Self {
        Error::Validation(message.into())
    }

    /// Whether the error is caused by a cancellation token.
    pub fn is_cancelled(&self) -> bool {
        matches!(self, Error::Cancelled)
    }

    /// Whether the error is permission related (the operation may succeed when elevated).
    /// The Win32 error code when this is a Windows error.
    pub fn windows_code(&self) -> Option<u32> {
        match self {
            Error::Windows { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// Whether this is a Windows error with the given code.
    pub fn is_windows_code(&self, code: u32) -> bool {
        self.windows_code() == Some(code)
    }

    pub fn is_access_denied(&self) -> bool {
        match self {
            Error::AccessDenied(_) => true,
            Error::Io { source, .. } => source.kind() == std::io::ErrorKind::PermissionDenied,
            Error::Windows { code, .. } => *code == 5 || *code == 0x8007_0005,
            _ => false,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(source: std::io::Error) -> Self {
        Error::Io {
            path: String::new(),
            source,
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(source: rusqlite::Error) -> Self {
        Error::Database(source.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(source: serde_json::Error) -> Self {
        Error::Format(source.to_string())
    }
}

impl From<anyhow::Error> for Error {
    fn from(source: anyhow::Error) -> Self {
        Error::Other(source.to_string())
    }
}

/// Extension trait to annotate I/O results with the path being accessed.
pub trait IoContext<T> {
    /// Map the error into [`Error::Io`] with the given path.
    fn ctx(self, path: impl Into<String>) -> Result<T>;
}

impl<T> IoContext<T> for std::io::Result<T> {
    fn ctx(self, path: impl Into<String>) -> Result<T> {
        self.map_err(|source| Error::Io {
            path: path.into(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions_and_classification() {
        let io = Error::from(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ));
        assert!(io.is_access_denied());
        let win = Error::windows("DeleteFileW", 5, "Access is denied.");
        assert!(win.is_access_denied());
        assert!(!Error::Cancelled.is_access_denied());
        assert!(Error::Cancelled.is_cancelled());
        let db = Error::from(rusqlite::Error::InvalidQuery);
        assert!(matches!(db, Error::Database(_)));
        let text = Error::registry("HKCU", "Software\\X", "boom").to_string();
        assert!(text.contains("HKCU") && text.contains("Software\\X"));
    }
}
