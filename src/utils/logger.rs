//! Logging built on `tracing`: rotating file logs, an in-memory ring buffer for the
//! diagnostics view, and retention-based cleanup of old rotated files.
//!
//! Logs never include secrets. File-system paths that contain the user profile are
//! expected to be passed through [`crate::utils::validator::redact_with`] by callers.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tracing::field::{Field, Visit};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{fmt, EnvFilter, Layer, Registry};

use crate::utils::error::{Error, Result};

/// File name prefix of the rolling log (`deep-uninstaller.log.YYYY-MM-DD`).
pub const LOG_FILE_PREFIX: &str = "deep-uninstaller";
/// Maximum number of lines kept in the in-memory buffer.
pub const BUFFER_CAPACITY: usize = 500;

/// One captured log line.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LogLine {
    pub timestamp: String,
    pub level: String,
    pub target: String,
    pub message: String,
}

/// Ring buffer of the most recent log lines, shared between the logging layer and the UI.
#[derive(Debug, Clone)]
pub struct LogBuffer(Arc<Mutex<VecDeque<LogLine>>>);

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl LogBuffer {
    pub fn new() -> Self {
        LogBuffer(Arc::new(Mutex::new(VecDeque::with_capacity(
            BUFFER_CAPACITY,
        ))))
    }

    fn push(&self, line: LogLine) {
        if let Ok(mut buffer) = self.0.lock() {
            if buffer.len() >= BUFFER_CAPACITY {
                buffer.pop_front();
            }
            buffer.push_back(line);
        }
    }

    /// Snapshot of the buffered lines.
    pub fn snapshot(&self) -> Vec<LogLine> {
        self.0
            .lock()
            .map(|buffer| buffer.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// Handle to the logging system returned by [`init`].
#[derive(Debug, Clone)]
pub struct LogHandle {
    pub buffer: LogBuffer,
    pub directory: PathBuf,
}

/// Initialize the global tracing subscriber. Safe to call once per process; a second
/// call returns the existing configuration error from the subscriber instead of panicking.
pub fn init(directory: &Path, level: &str, retention_days: u32) -> Result<LogHandle> {
    fs::create_dir_all(directory)
        .map_err(|source| Error::io(directory.display().to_string(), source))?;

    if let Err(error) = apply_retention(directory, retention_days) {
        tracing::warn!(%error, "failed to prune old log files");
    }

    let appender = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix(LOG_FILE_PREFIX)
        .filename_suffix("log")
        .build(directory)
        .map_err(|error| Error::Other(format!("cannot create log appender: {error}")))?;

    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let file_layer = fmt::layer()
        .with_writer(appender)
        .with_ansi(false)
        .with_target(true);

    let buffer = LogBuffer::new();
    let subscriber = Registry::default()
        .with(filter)
        .with(file_layer)
        .with(BufferLayer {
            buffer: buffer.clone(),
        });

    tracing::subscriber::set_global_default(subscriber)
        .map_err(|error| Error::Other(format!("logging is already initialized: {error}")))?;

    Ok(LogHandle {
        buffer,
        directory: directory.to_path_buf(),
    })
}

/// Delete rotated log files older than `retention_days` (by modification time).
/// Returns the number of deleted files. A retention of `0` keeps everything.
pub fn apply_retention(directory: &Path, retention_days: u32) -> Result<usize> {
    if retention_days == 0 {
        return Ok(0);
    }
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(u64::from(retention_days) * 86_400))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut removed = 0;
    for entry in fs::read_dir(directory)
        .map_err(|source| Error::io(directory.display().to_string(), source))?
    {
        let entry = entry.map_err(|source| Error::io(directory.display().to_string(), source))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_log_file(&name) {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .unwrap_or(SystemTime::now());
        if modified < cutoff {
            match fs::remove_file(entry.path()) {
                Ok(()) => removed += 1,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => tracing::debug!(%error, "cannot remove old log file"),
            }
        }
    }
    Ok(removed)
}

/// Number and total size of log files in `directory` (used by the diagnostics page).
pub fn log_storage_usage(directory: &Path) -> (usize, u64) {
    let mut count = 0;
    let mut bytes = 0;
    let Ok(entries) = fs::read_dir(directory) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_log_file(&name) {
            count += 1;
            bytes += entry.metadata().map(|metadata| metadata.len()).unwrap_or(0);
        }
    }
    (count, bytes)
}

/// `tracing` layer that mirrors every event into the ring buffer.
struct BufferLayer {
    buffer: LogBuffer,
}

impl<S: tracing::Subscriber> Layer<S> for BufferLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        self.buffer.push(LogLine {
            timestamp: crate::utils::format::now_local_compact(),
            level: event.metadata().level().to_string(),
            target: event.metadata().target().to_string(),
            message: visitor.0,
        });
    }
}

#[derive(Default)]
struct MessageVisitor(String);

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if self.0.is_empty() && field.name() == "message" {
            self.0 = format!("{value:?}");
            return;
        }
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        self.0.push_str(&format!("{}={value:?}", field.name()));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if self.0.is_empty() && field.name() == "message" {
            self.0 = value.to_string();
            return;
        }
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        self.0.push_str(&format!("{}={value}", field.name()));
    }
}

/// Whether `name` is a log file produced by this application (current or rotated).
fn is_log_file(name: &str) -> bool {
    name.starts_with(LOG_FILE_PREFIX) && (name.ends_with(".log") || name.contains(".log."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_removes_only_old_log_files() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("deep-uninstaller.log.2020-01-01");
        fs::write(&old, "old").unwrap();
        let recent = dir.path().join("deep-uninstaller.log.2099-01-01");
        fs::write(&recent, "recent").unwrap();
        let unrelated = dir.path().join("settings.json");
        fs::write(&unrelated, "{}").unwrap();
        // Windows requires write access on the handle for SetFileTime.
        let file = fs::OpenOptions::new().write(true).open(&old).unwrap();
        file.set_times(
            fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(86_400)),
        )
        .unwrap();
        assert_eq!(apply_retention(dir.path(), 30).unwrap(), 1);
        assert!(!old.exists());
        assert!(recent.exists() && unrelated.exists());
        assert_eq!(
            apply_retention(dir.path(), 0).unwrap(),
            0,
            "zero retention keeps everything"
        );
        assert_eq!(log_storage_usage(dir.path()), (1, 6));
    }

    #[test]
    fn buffer_is_bounded() {
        let buffer = LogBuffer::new();
        for i in 0..(BUFFER_CAPACITY + 25) {
            buffer.push(LogLine {
                timestamp: String::new(),
                level: "INFO".into(),
                target: "t".into(),
                message: i.to_string(),
            });
        }
        let lines = buffer.snapshot();
        assert_eq!(lines.len(), BUFFER_CAPACITY);
        assert_eq!(
            lines.last().unwrap().message,
            (BUFFER_CAPACITY + 24).to_string()
        );
    }
}
