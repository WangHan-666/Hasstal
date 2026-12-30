//! Connection handling: opening, integrity check, corruption recovery and migrations.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::OpenFlags;
use tracing::{error, warn};

use super::migration;
use crate::utils::Result;

/// Time SQLite waits for a lock before reporting `SQLITE_BUSY`.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// An opened application database.
pub struct Database {
    conn: Mutex<rusqlite::Connection>,
    path: PathBuf,
    /// A corrupt database was found and moved aside; a fresh one was created.
    recovered: bool,
    /// Path of the corrupt file that was moved aside (when `recovered`).
    corrupt_backup: Option<PathBuf>,
    /// Version after migrations (number of applied migrations).
    schema_version: u32,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("path", &self.path)
            .field("recovered", &self.recovered)
            .field("schema_version", &self.schema_version)
            .finish()
    }
}

impl Database {
    /// Open (or create) the database at `path` and apply migrations.
    pub fn open(path: impl Into<PathBuf>) -> Result<Database> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut recovered = false;
        let mut corrupt_backup = None;
        let mut conn = match open_and_check(&path) {
            Ok(conn) => conn,
            Err(OpenError::Corrupt) => {
                corrupt_backup = move_corrupt_file_aside(&path);
                recovered = true;
                error!(path = %path.display(), backup = ?corrupt_backup, "database was corrupt; moved aside and recreated");
                open_and_check(&path).map_err(|e| match e {
                    OpenError::Corrupt => crate::utils::Error::Database(
                        "the freshly created database failed its integrity check".into(),
                    ),
                    OpenError::Rusqlite(e) => crate::utils::Error::from(e),
                })?
            }
            Err(OpenError::Rusqlite(e)) => return Err(e.into()),
        };
        let schema_version = migration::migrate(&mut conn)?;
        Ok(Database {
            conn: Mutex::new(conn),
            path,
            recovered,
            corrupt_backup,
            schema_version,
        })
    }

    /// In-memory database (tests, previews).
    pub fn open_in_memory() -> Result<Database> {
        let mut conn = rusqlite::Connection::open_in_memory()?;
        let schema_version = migration::migrate(&mut conn)?;
        Ok(Database {
            conn: Mutex::new(conn),
            path: PathBuf::from(":memory:"),
            recovered: false,
            corrupt_backup: None,
            schema_version,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn recovered(&self) -> bool {
        self.recovered
    }

    pub fn corrupt_backup(&self) -> Option<&Path> {
        self.corrupt_backup.as_deref()
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Run a function with the connection.
    pub fn with<T>(&self, f: impl FnOnce(&rusqlite::Connection) -> Result<T>) -> Result<T> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&conn)
    }

    /// Run a function inside a transaction; an `Err` result rolls everything back.
    pub fn transaction<T>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tx = conn.transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Size of the database file (plus WAL) in bytes.
    pub fn size_bytes(&self) -> u64 {
        let mut total = 0;
        for candidate in [
            self.path.clone(),
            PathBuf::from(format!("{}-wal", self.path.display())),
            PathBuf::from(format!("{}-shm", self.path.display())),
        ] {
            if let Ok(metadata) = std::fs::metadata(&candidate) {
                total += metadata.len();
            }
        }
        total
    }

    /// Run `VACUUM` to compact the file. Must not run inside a transaction.
    pub fn compact(&self) -> Result<()> {
        self.with(|conn| {
            conn.execute_batch("VACUUM")
                .map_err(crate::utils::Error::from)
        })
    }

    /// Whether the database responds and passes its integrity check.
    pub fn healthy(&self) -> bool {
        self.with(|conn| {
            let result: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
            Ok(result == "ok")
        })
        .unwrap_or(false)
    }
}

enum OpenError {
    Corrupt,
    Rusqlite(rusqlite::Error),
}

impl From<rusqlite::Error> for OpenError {
    fn from(e: rusqlite::Error) -> Self {
        OpenError::Rusqlite(e)
    }
}

fn open_and_check(path: &Path) -> std::result::Result<rusqlite::Connection, OpenError> {
    let conn = rusqlite::Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(corruption)?;
    conn.busy_timeout(BUSY_TIMEOUT).map_err(corruption)?;
    conn.pragma_update(None, "journal_mode", "WAL")
        .map_err(corruption)?;
    conn.pragma_update(None, "synchronous", "NORMAL")
        .map_err(corruption)?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(corruption)?;
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(corruption)?;
    if integrity != "ok" {
        drop(conn);
        warn!(path = %path.display(), result = %integrity, "integrity check failed");
        return Err(OpenError::Corrupt);
    }
    Ok(conn)
}

/// `SQLITE_NOTADB` and `SQLITE_CORRUPT` during opening mean the file is not a usable database.
fn corruption(error: rusqlite::Error) -> OpenError {
    use rusqlite::ErrorCode;
    match &error {
        rusqlite::Error::SqliteFailure(failure, _)
            if matches!(
                failure.code,
                ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt
            ) =>
        {
            OpenError::Corrupt
        }
        _ => OpenError::Rusqlite(error),
    }
}

/// Rename a corrupt database (and its WAL/SHM files) to `<name>.corrupt-<timestamp>`.
fn move_corrupt_file_aside(path: &Path) -> Option<PathBuf> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let mut moved = None;
    for suffix in ["", "-wal", "-shm"] {
        let source = PathBuf::from(format!("{}{}", path.display(), suffix));
        if !source.exists() {
            continue;
        }
        let target = PathBuf::from(format!("{}.corrupt-{stamp}{suffix}", path.display()));
        match std::fs::rename(&source, &target) {
            Ok(()) => {
                if suffix.is_empty() {
                    moved = Some(target);
                }
            }
            Err(error) => {
                error!(path = %source.display(), %error, "cannot move the corrupt database aside")
            }
        }
    }
    moved
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::history::{OperationKind, OperationStatus};

    #[test]
    fn opens_migrates_and_reports_schema() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("nested/app.db")).unwrap();
        assert!(!db.recovered());
        assert_eq!(db.schema_version() as usize, migration::MIGRATIONS.len());
        assert!(db.healthy());
        assert!(db.path().exists());
        assert!(db.size_bytes() > 0, "a migrated database has content");
        let version: u32 = db
            .with(|c| Ok(c.query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(version as usize, migration::MIGRATIONS.len());
        // Re-opening applies nothing new.
        drop(db);
        let db = Database::open(dir.path().join("nested/app.db")).unwrap();
        assert_eq!(db.schema_version() as usize, migration::MIGRATIONS.len());
        assert!(db.compact().is_ok());
    }

    #[test]
    fn corrupt_database_is_moved_aside_and_recreated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let db = Database::open(&path).unwrap();
        db.with(|c| {
            c.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES ('k', 'v', 'now')",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        let before = db.size_bytes();
        assert!(before > 0);
        drop(db);
        // Overwrite the file with garbage: SQLite must refuse it.
        let garbage = vec![
            0x53, 0x51, 0x4c, 0x49, 0x54, 0x45, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20,
            0x33, 0x00, 0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8,
        ];
        std::fs::write(&path, garbage.repeat(4096)).unwrap();
        let db = Database::open(&path).unwrap();
        assert!(db.recovered(), "the corrupt file is detected");
        assert!(db
            .corrupt_backup()
            .is_some_and(|p| p.to_string_lossy().contains("corrupt-")));
        assert!(db.healthy());
        let count: u32 = db
            .with(|c| Ok(c.query_row("SELECT COUNT(*) FROM settings", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(count, 0, "the fresh database is empty");
        assert_eq!(db.schema_version() as usize, migration::MIGRATIONS.len());
        let backup = db.corrupt_backup().unwrap();
        assert!(backup.exists(), "the corrupt file is kept for analysis");
    }

    #[test]
    fn transactions_roll_back_on_error() {
        let db = Database::open_in_memory().unwrap();
        let result: Result<()> = db.transaction(|tx| {
            tx.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES ('k', 'v', 'now')",
                [],
            )?;
            crate::utils::Result::Err(crate::utils::Error::Validation("abort".into()))
        });
        assert!(result.is_err());
        let count: u32 = db
            .with(|c| Ok(c.query_row("SELECT COUNT(*) FROM settings", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(count, 0);
        let ok = db.transaction(|tx| {
            tx.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES ('k', 'v', 'now')",
                [],
            )?;
            Ok(1)
        });
        assert_eq!(ok.unwrap(), 1);
        assert!(format!("{db:?}").contains("schema_version"));
        assert!(
            OperationKind::Cleanup.label() == "Cleanup"
                && OperationStatus::Partial.label() == "Partially completed"
        );
    }
}
