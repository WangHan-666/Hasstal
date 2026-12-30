//! SQLite persistence: connection handling, migrations and repositories.
//!
//! * The database is opened in WAL mode with a busy timeout so that a slow disk or a
//!   concurrent reader never fails immediately.
//! * On open, `PRAGMA integrity_check` runs; a corrupt file is never opened: it is renamed
//!   to `<name>.corrupt-<timestamp>` and a fresh database is created. The caller learns
//!   about this through [`Database::recovered`] and shows a banner.
//! * Migrations are versioned SQL scripts applied once inside a transaction.
//! * All repositories are plain functions over `&Connection`; the [`Database`] wrapper
//!   serialises access through a mutex.

pub mod connection;
pub mod migration;
pub mod repository;

pub use connection::Database;
pub use migration::MIGRATIONS;
