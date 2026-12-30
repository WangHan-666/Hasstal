//! Versioned schema migrations.
//!
//! Every migration runs at most once, inside a transaction, and is recorded in
//! `schema_migrations`. Never edit an applied migration: add a new one instead.

use rusqlite::Connection;
use tracing::info;

use crate::utils::Result;

/// A schema migration: `(version, sql)`. Versions are increasing integers as strings.
pub const MIGRATIONS: &[(&str, &str)] = &[(
    "1",
    r#"
CREATE TABLE installed_apps (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    publisher           TEXT,
    version             TEXT,
    install_date        TEXT,
    install_location    TEXT,
    estimated_size      INTEGER,
    display_icon        TEXT,
    uninstall_string    TEXT,
    quiet_uninstall_string TEXT,
    msi_product_code    TEXT,
    package_full_name   TEXT,
    architecture        TEXT,
    install_type        TEXT,
    hive                TEXT,
    view                TEXT,
    registry_key        TEXT NOT NULL,
    system_component    INTEGER NOT NULL DEFAULT 0,
    install_source      TEXT,
    parent_display_name TEXT,
    release_type        TEXT,
    no_modify           INTEGER NOT NULL DEFAULT 0,
    no_repair           INTEGER NOT NULL DEFAULT 0,
    warnings            TEXT,
    hidden              INTEGER NOT NULL DEFAULT 0,
    snapshot_at         TEXT NOT NULL
);
CREATE INDEX installed_apps_name ON installed_apps(name COLLATE NOCASE);

CREATE TABLE uninstall_history (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id                  TEXT,
    app_name                TEXT NOT NULL,
    publisher               TEXT,
    version                 TEXT,
    method                  TEXT NOT NULL,
    quiet                   INTEGER NOT NULL DEFAULT 0,
    elevated                INTEGER NOT NULL DEFAULT 0,
    started_at              TEXT NOT NULL,
    finished_at             TEXT,
    duration_ms             INTEGER,
    exit_code               INTEGER,
    status                  TEXT NOT NULL,
    reboot_required         INTEGER NOT NULL DEFAULT 0,
    registry_entry_removed  INTEGER NOT NULL DEFAULT 0,
    install_dir_removed     INTEGER NOT NULL DEFAULT 0,
    verification            TEXT NOT NULL DEFAULT '',
    error                   TEXT,
    app_trace               TEXT,
    detected_leftovers      INTEGER NOT NULL DEFAULT 0,
    removed_items           INTEGER NOT NULL DEFAULT 0,
    quarantined_items       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX uninstall_history_started ON uninstall_history(started_at DESC);

CREATE TABLE scan_runs (
    id              TEXT PRIMARY KEY,
    target_name     TEXT NOT NULL,
    target_publisher TEXT,
    target_version  TEXT,
    install_location TEXT,
    target_kind     TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT NOT NULL,
    duration_ms     INTEGER NOT NULL,
    cancelled       INTEGER NOT NULL,
    candidates      INTEGER NOT NULL,
    high            INTEGER NOT NULL,
    medium          INTEGER NOT NULL,
    low             INTEGER NOT NULL,
    matched_bytes   INTEGER NOT NULL,
    report          TEXT NOT NULL,
    errors          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX scan_runs_started ON scan_runs(started_at DESC);

CREATE TABLE cleanup_sessions (
    id              TEXT PRIMARY KEY,
    app_name        TEXT NOT NULL,
    mode            TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT NOT NULL,
    cancelled       INTEGER NOT NULL,
    total_items     INTEGER NOT NULL,
    succeeded       INTEGER NOT NULL,
    failed          INTEGER NOT NULL,
    skipped         INTEGER NOT NULL,
    processed_bytes INTEGER NOT NULL,
    backups         INTEGER NOT NULL,
    status          TEXT NOT NULL,
    report          TEXT NOT NULL
);
CREATE INDEX cleanup_sessions_started ON cleanup_sessions(started_at DESC);

CREATE TABLE cleanup_items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES cleanup_sessions(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    label       TEXT NOT NULL,
    location    TEXT NOT NULL,
    action      TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    message     TEXT,
    bytes       INTEGER NOT NULL DEFAULT 0,
    backup      TEXT,
    confidence  TEXT NOT NULL
);
CREATE INDEX cleanup_items_session ON cleanup_items(session_id);

CREATE TABLE quarantine_sessions (
    id                TEXT PRIMARY KEY,
    created_at        TEXT NOT NULL,
    app_name         TEXT NOT NULL,
    mode              TEXT NOT NULL,
    entry_count       INTEGER NOT NULL,
    restorable_count  INTEGER NOT NULL,
    total_size        INTEGER NOT NULL,
    status            TEXT NOT NULL
);

CREATE TABLE quarantine_entries (
    id                TEXT PRIMARY KEY,
    session_id        TEXT NOT NULL REFERENCES quarantine_sessions(id) ON DELETE CASCADE,
    kind              TEXT NOT NULL,
    original_location TEXT NOT NULL,
    original_native   TEXT,
    stored_path       TEXT,
    size              INTEGER NOT NULL,
    created_at        TEXT NOT NULL,
    status            TEXT NOT NULL,
    restored_at       TEXT,
    registry_backup   TEXT,
    component_backup  TEXT
);
CREATE INDEX quarantine_entries_session ON quarantine_entries(session_id);

CREATE TABLE registry_backups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    root        TEXT NOT NULL,
    view        TEXT NOT NULL,
    key_path    TEXT NOT NULL,
    value_name  TEXT,
    value_count INTEGER NOT NULL,
    key_count   INTEGER NOT NULL,
    backup      TEXT NOT NULL,
    reg_file    TEXT,
    reason      TEXT NOT NULL DEFAULT '',
    restored_at TEXT
);
CREATE INDEX registry_backups_created ON registry_backups(created_at DESC);

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE operation_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    kind        TEXT NOT NULL,
    status      TEXT NOT NULL,
    app_name    TEXT,
    summary     TEXT NOT NULL DEFAULT '',
    file_path   TEXT,
    size_bytes  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX operation_logs_started ON operation_logs(started_at DESC);
"#,
)];

/// Apply all pending migrations. Returns the number of applied migrations (schema version).
pub fn migrate(conn: &mut Connection) -> Result<u32> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)")?;
    let applied: Vec<String> = {
        let mut stmt = conn.prepare("SELECT version FROM schema_migrations")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut count = applied.len() as u32;
    for (version, sql) in MIGRATIONS {
        if applied.iter().any(|v| v == version) {
            continue;
        }
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        let now = crate::utils::format::now_iso();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            [version, now.as_str()],
        )?;
        tx.commit()?;
        info!(version, "applied database migration");
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_idempotent_and_versioned() {
        let mut conn = Connection::open_in_memory().unwrap();
        assert_eq!(migrate(&mut conn).unwrap() as usize, MIGRATIONS.len());
        assert_eq!(
            migrate(&mut conn).unwrap() as usize,
            MIGRATIONS.len(),
            "second run applies nothing"
        );
        let versions: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT version FROM schema_migrations ORDER BY version")
                .unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<Result<Vec<_>, _>>().unwrap()
        };
        assert_eq!(
            versions,
            MIGRATIONS
                .iter()
                .map(|(v, _)| v.to_string())
                .collect::<Vec<_>>()
        );
        let tables: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<Result<Vec<_>, _>>().unwrap()
        };
        for expected in [
            "installed_apps",
            "uninstall_history",
            "scan_runs",
            "cleanup_sessions",
            "cleanup_items",
            "quarantine_sessions",
            "quarantine_entries",
            "registry_backups",
            "settings",
            "operation_logs",
        ] {
            assert!(tables.iter().any(|t| t == expected), "{expected} missing");
        }
        let numbers: Vec<u32> = MIGRATIONS.iter().map(|(v, _)| v.parse().unwrap()).collect();
        assert!(numbers.windows(2).all(|w| w[0] < w[1]), "versions increase");
        let (first, sql) = MIGRATIONS[0];
        assert!(
            first == "1"
                && sql.contains("CREATE TABLE installed_apps")
                && !sql.contains("schema_migrations"),
            "the bookkeeping table is created by migrate() itself"
        );
    }
}
