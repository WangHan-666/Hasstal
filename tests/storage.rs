//! Persistence: migrations, corruption recovery, settings round trip, history export
//! and pruning, and log file retention.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use deep_uninstaller::database::repository::{history, settings as settings_repo};
use deep_uninstaller::database::{Database, MIGRATIONS};
use deep_uninstaller::models::application::InstalledApp;
use deep_uninstaller::models::cleanup_item::{CleanupMode, CleanupReport};
use deep_uninstaller::models::history::{OperationStatus, UninstallMethod, UninstallRecord};
use deep_uninstaller::models::settings::{Language, Settings, Theme};
use deep_uninstaller::services::history_service::HistoryService;
use deep_uninstaller::services::Platform;
use deep_uninstaller::utils::logger;
use deep_uninstaller::windows::mock::{
    MemoryRegistry, MemoryServiceController, MemoryTaskController,
};
use deep_uninstaller::windows::registry::{RegRoot, RegView};

const TABLES: [&str; 11] = [
    "schema_migrations",
    "installed_apps",
    "uninstall_history",
    "cleanup_sessions",
    "cleanup_items",
    "scan_runs",
    "quarantine_sessions",
    "quarantine_entries",
    "registry_backups",
    "settings",
    "operation_logs",
];

/// A platform backed by a database file below `dir` (survives a "restart").
fn platform_at(dir: &Path) -> Arc<Platform> {
    Arc::new(
        Platform::in_memory_with(
            dir.to_path_buf(),
            Arc::new(MemoryRegistry::new()),
            Arc::new(MemoryServiceController::empty()),
            Arc::new(MemoryTaskController::empty()),
        )
        .unwrap(),
    )
}

fn tables(db: &Database) -> Vec<String> {
    db.with(|conn| {
        let mut stmt =
            conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    })
    .unwrap()
}

fn applied_migrations(db: &Database) -> Vec<String> {
    db.with(|conn| {
        let mut stmt = conn.prepare("SELECT version FROM schema_migrations ORDER BY version")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    })
    .unwrap()
}

fn record(name: &str, started_at: &str) -> UninstallRecord {
    let mut app = InstalledApp::new(name, r"HKCU\Software\App", RegRoot::Hkcu, RegView::System64);
    app.publisher = Some("Vendor".into());
    let mut record = UninstallRecord::new(&app, UninstallMethod::Exe, true, false);
    record.started_at = started_at.into();
    record.status = OperationStatus::Success;
    record.registry_entry_removed = true;
    record.install_dir_removed = true;
    record
}

#[test]
fn migrations_create_every_table_once_and_data_survives_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data/deep-uninstaller.db");
    let db = Database::open(&path).unwrap();
    assert!(!db.recovered());
    assert!(db.healthy());
    assert_eq!(
        db.schema_version() as usize,
        MIGRATIONS.len(),
        "every migration was applied once"
    );
    let created: Vec<String> = tables(&db)
        .into_iter()
        .filter(|t| !t.starts_with("sqlite_"))
        .collect();
    for table in TABLES {
        assert!(
            created.contains(&table.to_string()),
            "{table} is missing: {created:?}"
        );
    }
    assert_eq!(created.len(), TABLES.len(), "{created:?}");
    assert_eq!(
        applied_migrations(&db),
        MIGRATIONS
            .iter()
            .map(|(v, _)| v.to_string())
            .collect::<Vec<_>>()
    );
    assert!(db.size_bytes() > 0);

    db.with(|conn| settings_repo::set(conn, "k", "v")).unwrap();
    drop(db);

    // The next start opens the same file: schema and data are there, nothing is migrated again.
    let reopened = Database::open(&path).unwrap();
    assert!(!reopened.recovered());
    assert_eq!(reopened.schema_version(), MIGRATIONS.len() as u32);
    assert_eq!(
        tables(&reopened).len(),
        TABLES.len() + 1,
        "plus the internal sqlite_sequence table"
    );
    assert_eq!(applied_migrations(&reopened).len(), MIGRATIONS.len());
    assert_eq!(
        reopened
            .with(|conn| settings_repo::get(conn, "k"))
            .unwrap()
            .as_deref(),
        Some("v")
    );
    assert_eq!(reopened.path(), path.as_path());
}

#[test]
fn a_corrupt_database_is_moved_aside_and_replaced_by_a_fresh_one() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let platform = platform_at(&data);
    let service = HistoryService::new(platform.clone());
    service
        .platform
        .database
        .with(|conn| history::insert_uninstall(conn, &record("Zoom", "2026-12-01T10:00:00Z")))
        .unwrap();
    assert_eq!(service.uninstalls(10).unwrap().len(), 1);
    drop(service);
    drop(platform);

    let path = data.join("test.db");
    let original = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"this is not a database at all").unwrap();

    // The next start recovers instead of failing: a fresh database, the damaged file kept.
    let platform = platform_at(&data);
    let db = &platform.database;
    assert!(db.recovered());
    assert!(db.healthy());
    assert_eq!(db.schema_version() as usize, MIGRATIONS.len());
    let backup = db
        .corrupt_backup()
        .expect("the damaged file is kept for inspection");
    assert!(
        backup.to_string_lossy().contains(".corrupt-"),
        "{}",
        backup.display()
    );
    assert_eq!(
        std::fs::read(backup).unwrap(),
        b"this is not a database at all"
    );
    assert!(
        HistoryService::new(platform.clone())
            .uninstalls(10)
            .unwrap()
            .is_empty(),
        "history starts over"
    );
    drop(platform);

    // A damaged page inside an otherwise valid file is caught by the integrity check.
    let second = dir.path().join("second.db");
    let valid = Database::open(&second).unwrap();
    valid
        .with(|conn| {
            conn.execute("CREATE TABLE t (x INTEGER)", [])
                .map(|_| ())
                .map_err(|e| deep_uninstaller::utils::Error::Database(e.to_string()))
        })
        .unwrap();
    let mut damaged = std::fs::read(&second).unwrap();
    // Keep the 100-byte file header, destroy the schema page's b-tree content.
    let end = 2000.min(damaged.len());
    for byte in &mut damaged[100..end] {
        *byte ^= 0xFF;
    }
    drop(valid);
    std::fs::write(&second, &damaged).unwrap();
    let result = Database::open(&second);
    match &result {
        Ok(db) => assert!(
            db.recovered(),
            "a damaged file is never opened as if it were sound"
        ),
        Err(error) => panic!("corruption must be recovered, not fatal: {error}"),
    }

    // Restore the original content: the database opens normally again.
    std::fs::write(&path, &original).unwrap();
    assert!(!Database::open(&path).unwrap().recovered());
}

#[test]
fn settings_round_trip_normalize_and_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let service = HistoryService::new(platform_at(&data));
    let defaults = service.load_settings();
    assert_eq!(defaults, Settings::default());
    assert_eq!(
        defaults.general.theme,
        Theme::Dark,
        "dark theme is the default"
    );

    let mut settings = Settings::default();
    settings.general.theme = Theme::Light;
    settings.general.language = Language::SimplifiedChinese;
    settings.scanner.max_depth = 200;
    settings.advanced.log_level = "debug".into();
    settings.advanced.uninstall_timeout_secs = 0;
    settings.cleanup.quarantine_enabled = false;
    settings.cleanup.require_confirmation = false;
    settings.general.confirm_large_cleanups_by_name = false;
    service.save_settings(&settings).unwrap();
    let loaded = service.load_settings();
    assert_eq!(loaded.general.theme, Theme::Light);
    assert_eq!(loaded.general.language, Language::SimplifiedChinese);
    assert_eq!(loaded.advanced.log_level, "debug");
    assert_eq!(loaded.scanner.max_depth, 4, "clamped to the allowed range");
    assert!(
        loaded.advanced.uninstall_timeout_secs >= 30,
        "a too short timeout is raised to the minimum: {}",
        loaded.advanced.uninstall_timeout_secs
    );
    assert!(!loaded.cleanup.quarantine_enabled);
    assert!(
        loaded.cleanup.require_confirmation,
        "the confirmation safeguard is never switched off, not even through the database"
    );
    assert!(
        !loaded.general.confirm_large_cleanups_by_name,
        "the typed-name confirmation is the user's explicit choice"
    );
    assert_eq!(loaded, loaded.normalized());

    service.set("ui.last_page", "quarantine").unwrap();
    assert_eq!(
        service.get("ui.last_page").unwrap().as_deref(),
        Some("quarantine")
    );
    assert_eq!(service.get("ui.never-set").unwrap(), None);
    drop(service);

    // The next start on the same directory finds the saved settings.
    let again = HistoryService::new(platform_at(&data));
    assert_eq!(again.load_settings().general.theme, Theme::Light);
    assert_eq!(again.load_settings().advanced.log_level, "debug");
    assert_eq!(
        again.get("ui.last_page").unwrap().as_deref(),
        Some("quarantine")
    );
}

#[test]
fn history_is_exported_and_pruned_by_date() {
    let dir = tempfile::tempdir().unwrap();
    let platform = platform_at(&dir.path().join("data"));
    let service = HistoryService::new(platform.clone());
    for (name, at) in [
        ("Old App", "2020-01-01T00:00:00Z"),
        ("Recent App", "2999-01-01T00:00:00Z"),
    ] {
        platform
            .database
            .with(|conn| history::insert_uninstall(conn, &record(name, at)))
            .unwrap();
    }
    let mut report = CleanupReport::new("session-old", "Old App", CleanupMode::Quarantine);
    report.started_at = "2020-02-02T00:00:00Z".into();
    report.finished_at = "2020-02-02T00:00:01Z".into();
    platform
        .database
        .with(|conn| deep_uninstaller::database::repository::cleanup::save_report(conn, &report))
        .unwrap();
    assert_eq!(service.stats().unwrap().uninstall_count, 2);
    assert_eq!(service.cleanups(10).unwrap().len(), 1);

    let json = service.export_json().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    let names: Vec<String> = parsed["uninstalls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["app_name"].as_str().unwrap().to_string())
        .collect();
    assert!(
        names.contains(&"Old App".to_string()) && names.contains(&"Recent App".to_string()),
        "{names:?}"
    );
    assert_eq!(parsed["cleanups"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["stats"]["uninstall_count"], 2);
    assert!(parsed["generated_at"].is_string());

    let markdown = service.export_markdown().unwrap();
    assert!(markdown.starts_with("# Deep Uninstaller"));
    assert!(
        markdown.contains("| Old App |") && markdown.contains("| Recent App |"),
        "{markdown}"
    );
    assert!(markdown.contains("| Old App | quarantine |"), "{markdown}");

    let out = dir.path().join("export.json");
    assert_eq!(service.export_to(&out, false).unwrap(), out);
    assert!(std::fs::read_to_string(&out)
        .unwrap()
        .contains("Recent App"));
    let md = dir.path().join("export.md");
    service.export_to(&md, true).unwrap();
    assert!(std::fs::read_to_string(&md)
        .unwrap()
        .contains("| Old App |"));

    let removed = service.clear_before("2021-01-01").unwrap();
    assert_eq!(
        removed, 2,
        "the old uninstall record and the old cleanup session"
    );
    let names: Vec<String> = service
        .uninstalls(10)
        .unwrap()
        .iter()
        .map(|r| r.app_name.clone())
        .collect();
    assert_eq!(names, ["Recent App"]);
    assert!(service.cleanups(10).unwrap().is_empty());
    assert_eq!(service.stats().unwrap().uninstall_count, 1);
    assert_eq!(service.clear_before("2999-12-31").unwrap(), 1);
    assert!(service.uninstalls(10).unwrap().is_empty());
    assert_eq!(
        service.clear_before("").unwrap(),
        0,
        "nothing left to delete"
    );
    let stats = service.stats().unwrap();
    assert!(
        stats.last_activity.is_none(),
        "the activity feed is consistent with the pruned history"
    );
}

#[test]
fn log_files_are_written_and_pruned_by_retention() {
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("logs");
    // `init` installs the global subscriber: it succeeds once per process; a second
    // call reports that instead of panicking.
    let first = logger::init(&logs, "info", 30);
    let handle = first.unwrap_or_else(|error| panic!("logging is initialised: {error}"));
    {
        assert_eq!(handle.directory, logs);
        tracing::info!(target: "storage-test", "hello from the test");
        let files: Vec<String> = std::fs::read_dir(&logs)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        let today = files
            .iter()
            .find(|f| f.starts_with(logger::LOG_FILE_PREFIX) && f.ends_with(".log"))
            .expect("a log file for today exists");
        let text = std::fs::read_to_string(logs.join(today)).unwrap();
        assert!(text.contains("hello from the test"), "{text}");
        assert!(
            handle
                .buffer
                .snapshot()
                .iter()
                .any(|l| l.message.contains("hello from the test")),
            "{:?}",
            handle.buffer.snapshot()
        );
    }
    let second = logger::init(&logs, "debug", 1);
    let error = second.expect_err("logging is initialised once per process");
    assert!(error.to_string().contains("already"), "{error}");

    // Retention deletes log files older than the limit and nothing else.
    let old = logs.join("deep-uninstaller.2020-01-01.log");
    std::fs::write(&old, "old").unwrap();
    // Not the current date: the appender's file for today must stay untouched.
    let recent = logs.join("deep-uninstaller.2026-12-29.log");
    std::fs::write(&recent, "recent").unwrap();
    let unrelated = logs.join("notes.txt");
    std::fs::write(&unrelated, "keep").unwrap();
    set_modified(
        &old,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_836_800),
    )
    .unwrap();

    assert_eq!(
        logger::apply_retention(&logs, 30).unwrap(),
        1,
        "only the file from 2020 is old enough"
    );
    assert!(!old.exists());
    assert!(recent.exists() && unrelated.exists());
    assert_eq!(
        logger::apply_retention(&logs, 0).unwrap(),
        0,
        "a retention of 0 keeps everything"
    );
    assert!(recent.exists());
    let (count, bytes) = logger::log_storage_usage(&logs);
    assert!(
        count >= 2 && bytes > 6,
        "{count} log files, {bytes} bytes: only log files are counted"
    );
}

fn set_modified(path: &Path, time: SystemTime) -> std::io::Result<()> {
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_modified(time)
}
