//! Repositories: typed access to every table. All functions take `&Connection` and map
//! SQL errors into the application's error type.

use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::models::application::{Architecture, InstallType, InstalledApp};
use crate::models::history::{
    Activity, CleanupRecord, OperationKind, OperationStatus, UninstallMethod, UninstallRecord,
};
use crate::models::quarantine::{QuarantineEntry, QuarantineSession};
use crate::models::scan_result::ScanReport;
use crate::models::settings::Settings;
use crate::utils::Result;
use crate::windows::registry::{RegRoot, RegView};

fn db(error: rusqlite::Error) -> crate::utils::Error {
    error.into()
}

fn json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|e| crate::utils::Error::Format(e.to_string()))
}

fn parse<T: DeserializeOwned>(text: Option<&str>) -> Option<T> {
    text.and_then(|t| serde_json::from_str(t).ok())
}

/// Plain snake_case code of a unit enum (`"directory"` for `QuarantineEntryKind::Directory`).
fn enum_code<T: Serialize>(value: &T) -> Result<String> {
    let text = json(value)?;
    let code = serde_json::from_str::<String>(&text)
        .map_err(|e| crate::utils::Error::Format(e.to_string()))?;
    Ok(code)
}

fn column_string(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<String>> {
    let text: Option<String> = row.get(index)?;
    Ok(text.filter(|t| !t.is_empty()))
}

fn column_u64(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<u64>> {
    let value: Option<i64> = row.get(index)?;
    Ok(value.map(|v| v as u64))
}

/// Table state of one application in the snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct SnapshotApp {
    pub app: InstalledApp,
    pub hidden: bool,
    pub snapshot_at: String,
}

// ---------------------------------------------------------------- installed apps

pub mod apps {
    use super::*;

    /// Replace the whole installed-application snapshot inside one transaction.
    pub fn replace_snapshot(
        conn: &Connection,
        apps: &[InstalledApp],
        snapshot_at: &str,
    ) -> Result<usize> {
        let tx = conn.unchecked_transaction().map_err(db)?;
        tx.execute("DELETE FROM installed_apps", []).map_err(db)?;
        for app in apps {
            insert(&tx, app, app.is_hidden_entry(), snapshot_at)?;
        }
        tx.commit().map_err(db)?;
        Ok(apps.len())
    }

    fn insert(
        conn: &Connection,
        app: &InstalledApp,
        hidden: bool,
        snapshot_at: &str,
    ) -> Result<()> {
        conn.execute(
            "INSERT OR REPLACE INTO installed_apps (id, name, publisher, version, install_date, install_location, estimated_size, display_icon, uninstall_string, quiet_uninstall_string, msi_product_code, package_full_name, architecture, install_type, hive, view, registry_key, system_component, install_source, parent_display_name, release_type, no_modify, no_repair, warnings, hidden, snapshot_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)",
            params![
                app.id,
                app.name,
                app.publisher,
                app.version,
                app.install_date,
                app.install_location_string(),
                app.estimated_size.map(|v| v as i64),
                app.display_icon,
                app.uninstall_string,
                app.quiet_uninstall_string,
                app.msi_product_code,
                app.package_full_name,
                architecture_code(app.architecture),
                install_type_code(app.install_type),
                app.hive.display(),
                view_code(app.view),
                app.registry_key,
                app.system_component,
                app.install_source,
                app.parent_display_name,
                app.release_type,
                app.no_modify,
                app.no_repair,
                json(&app.warnings)?,
                hidden,
                snapshot_at,
            ],
        )
        .map_err(db)?;
        Ok(())
    }

    fn architecture_code(architecture: Architecture) -> &'static str {
        match architecture {
            Architecture::X86 => "x86",
            Architecture::X64 => "x64",
            Architecture::Neutral => "neutral",
            Architecture::Unknown => "unknown",
        }
    }

    fn install_type_code(kind: InstallType) -> &'static str {
        match kind {
            InstallType::Msi => "msi",
            InstallType::Win32 => "win32",
            InstallType::Msix => "msix",
            InstallType::Unknown => "unknown",
        }
    }

    fn view_code(view: RegView) -> &'static str {
        match view {
            RegView::System64 => "system64",
            RegView::System32 => "system32",
        }
    }

    fn architecture(code: &str) -> Architecture {
        match code {
            "x86" => Architecture::X86,
            "x64" => Architecture::X64,
            "neutral" => Architecture::Neutral,
            _ => Architecture::Unknown,
        }
    }

    fn install_type(code: &str) -> InstallType {
        match code {
            "msi" => InstallType::Msi,
            "win32" => InstallType::Win32,
            "msix" => InstallType::Msix,
            _ => InstallType::Unknown,
        }
    }

    fn view(code: &str) -> RegView {
        if code == "system32" {
            RegView::System32
        } else {
            RegView::System64
        }
    }

    fn from_row(row: &Row<'_>) -> rusqlite::Result<InstalledApp> {
        let hive = RegRoot::parse(&row.get::<_, String>(14)?).unwrap_or(RegRoot::Hklm);
        let view = view(&row.get::<_, String>(15)?);
        let registry_key: String = row.get(16)?;
        let mut app = InstalledApp::new(row.get::<_, String>(1)?, registry_key, hive, view);
        app.id = row.get(0)?;
        app.publisher = column_string(row, 2)?;
        app.version = column_string(row, 3)?;
        app.install_date = column_string(row, 4)?;
        app.install_location = column_string(row, 5)?.map(std::path::PathBuf::from);
        app.estimated_size = column_u64(row, 6)?;
        app.display_icon = column_string(row, 7)?;
        app.uninstall_string = column_string(row, 8)?;
        app.quiet_uninstall_string = column_string(row, 9)?;
        app.msi_product_code = column_string(row, 10)?;
        app.package_full_name = column_string(row, 11)?;
        app.architecture = architecture(&row.get::<_, String>(12)?);
        app.install_type = install_type(&row.get::<_, String>(13)?);
        app.system_component = row.get::<_, i64>(17)? != 0;
        app.install_source = column_string(row, 18)?;
        app.parent_display_name = column_string(row, 19)?;
        app.release_type = column_string(row, 20)?;
        app.no_modify = row.get::<_, i64>(21)? != 0;
        app.no_repair = row.get::<_, i64>(22)? != 0;
        app.warnings = parse(row.get::<_, Option<String>>(23)?.as_deref()).unwrap_or_default();
        Ok(app)
    }

    /// All applications in the snapshot (optionally including hidden entries), sorted by name.
    pub fn list(conn: &Connection, include_hidden: bool) -> Result<Vec<InstalledApp>> {
        let sql = if include_hidden {
            "SELECT * FROM installed_apps ORDER BY name COLLATE NOCASE"
        } else {
            "SELECT * FROM installed_apps WHERE hidden = 0 ORDER BY name COLLATE NOCASE"
        };
        let mut stmt = conn.prepare(sql).map_err(db)?;
        let rows = stmt.query_map([], from_row).map_err(db)?;
        let mut apps = Vec::new();
        for row in rows {
            apps.push(row.map_err(db)?);
        }
        Ok(apps)
    }

    pub fn snapshot_at(conn: &Connection) -> Result<Option<String>> {
        conn.query_row("SELECT MAX(snapshot_at) FROM installed_apps", [], |row| {
            row.get(0)
        })
        .optional()
        .map_err(db)
    }

    pub fn count(conn: &Connection) -> Result<usize> {
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM installed_apps", [], |row| row.get(0))
            .map_err(db)?;
        Ok(count.max(0) as usize)
    }
}

// ---------------------------------------------------------------- history

pub mod history {
    use super::*;

    /// Insert an uninstall record and return its row id.
    pub fn insert_uninstall(conn: &Connection, record: &UninstallRecord) -> Result<i64> {
        conn.execute(
            "INSERT INTO uninstall_history (app_id, app_name, publisher, version, method, quiet, elevated, started_at, finished_at, duration_ms, exit_code, status, reboot_required, registry_entry_removed, install_dir_removed, verification, error, app_trace, detected_leftovers, removed_items, quarantined_items)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            params![
                record.app_id,
                record.app_name,
                record.publisher,
                record.version,
                method_code(record.method),
                record.quiet,
                record.elevated,
                record.started_at,
                record.finished_at,
                record.duration_ms.map(|v| v as i64),
                record.exit_code,
                status_code(record.status),
                record.reboot_required,
                record.registry_entry_removed,
                record.install_dir_removed,
                record.verification,
                record.error,
                record.app_trace,
                record.detected_leftovers,
                record.removed_items,
                record.quarantined_items,
            ],
        )
        .map_err(db)?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_uninstall_leftovers(
        conn: &Connection,
        id: i64,
        detected: i64,
        removed: i64,
        quarantined: i64,
    ) -> Result<()> {
        conn.execute("UPDATE uninstall_history SET detected_leftovers = ?2, removed_items = ?3, quarantined_items = ?4 WHERE id = ?1", params![id, detected, removed, quarantined]).map_err(db)?;
        Ok(())
    }

    fn method_code(method: UninstallMethod) -> &'static str {
        match method {
            UninstallMethod::Msi => "msi",
            UninstallMethod::Exe => "exe",
            UninstallMethod::Msix => "msix",
            UninstallMethod::None => "none",
        }
    }

    fn status_code(status: OperationStatus) -> &'static str {
        match status {
            OperationStatus::Success => "success",
            OperationStatus::Partial => "partial",
            OperationStatus::Failed => "failed",
            OperationStatus::Cancelled => "cancelled",
        }
    }

    fn uninstall_from_row(row: &Row<'_>) -> rusqlite::Result<UninstallRecord> {
        let mut record = UninstallRecord::new(
            &InstalledApp::new("", "", RegRoot::Hkcu, RegView::System64),
            UninstallMethod::None,
            false,
            false,
        );
        record.id = row.get(0)?;
        record.app_id = row.get(1)?;
        record.app_name = row.get(2)?;
        record.publisher = column_string(row, 3)?;
        record.version = column_string(row, 4)?;
        record.method = UninstallMethod::from_db(&row.get::<_, String>(5)?);
        record.quiet = row.get::<_, i64>(6)? != 0;
        record.elevated = row.get::<_, i64>(7)? != 0;
        record.started_at = row.get(8)?;
        record.finished_at = column_string(row, 9)?;
        record.duration_ms = column_u64(row, 10)?;
        record.exit_code = row.get(11)?;
        record.status = OperationStatus::from_db(&row.get::<_, String>(12)?);
        record.reboot_required = row.get::<_, i64>(13)? != 0;
        record.registry_entry_removed = row.get::<_, i64>(14)? != 0;
        record.install_dir_removed = row.get::<_, i64>(15)? != 0;
        record.verification = row.get(16)?;
        record.error = column_string(row, 17)?;
        record.app_trace = column_string(row, 18)?;
        record.detected_leftovers = row.get(19)?;
        record.removed_items = row.get(20)?;
        record.quarantined_items = row.get(21)?;
        Ok(record)
    }

    pub fn list_uninstalls(conn: &Connection, limit: usize) -> Result<Vec<UninstallRecord>> {
        let mut stmt = conn
            .prepare("SELECT * FROM uninstall_history ORDER BY started_at DESC, id DESC LIMIT ?1")
            .map_err(db)?;
        let rows = stmt
            .query_map([limit as i64], uninstall_from_row)
            .map_err(db)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db)
    }

    pub fn insert_cleanup(conn: &Connection, record: &CleanupRecord) -> Result<()> {
        conn.execute(
            "INSERT INTO cleanup_sessions (id, app_name, mode, started_at, finished_at, cancelled, total_items, succeeded, failed, skipped, processed_bytes, backups, status, report)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                record.id,
                record.app_name,
                record.mode,
                record.started_at,
                record.finished_at,
                record.status == OperationStatus::Cancelled,
                record.total_items,
                record.succeeded,
                record.failed,
                record.total_items - record.succeeded - record.failed,
                record.bytes_processed as i64,
                record.backups,
                status_code(record.status),
                "",
            ],
        )
        .map_err(db)?;
        Ok(())
    }

    fn cleanup_from_row(row: &Row<'_>) -> rusqlite::Result<CleanupRecord> {
        let total: i64 = row.get(6)?;
        let succeeded: i64 = row.get(7)?;
        let failed: i64 = row.get(8)?;
        Ok(CleanupRecord {
            id: row.get(0)?,
            kind: OperationKind::Cleanup,
            app_name: row.get(1)?,
            mode: row.get(2)?,
            status: OperationStatus::from_db(&row.get::<_, String>(12)?),
            started_at: row.get(3)?,
            finished_at: column_string(row, 4)?,
            duration_ms: None,
            total_items: total,
            succeeded,
            failed,
            bytes_processed: row.get::<_, i64>(10)?.max(0) as u64,
            backups: row.get(11)?,
            error: None,
        })
    }

    pub fn list_cleanups(conn: &Connection, limit: usize) -> Result<Vec<CleanupRecord>> {
        let mut stmt = conn
            .prepare("SELECT * FROM cleanup_sessions ORDER BY started_at DESC LIMIT ?1")
            .map_err(db)?;
        let rows = stmt
            .query_map([limit as i64], cleanup_from_row)
            .map_err(db)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db)
    }

    /// The dashboard feed: the most recent operations of every kind, newest first.
    pub fn activities(conn: &Connection, limit: usize) -> Result<Vec<Activity>> {
        let mut out = Vec::new();
        let mut stmt = conn
            .prepare("SELECT app_name, status, started_at, verification, reboot_required FROM uninstall_history ORDER BY started_at DESC LIMIT ?1")
            .map_err(db)?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                Ok(Activity {
                    kind: OperationKind::Uninstall,
                    title: r.get::<_, String>(0)?,
                    status: OperationStatus::from_db(&r.get::<_, String>(1)?),
                    timestamp: r.get(2)?,
                    detail: if r.get::<_, i64>(4)? != 0 {
                        "reboot required".to_string()
                    } else {
                        r.get::<_, String>(3)?
                    },
                })
            })
            .map_err(db)?;
        for row in rows {
            out.push(row.map_err(db)?);
        }
        let mut stmt = conn.prepare("SELECT app_name, status, started_at, succeeded, total_items FROM cleanup_sessions ORDER BY started_at DESC LIMIT ?1").map_err(db)?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                let succeeded: i64 = r.get(3)?;
                let total: i64 = r.get(4)?;
                Ok(Activity {
                    kind: OperationKind::Cleanup,
                    title: r.get::<_, String>(0)?,
                    status: OperationStatus::from_db(&r.get::<_, String>(1)?),
                    timestamp: r.get(2)?,
                    detail: format!("{succeeded}/{total} items"),
                })
            })
            .map_err(db)?;
        for row in rows {
            out.push(row.map_err(db)?);
        }
        let mut stmt = conn.prepare("SELECT target_name, started_at, candidates, high FROM scan_runs ORDER BY started_at DESC LIMIT ?1").map_err(db)?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                let high: i64 = r.get(3)?;
                let candidates: i64 = r.get(2)?;
                Ok(Activity {
                    kind: OperationKind::Scan,
                    title: r.get::<_, String>(0)?,
                    status: OperationStatus::Success,
                    timestamp: r.get(1)?,
                    detail: format!("{candidates} candidates, {high} high confidence"),
                })
            })
            .map_err(db)?;
        for row in rows {
            out.push(row.map_err(db)?);
        }
        out.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        out.truncate(limit);
        Ok(out)
    }

    /// Aggregate numbers for the dashboard.
    #[derive(Debug, Clone, Default, PartialEq, Serialize, serde::Deserialize)]
    pub struct HistoryStats {
        pub uninstall_count: i64,
        pub cleanup_count: i64,
        pub bytes_processed: u64,
        pub items_quarantined: i64,
        pub last_activity: Option<String>,
    }

    pub fn stats(conn: &Connection) -> Result<HistoryStats> {
        let uninstall_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM uninstall_history", [], |r| r.get(0))
            .map_err(db)?;
        let cleanup_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM cleanup_sessions", [], |r| r.get(0))
            .map_err(db)?;
        let bytes_processed: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(processed_bytes), 0) FROM cleanup_sessions",
                [],
                |r| r.get(0),
            )
            .map_err(db)?;
        let items_quarantined: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM quarantine_entries WHERE status = 'quarantined'",
                [],
                |r| r.get(0),
            )
            .map_err(db)?;
        let last_activity: Option<String> = conn
            .query_row(
                "SELECT MAX(t) FROM (SELECT MAX(started_at) AS t FROM uninstall_history UNION ALL SELECT MAX(started_at) FROM cleanup_sessions UNION ALL SELECT MAX(started_at) FROM scan_runs)",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?
            .flatten();
        Ok(HistoryStats {
            uninstall_count,
            cleanup_count,
            bytes_processed: bytes_processed.max(0) as u64,
            items_quarantined,
            last_activity,
        })
    }
}

// ---------------------------------------------------------------- scans

pub mod scans {
    use super::*;

    /// One stored scan run (without the full report).
    #[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
    pub struct ScanRunSummary {
        pub id: String,
        pub target_name: String,
        pub target_kind: String,
        pub started_at: String,
        pub duration_ms: u64,
        pub candidates: usize,
        pub high: usize,
        pub medium: usize,
        pub low: usize,
        pub matched_bytes: u64,
    }

    pub fn save_report(conn: &Connection, report: &ScanReport) -> Result<()> {
        conn.execute(
            "INSERT OR REPLACE INTO scan_runs (id, target_name, target_publisher, target_version, install_location, target_kind, started_at, finished_at, duration_ms, cancelled, candidates, high, medium, low, matched_bytes, report, errors)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                report.id,
                report.target.name,
                report.target.publisher,
                report.target.version,
                report.target.install_location(),
                match &report.target.kind {
                    crate::models::scan_result::TargetKind::App(app) => format!("app:{}", app.id),
                    crate::models::scan_result::TargetKind::AdHoc { .. } => "adhoc".to_string(),
                },
                report.started_at,
                report.finished_at,
                report.duration_ms as i64,
                report.cancelled,
                report.items.len() as i64,
                report.stats.high as i64,
                report.stats.medium as i64,
                report.stats.low as i64,
                report.stats.matched_bytes as i64,
                json(report)?,
                report.errors.join("\n"),
            ],
        )
        .map_err(db)?;
        Ok(())
    }

    fn summary_from_row(row: &Row<'_>) -> rusqlite::Result<ScanRunSummary> {
        Ok(ScanRunSummary {
            id: row.get(0)?,
            target_name: row.get(1)?,
            target_kind: row.get(5)?,
            started_at: row.get(6)?,
            duration_ms: row.get::<_, i64>(8)?.max(0) as u64,
            candidates: row.get::<_, i64>(10)?.max(0) as usize,
            high: row.get::<_, i64>(11)?.max(0) as usize,
            medium: row.get::<_, i64>(12)?.max(0) as usize,
            low: row.get::<_, i64>(13)?.max(0) as usize,
            matched_bytes: row.get::<_, i64>(14)?.max(0) as u64,
        })
    }

    pub fn recent(conn: &Connection, limit: usize) -> Result<Vec<ScanRunSummary>> {
        let mut stmt = conn
            .prepare("SELECT * FROM scan_runs ORDER BY started_at DESC LIMIT ?1")
            .map_err(db)?;
        let rows = stmt
            .query_map([limit as i64], summary_from_row)
            .map_err(db)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db)
    }

    pub fn load_report(conn: &Connection, id: &str) -> Result<Option<ScanReport>> {
        let text: Option<String> = conn
            .query_row("SELECT report FROM scan_runs WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db)?;
        Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
    }

    pub fn latest_for_target(conn: &Connection, name: &str) -> Result<Option<ScanReport>> {
        let text: Option<String> = conn
            .query_row("SELECT report FROM scan_runs WHERE target_name = ?1 COLLATE NOCASE ORDER BY started_at DESC LIMIT 1", [name], |r| r.get(0))
            .optional()
            .map_err(db)?;
        Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
    }

    pub fn delete_older_than(conn: &Connection, before: &str) -> Result<usize> {
        let count = conn
            .execute("DELETE FROM scan_runs WHERE started_at < ?1", [before])
            .map_err(db)?;
        Ok(count)
    }
}

// ---------------------------------------------------------------- cleanup

pub mod cleanup {
    use super::*;
    use crate::models::cleanup_item::{CleanupItemResult, CleanupReport, ItemOutcome};

    /// Store a cleanup report (session + per-item rows).
    pub fn save_report(conn: &Connection, report: &CleanupReport) -> Result<()> {
        let tx = conn.unchecked_transaction().map_err(db)?;
        tx.execute(
            "INSERT INTO cleanup_sessions (id, app_name, mode, started_at, finished_at, cancelled, total_items, succeeded, failed, skipped, processed_bytes, backups, status, report)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                report.session_id,
                report.app_name,
                mode_code(report.mode),
                report.started_at,
                report.finished_at,
                report.cancelled,
                report.results.len() as i64,
                report.success_count() as i64,
                report.failed_count() as i64,
                report.skipped_count() as i64,
                report.processed_bytes() as i64,
                report.backup_count() as i64,
                status_text(report.status()),
                json(report)?,
            ],
        )
        .map_err(db)?;
        for result in &report.results {
            let (outcome, message, bytes, backup) = outcome_parts(&result.outcome);
            tx.execute(
                "INSERT INTO cleanup_items (session_id, kind, label, location, action, outcome, message, bytes, backup, confidence) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![report.session_id, "component", result.label, result.location, result.action, outcome, message, bytes as i64, backup, ""],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        Ok(())
    }

    fn status_text(status: OperationStatus) -> &'static str {
        match status {
            OperationStatus::Success => "success",
            OperationStatus::Partial => "partial",
            OperationStatus::Failed => "failed",
            OperationStatus::Cancelled => "cancelled",
        }
    }

    pub fn mode_code(mode: crate::models::cleanup_item::CleanupMode) -> &'static str {
        use crate::models::cleanup_item::CleanupMode;
        match mode {
            CleanupMode::DryRun => "dry_run",
            CleanupMode::Quarantine => "quarantine",
            CleanupMode::PermanentDelete => "permanent_delete",
        }
    }

    fn outcome_parts(outcome: &ItemOutcome) -> (&'static str, Option<String>, u64, Option<String>) {
        match outcome {
            ItemOutcome::Success {
                bytes,
                backup,
                simulated,
            } => (
                if *simulated { "simulated" } else { "success" },
                None,
                *bytes,
                backup.clone(),
            ),
            ItemOutcome::Failed { message } => ("failed", Some(message.clone()), 0, None),
            ItemOutcome::Skipped { reason } => ("skipped", Some(reason.clone()), 0, None),
        }
    }

    pub fn list_sessions(conn: &Connection, limit: usize) -> Result<Vec<CleanupRecord>> {
        history::list_cleanups(conn, limit)
    }

    pub fn items(conn: &Connection, session_id: &str) -> Result<Vec<CleanupItemResult>> {
        let mut stmt = conn.prepare("SELECT label, location, action, outcome, message, bytes FROM cleanup_items WHERE session_id = ?1 ORDER BY id").map_err(db)?;
        let rows = stmt
            .query_map([session_id], |r| {
                let outcome: String = r.get(3)?;
                let message: Option<String> = r.get(4)?;
                let bytes: i64 = r.get(5)?;
                Ok(CleanupItemResult {
                    label: r.get(0)?,
                    location: r.get(1)?,
                    action: r.get(2)?,
                    outcome: match outcome.as_str() {
                        "success" => ItemOutcome::Success {
                            bytes: bytes.max(0) as u64,
                            backup: None,
                            simulated: false,
                        },
                        "simulated" => ItemOutcome::Success {
                            bytes: bytes.max(0) as u64,
                            backup: None,
                            simulated: true,
                        },
                        "failed" => ItemOutcome::Failed {
                            message: message.unwrap_or_default(),
                        },
                        _ => ItemOutcome::Skipped {
                            reason: message.unwrap_or_default(),
                        },
                    },
                    duration_ms: 0,
                })
            })
            .map_err(db)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db)
    }
}

// ---------------------------------------------------------------- quarantine

pub mod quarantine {
    use super::*;

    /// Upsert: `INSERT OR REPLACE` would delete the existing row to replace it, and the
    /// `ON DELETE CASCADE` of `quarantine_entries` would drop every entry of that
    /// session - including the ones this call does not re-insert.
    pub fn sync_sessions(conn: &Connection, sessions: &[QuarantineSession]) -> Result<()> {
        let tx = conn.unchecked_transaction().map_err(db)?;
        for session in sessions {
            tx.execute(
                "INSERT INTO quarantine_sessions (id, created_at, app_name, mode, entry_count, restorable_count, total_size, status) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(id) DO UPDATE SET created_at=excluded.created_at, app_name=excluded.app_name, mode=excluded.mode, entry_count=excluded.entry_count, restorable_count=excluded.restorable_count, total_size=excluded.total_size, status=excluded.status",
                params![session.id, session.created_at, session.app_name, "quarantine", session.entry_count as i64, session.restorable_count as i64, session.total_size as i64, session.status.label()],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        Ok(())
    }

    pub fn sync_entries(conn: &Connection, entries: &[QuarantineEntry]) -> Result<()> {
        let tx = conn.unchecked_transaction().map_err(db)?;
        for entry in entries {
            tx.execute(
                "INSERT OR REPLACE INTO quarantine_entries (id, session_id, kind, original_location, original_native, stored_path, size, created_at, status, restored_at, registry_backup, component_backup)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    entry.id,
                    entry.session_id,
                    enum_code(&entry.kind)?,
                    entry.original_location,
                    entry.original_native.as_ref().map(|p| p.to_string_lossy().to_string()),
                    entry.stored_path.as_ref().map(|p| p.to_string_lossy().to_string()),
                    entry.size as i64,
                    entry.created_at,
                    enum_code(&entry.status)?,
                    entry.restored_at,
                    entry.registry_backup.as_ref().map(json).transpose()?,
                    entry.component_backup.as_ref().map(json).transpose()?,
                ],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        Ok(())
    }

    pub fn sessions(conn: &Connection) -> Result<Vec<QuarantineSession>> {
        let mut stmt = conn.prepare("SELECT id, created_at, app_name, entry_count, restorable_count, total_size, status FROM quarantine_sessions ORDER BY created_at DESC").map_err(db)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(QuarantineSession {
                    id: r.get(0)?,
                    created_at: r.get(1)?,
                    app_name: r.get(2)?,
                    entry_count: r.get::<_, i64>(3)?.max(0) as usize,
                    restorable_count: r.get::<_, i64>(4)?.max(0) as usize,
                    total_size: r.get::<_, i64>(5)?.max(0) as u64,
                    status: OperationStatus::from_db(&r.get::<_, String>(6)?),
                })
            })
            .map_err(db)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db)
    }

    pub fn entries(conn: &Connection, session_id: &str) -> Result<Vec<QuarantineEntry>> {
        let mut stmt = conn.prepare("SELECT id, session_id, kind, original_location, original_native, stored_path, size, created_at, status, restored_at, registry_backup, component_backup FROM quarantine_entries WHERE session_id = ?1 ORDER BY created_at, id").map_err(db)?;
        let rows = stmt
            .query_map([session_id], |r| {
                let kind: String = r.get(2)?;
                let status: String = r.get(8)?;
                Ok(QuarantineEntry {
                    id: r.get(0)?,
                    session_id: r.get(1)?,
                    kind: serde_json::from_str(&format!("\"{kind}\""))
                        .unwrap_or(crate::models::quarantine::QuarantineEntryKind::File),
                    original_location: r.get(3)?,
                    original_native: column_string(r, 4)?.map(std::path::PathBuf::from),
                    stored_path: column_string(r, 5)?.map(std::path::PathBuf::from),
                    size: r.get::<_, i64>(6)?.max(0) as u64,
                    created_at: r.get(7)?,
                    status: serde_json::from_str(&format!("\"{status}\""))
                        .unwrap_or(crate::models::quarantine::QuarantineStatus::Purged),
                    restored_at: column_string(r, 9)?,
                    registry_backup: column_string(r, 10)?
                        .and_then(|t| serde_json::from_str(&t).ok()),
                    component_backup: column_string(r, 11)?
                        .and_then(|t| serde_json::from_str(&t).ok()),
                })
            })
            .map_err(db)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db)
    }

    pub fn restorable_bytes(conn: &Connection) -> Result<u64> {
        conn.query_row("SELECT COALESCE(SUM(size), 0) FROM quarantine_entries WHERE status = 'quarantined' AND stored_path IS NOT NULL", [], |r| r.get::<_, i64>(0)).map(|v| v.max(0) as u64).map_err(db)
    }
}

// ---------------------------------------------------------------- registry backups

pub mod backups {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
    pub struct RegistryBackupRecord {
        pub id: i64,
        pub created_at: String,
        pub root: String,
        pub view: String,
        pub key_path: String,
        pub value_name: Option<String>,
        pub value_count: usize,
        pub key_count: usize,
        pub backup: String,
        pub reg_file: Option<String>,
        pub reason: String,
        pub restored_at: Option<String>,
    }

    pub fn insert(
        conn: &Connection,
        backup: &crate::models::quarantine::RegistryBackup,
        reg_file: Option<&str>,
        reason: &str,
    ) -> Result<i64> {
        conn.execute(
            "INSERT INTO registry_backups (created_at, root, view, key_path, value_name, value_count, key_count, backup, reg_file, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                backup.captured_at,
                backup.root.display(),
                format!("{:?}", backup.view).to_lowercase(),
                backup.key_path,
                if backup.values.len() == 1 && backup.subkeys.is_empty() { backup.values.first().map(|v| v.name.clone()) } else { None },
                backup.value_count() as i64,
                backup.key_count() as i64,
                json(backup)?,
                reg_file,
                reason,
            ],
        )
        .map_err(db)?;
        Ok(conn.last_insert_rowid())
    }

    /// Mark the backup stored in `reg_file` as restored (no-op when already marked).
    pub fn mark_restored_by_file(conn: &Connection, reg_file: &str, at: &str) -> Result<usize> {
        let rows = conn
            .execute(
                "UPDATE registry_backups SET restored_at = ?2 WHERE reg_file = ?1 AND restored_at IS NULL",
                params![reg_file, at],
            )
            .map_err(db)?;
        Ok(rows)
    }

    pub fn mark_restored(conn: &Connection, id: i64, at: &str) -> Result<()> {
        conn.execute(
            "UPDATE registry_backups SET restored_at = ?2 WHERE id = ?1",
            params![id, at],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn recent(conn: &Connection, limit: usize) -> Result<Vec<RegistryBackupRecord>> {
        let mut stmt = conn.prepare("SELECT id, created_at, root, view, key_path, value_name, value_count, key_count, backup, reg_file, reason, restored_at FROM registry_backups ORDER BY created_at DESC LIMIT ?1").map_err(db)?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                Ok(RegistryBackupRecord {
                    id: r.get(0)?,
                    created_at: r.get(1)?,
                    root: r.get(2)?,
                    view: r.get(3)?,
                    key_path: r.get(4)?,
                    value_name: column_string(r, 5)?,
                    value_count: r.get::<_, i64>(6)?.max(0) as usize,
                    key_count: r.get::<_, i64>(7)?.max(0) as usize,
                    backup: r.get(8)?,
                    reg_file: column_string(r, 9)?,
                    reason: r.get(10)?,
                    restored_at: column_string(r, 11)?,
                })
            })
            .map_err(db)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db)
    }

    pub fn delete_older_than(conn: &Connection, before: &str) -> Result<usize> {
        let count = conn
            .execute(
                "DELETE FROM registry_backups WHERE created_at < ?1 AND restored_at IS NULL",
                [before],
            )
            .map_err(db)?;
        Ok(count)
    }
}

// ---------------------------------------------------------------- settings

pub mod settings {
    use super::*;

    const APP_SETTINGS_KEY: &str = "app.settings";

    pub fn get(conn: &Connection, key: &str) -> Result<Option<String>> {
        conn.query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .optional()
        .map_err(db)
    }

    pub fn set(conn: &Connection, key: &str, value: &str) -> Result<()> {
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
            params![key, value, crate::utils::format::now_iso()],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn load_app_settings(conn: &Connection) -> Settings {
        let text: Option<String> = get(conn, APP_SETTINGS_KEY).unwrap_or(None);
        text.and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save_app_settings(conn: &Connection, settings: &Settings) -> Result<()> {
        set(conn, APP_SETTINGS_KEY, &json(settings)?)
    }

    /// Remove settings and other user data (used by "reset application data").
    pub fn clear_all(conn: &Connection) -> Result<()> {
        conn.execute("DELETE FROM settings", []).map_err(db)?;
        Ok(())
    }
}

// ---------------------------------------------------------------- logs

pub mod logs {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
    pub struct LogRecord {
        pub id: i64,
        pub started_at: String,
        pub finished_at: Option<String>,
        pub kind: String,
        pub status: String,
        pub app_name: Option<String>,
        pub summary: String,
        pub file_path: Option<String>,
        pub size_bytes: u64,
    }

    pub fn insert(
        conn: &Connection,
        kind: OperationKind,
        status: OperationStatus,
        app_name: Option<&str>,
        summary: &str,
        file_path: Option<&str>,
        size_bytes: u64,
    ) -> Result<i64> {
        conn.execute(
            "INSERT INTO operation_logs (started_at, kind, status, app_name, summary, file_path, size_bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![crate::utils::format::now_iso(), kind.label(), status.label(), app_name, summary, file_path, size_bytes as i64],
        )
        .map_err(db)?;
        Ok(conn.last_insert_rowid())
    }

    pub fn finish(conn: &Connection, id: i64, status: OperationStatus) -> Result<()> {
        conn.execute(
            "UPDATE operation_logs SET finished_at = ?2, status = ?3 WHERE id = ?1",
            params![id, crate::utils::format::now_iso(), status.label()],
        )
        .map_err(db)?;
        Ok(())
    }

    pub fn recent(conn: &Connection, limit: usize) -> Result<Vec<LogRecord>> {
        let mut stmt = conn.prepare("SELECT id, started_at, finished_at, kind, status, app_name, summary, file_path, size_bytes FROM operation_logs ORDER BY started_at DESC LIMIT ?1").map_err(db)?;
        let rows = stmt
            .query_map([limit as i64], |r| {
                Ok(LogRecord {
                    id: r.get(0)?,
                    started_at: r.get(1)?,
                    finished_at: column_string(r, 2)?,
                    kind: r.get(3)?,
                    status: r.get(4)?,
                    app_name: column_string(r, 5)?,
                    summary: r.get(6)?,
                    file_path: column_string(r, 7)?,
                    size_bytes: r.get::<_, i64>(8)?.max(0) as u64,
                })
            })
            .map_err(db)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::Database;
    use crate::models::application::{AppWarning, Architecture, InstallType};
    use crate::models::cleanup_item::{CleanupItemResult, CleanupMode, CleanupReport, ItemOutcome};
    use crate::models::history::{
        OperationKind, OperationStatus, UninstallMethod, UninstallRecord,
    };
    use crate::models::quarantine::{
        QuarantineEntry, QuarantineEntryKind, QuarantineSession, QuarantineStatus, RegistryBackup,
    };
    use crate::models::scan_result::{ComponentKind, Confidence, ScanItem, ScanReport, ScanTarget};
    use crate::models::settings::{Language, Settings};

    fn sample_app(name: &str) -> InstalledApp {
        let mut app = InstalledApp::new(
            name,
            format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{name}"),
            RegRoot::Hklm,
            RegView::System64,
        );
        app.publisher = Some("Vendor".into());
        app.version = Some("1.2.3".into());
        app.install_location = Some(std::path::PathBuf::from(r"C:\Program Files\App"));
        app.estimated_size = Some(2048);
        app.uninstall_string = Some(r#""C:\Program Files\App\un.exe""#.into());
        app.architecture = Architecture::X64;
        app.install_type = InstallType::Win32;
        app.warnings = vec![AppWarning::InstallDirMissing];
        app
    }

    #[test]
    fn installed_apps_snapshot_round_trip() {
        let db = Database::open_in_memory().unwrap();
        db.with(|conn| {
            assert_eq!(apps::count(conn)?, 0);
            assert_eq!(
                apps::replace_snapshot(
                    conn,
                    &[sample_app("Zoom"), sample_app("Adobe Reader")],
                    "2026-01-01T00:00:00Z"
                )?,
                2
            );
            let all = apps::list(conn, true)?;
            assert_eq!(all.len(), 2);
            assert_eq!(all[0].name, "Adobe Reader");
            let zoom = all.iter().find(|a| a.name == "Zoom").unwrap();
            assert_eq!(zoom.publisher.as_deref(), Some("Vendor"));
            assert_eq!(zoom.estimated_size, Some(2048));
            assert_eq!(zoom.architecture, Architecture::X64);
            assert_eq!(zoom.install_type, InstallType::Win32);
            assert_eq!(zoom.warnings, vec![AppWarning::InstallDirMissing]);
            assert_eq!(
                zoom.registry_key,
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom"
            );
            assert_eq!(
                apps::snapshot_at(conn)?.as_deref(),
                Some("2026-01-01T00:00:00Z")
            );
            let mut hidden = sample_app("Hidden");
            hidden.system_component = true;
            apps::replace_snapshot(conn, &[sample_app("Zoom"), hidden], "later")?;
            assert_eq!(apps::list(conn, false)?.len(), 1);
            assert_eq!(apps::list(conn, true)?.len(), 2);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn history_and_activities() {
        let db = Database::open_in_memory().unwrap();
        db.with(|conn| {
            let mut record =
                UninstallRecord::new(&sample_app("Zoom"), UninstallMethod::Exe, true, false);
            record.status = OperationStatus::Success;
            record.exit_code = Some(0);
            record.app_trace = Some("{}".into());
            let id = history::insert_uninstall(conn, &record)?;
            assert_eq!(id, 1);
            history::update_uninstall_leftovers(conn, id, 5, 4, 3)?;
            let list = history::list_uninstalls(conn, 10)?;
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].method, UninstallMethod::Exe);
            assert!(list[0].quiet && !list[0].elevated);
            assert_eq!(list[0].exit_code, Some(0));
            assert_eq!(list[0].status, OperationStatus::Success);
            assert_eq!(
                (
                    list[0].detected_leftovers,
                    list[0].removed_items,
                    list[0].quarantined_items
                ),
                (5, 4, 3)
            );

            let mut results = CleanupReport::new("c1", "Zoom", CleanupMode::Quarantine);
            results.results.push(CleanupItemResult {
                label: "Zoom".into(),
                location: r"C:\Zoom".into(),
                action: "Quarantine folder".into(),
                outcome: ItemOutcome::Success {
                    bytes: 1234,
                    backup: Some("objects/c1/C/Zoom".into()),
                    simulated: false,
                },
                duration_ms: 5,
            });
            results.results.push(CleanupItemResult {
                label: "Key".into(),
                location: r"HKCU\Software\Zoom".into(),
                action: "Delete registry key".into(),
                outcome: ItemOutcome::Failed {
                    message: "access denied".into(),
                },
                duration_ms: 1,
            });
            results.results.push(CleanupItemResult {
                label: "Gone".into(),
                location: r"C:\Gone".into(),
                action: "Quarantine folder".into(),
                outcome: ItemOutcome::Skipped {
                    reason: "missing".into(),
                },
                duration_ms: 0,
            });
            cleanup::save_report(conn, &results)?;
            let sessions = cleanup::list_sessions(conn, 10)?;
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].total_items, 3);
            assert_eq!(sessions[0].succeeded, 1);
            assert_eq!(sessions[0].bytes_processed, 1234);
            let items = cleanup::items(conn, "c1")?;
            assert_eq!(items.len(), 3);
            assert!(
                items[0].success()
                    && items[1].failed()
                    && matches!(items[2].outcome, ItemOutcome::Skipped { .. })
            );

            let mut report = ScanReport::empty(ScanTarget::adhoc("Zoom", None, None, vec![]));
            report.items = vec![ScanItem::new(ComponentKind::Directory, "Zoom", r"C:\Zoom")];
            report.items[0].confidence = Confidence::High;
            report.stats.high = 1;
            scans::save_report(conn, &report)?;
            let recent = scans::recent(conn, 10)?;
            assert_eq!(recent.len(), 1);
            assert_eq!(recent[0].target_name, "Zoom");
            assert_eq!(recent[0].high, 1);
            assert_eq!(recent[0].target_kind, "adhoc");
            let loaded = scans::load_report(conn, &report.id)?.unwrap();
            assert_eq!(loaded.id, report.id);
            assert_eq!(loaded.items.len(), 1);
            assert!(scans::load_report(conn, "missing")?.is_none());
            assert!(scans::latest_for_target(conn, "zoom")?.is_some());

            let activities = history::activities(conn, 10)?;
            assert!(
                activities
                    .iter()
                    .any(|a| a.kind == OperationKind::Scan && a.detail.contains("1 high")),
                "{activities:?}"
            );
            assert!(
                activities
                    .iter()
                    .any(|a| a.kind == OperationKind::Cleanup && a.detail == "1/3 items"),
                "{activities:?}"
            );
            assert!(
                activities
                    .iter()
                    .any(|a| a.kind == OperationKind::Uninstall),
                "{activities:?}"
            );
            assert!(
                activities
                    .windows(2)
                    .all(|w| w[0].timestamp >= w[1].timestamp),
                "newest first"
            );

            let stats = history::stats(conn)?;
            assert_eq!(stats.uninstall_count, 1);
            assert_eq!(stats.cleanup_count, 1);
            assert_eq!(stats.bytes_processed, 1234);
            assert!(stats.last_activity.is_some());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn syncing_sessions_keeps_the_entries_of_other_sessions() {
        use crate::models::quarantine::{QuarantineEntry, QuarantineEntryKind, QuarantineStatus};
        let db = Database::open_in_memory().unwrap();
        let session = |id: &str| QuarantineSession {
            id: id.into(),
            created_at: "2026-01-03T00:00:00Z".into(),
            app_name: "Zoom".into(),
            entry_count: 1,
            restorable_count: 1,
            total_size: 10,
            status: OperationStatus::Success,
        };
        let entry = |id: &str, session: &str| QuarantineEntry {
            id: id.into(),
            session_id: session.into(),
            kind: QuarantineEntryKind::File,
            original_location: format!(r"C:\Apps\{id}"),
            original_native: None,
            stored_path: None,
            size: 10,
            created_at: "2026-01-03T00:00:00Z".into(),
            status: QuarantineStatus::Quarantined,
            restored_at: None,
            registry_backup: None,
            component_backup: None,
        };
        db.with(|conn| {
            quarantine::sync_sessions(conn, &[session("a")])?;
            quarantine::sync_entries(conn, &[entry("a1", "a")])?;
            // A cleanup mirrors every session on disk but only its own entries.
            quarantine::sync_sessions(conn, &[session("a"), session("b")])?;
            quarantine::sync_entries(conn, &[entry("b1", "b")])?;
            let left: i64 = conn
                .query_row(
                    "SELECT count(*) FROM quarantine_entries WHERE session_id = 'a'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(left, 1, "re-syncing a session must not drop its entries");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn quarantine_backups_settings_logs() {
        let db = Database::open_in_memory().unwrap();
        db.with(|conn| {
            let session = QuarantineSession {
                id: "s1".into(),
                created_at: "2026-01-03T00:00:00Z".into(),
                app_name: "Zoom".into(),
                entry_count: 2,
                restorable_count: 1,
                total_size: 100,
                status: OperationStatus::Success,
            };
            quarantine::sync_sessions(conn, &[session])?;
            let backup = RegistryBackup {
                root: RegRoot::Hkcu,
                view: RegView::System64,
                key_path: r"Software\Zoom".into(),
                values: vec![],
                subkeys: vec![],
                captured_at: "2026-01-03T00:00:00Z".into(),
            };
            let entry = QuarantineEntry {
                id: "e1".into(),
                session_id: "s1".into(),
                kind: QuarantineEntryKind::Directory,
                original_location: r"C:\Zoom".into(),
                original_native: Some(std::path::PathBuf::from(r"C:\Zoom")),
                stored_path: Some(std::path::PathBuf::from("C/Zoom")),
                size: 100,
                created_at: "2026-01-03T00:00:00Z".into(),
                status: QuarantineStatus::Quarantined,
                restored_at: None,
                registry_backup: None,
                component_backup: None,
            };
            let entry2 = QuarantineEntry {
                id: "e2".into(),
                session_id: "s1".into(),
                kind: QuarantineEntryKind::RegistryKey,
                original_location: r"HKCU\Software\Zoom".into(),
                original_native: None,
                stored_path: None,
                size: 0,
                created_at: "2026-01-03T00:00:00Z".into(),
                status: QuarantineStatus::Quarantined,
                restored_at: None,
                registry_backup: Some(backup.clone()),
                component_backup: None,
            };
            quarantine::sync_entries(conn, &[entry, entry2])?;
            assert_eq!(quarantine::sessions(conn)?.len(), 1);
            let entries = quarantine::entries(conn, "s1")?;
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].kind, QuarantineEntryKind::Directory);
            assert_eq!(
                entries[1].registry_backup.as_ref().unwrap().key_path,
                r"Software\Zoom"
            );
            assert_eq!(quarantine::restorable_bytes(conn)?, 100);
            let backup_id = backups::insert(
                conn,
                &backup,
                Some(r"C:\backups\x.reg"),
                "orphan uninstall entry",
            )?;
            backups::mark_restored(conn, backup_id, "2026-01-04T00:00:00Z")?;
            let recent = backups::recent(conn, 10)?;
            assert_eq!(recent.len(), 1);
            assert_eq!(recent[0].key_count, 1);
            assert!(recent[0].restored_at.is_some());
            assert_eq!(recent[0].view, "system64");

            let settings = Settings::default();
            settings::save_app_settings(conn, &settings)?;
            let mut changed = settings.clone();
            changed.general.language = Language::SimplifiedChinese;
            settings::save_app_settings(conn, &changed)?;
            assert_eq!(
                settings::load_app_settings(conn).general.language,
                Language::SimplifiedChinese
            );
            settings::set(conn, "ui.last_page", "installed")?;
            assert_eq!(
                settings::get(conn, "ui.last_page")?.as_deref(),
                Some("installed")
            );
            settings::clear_all(conn)?;
            assert!(settings::get(conn, "ui.last_page")?.is_none());
            assert_eq!(settings::load_app_settings(conn), Settings::default());

            let log_id = logs::insert(
                conn,
                OperationKind::Scan,
                OperationStatus::Success,
                Some("Zoom"),
                "scan done",
                None,
                0,
            )?;
            logs::finish(conn, log_id, OperationStatus::Success)?;
            let logs = logs::recent(conn, 10)?;
            assert_eq!(logs[0].summary, "scan done");
            assert!(logs[0].finished_at.is_some());
            assert_eq!(json(&vec!["a"])?, "[\"a\"]");
            assert!(parse::<Vec<u8>>(Some("not json")).is_none());
            assert_eq!(
                cleanup::mode_code(CleanupMode::PermanentDelete),
                "permanent_delete"
            );
            assert_eq!(scans::delete_older_than(conn, "2999")?, 0);
            assert_eq!(backups::delete_older_than(conn, "2999")?, 0);
            let stats = history::stats(conn)?;
            assert_eq!(stats.items_quarantined, 2);
            Ok(())
        })
        .unwrap();
    }
}
