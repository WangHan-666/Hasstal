//! History: uninstall and cleanup records, the activity feed, statistics and exports.

use std::sync::Arc;

use crate::database::repository::{history, logs, quarantine, scans};
use crate::models::history::{Activity, CleanupRecord, UninstallRecord};
use crate::models::settings::Settings;
use crate::utils::{Error, Result};

use super::Platform;

/// Reads (and clears) the recorded history.
pub struct HistoryService {
    pub platform: Arc<Platform>,
}

impl HistoryService {
    pub fn new(platform: Arc<Platform>) -> Self {
        HistoryService { platform }
    }

    pub fn uninstalls(&self, limit: usize) -> Result<Vec<UninstallRecord>> {
        self.platform
            .database
            .with(|conn| history::list_uninstalls(conn, limit))
    }

    pub fn cleanups(&self, limit: usize) -> Result<Vec<CleanupRecord>> {
        self.platform
            .database
            .with(|conn| history::list_cleanups(conn, limit))
    }

    pub fn activities(&self, limit: usize) -> Result<Vec<Activity>> {
        self.platform
            .database
            .with(|conn| history::activities(conn, limit))
    }

    pub fn stats(&self) -> Result<history::HistoryStats> {
        self.platform.database.with(history::stats)
    }

    pub fn scans(&self, limit: usize) -> Result<Vec<scans::ScanRunSummary>> {
        self.platform
            .database
            .with(|conn| scans::recent(conn, limit))
    }

    pub fn quarantine_sessions(&self) -> Result<Vec<crate::models::quarantine::QuarantineSession>> {
        self.platform.database.with(quarantine::sessions)
    }

    pub fn operation_logs(&self, limit: usize) -> Result<Vec<logs::LogRecord>> {
        self.platform
            .database
            .with(|conn| logs::recent(conn, limit))
    }

    pub fn cleanup_items(
        &self,
        session_id: &str,
    ) -> Result<Vec<crate::models::cleanup_item::CleanupItemResult>> {
        self.platform
            .database
            .with(|conn| crate::database::repository::cleanup::items(conn, session_id))
    }

    /// The stored settings, normalised (ranges clamped, the confirmation safeguard on).
    pub fn load_settings(&self) -> Settings {
        self.platform
            .database
            .with(|conn| {
                Ok(crate::database::repository::settings::load_app_settings(
                    conn,
                ))
            })
            .unwrap_or_default()
            .normalized()
    }

    /// Store the settings normalised: out-of-range values never reach the database.
    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        self.platform.database.with(|conn| {
            crate::database::repository::settings::save_app_settings(conn, &settings.normalized())
        })
    }

    /// Settings as they are stored (before normalisation).
    pub fn set(&self, key: &str, value: &str) -> Result<()> {
        self.platform
            .database
            .with(|conn| crate::database::repository::settings::set(conn, key, value))
    }

    pub fn get(&self, key: &str) -> Result<Option<String>> {
        self.platform
            .database
            .with(|conn| crate::database::repository::settings::get(conn, key))
    }

    /// Everything as a JSON document (for bug reports and manual review).
    pub fn export_json(&self) -> Result<String> {
        #[derive(serde::Serialize)]
        struct Export {
            generated_at: String,
            uninstalls: Vec<UninstallRecord>,
            cleanups: Vec<CleanupRecord>,
            activities: Vec<Activity>,
            stats: history::HistoryStats,
            scans: Vec<scans::ScanRunSummary>,
        }
        let export = self.platform.database.with(|conn| {
            Ok(Export {
                generated_at: crate::utils::format::now_iso(),
                uninstalls: history::list_uninstalls(conn, 1_000)?,
                cleanups: history::list_cleanups(conn, 1_000)?,
                activities: history::activities(conn, 500)?,
                stats: history::stats(conn)?,
                scans: scans::recent(conn, 1_000)?,
            })
        })?;
        serde_json::to_string_pretty(&export).map_err(|e| Error::Format(e.to_string()))
    }

    /// Human-readable report (Markdown).
    pub fn export_markdown(&self) -> Result<String> {
        let uninstalls = self.uninstalls(500)?;
        let cleanups = self.cleanups(500)?;
        let stats = self.stats()?;
        let mut out = String::new();
        out.push_str("# Deep Uninstaller - history report\n\n");
        out.push_str(&format!(
            "Generated: {}  \n",
            crate::utils::format::now_iso()
        ));
        out.push_str(&format!(
            "Uninstalls recorded: {}  \nCleanups recorded: {}  \nBytes processed: {}  \n\n",
            stats.uninstall_count,
            stats.cleanup_count,
            crate::utils::format::human_size(stats.bytes_processed)
        ));
        out.push_str("## Uninstalls\n\n| Application | Method | Status | Exit code | Started | Notes |\n|---|---|---|---|---|---|\n");
        for record in &uninstalls {
            let note = record.error.as_deref().unwrap_or(&record.verification);
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                record.app_name,
                record.method.label(),
                record.status.label(),
                record
                    .exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".into()),
                record.started_at,
                note.replace('|', "/")
            ));
        }
        out.push_str("\n## Cleanups\n\n| Application | Mode | Status | Items | Bytes | Started |\n|---|---|---|---|---|---|\n");
        for record in &cleanups {
            out.push_str(&format!(
                "| {} | {} | {} | {}/{} | {} | {} |\n",
                record.app_name,
                record.mode,
                record.status.label(),
                record.succeeded,
                record.total_items,
                crate::utils::format::human_size(record.bytes_processed),
                record.started_at
            ));
        }
        Ok(out)
    }

    /// Write an export to a file chosen by the user.
    pub fn export_to(&self, path: &std::path::Path, markdown: bool) -> Result<std::path::PathBuf> {
        let text = if markdown {
            self.export_markdown()?
        } else {
            self.export_json()?
        };
        std::fs::write(path, text)?;
        Ok(path.to_path_buf())
    }

    /// Delete history older than the given date (ISO prefix, e.g. `2025-01-01`).
    pub fn clear_before(&self, date_prefix: &str) -> Result<usize> {
        let date = if date_prefix.is_empty() {
            "9999"
        } else {
            date_prefix
        };
        self.platform.database.with(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut removed = 0;
            for sql in [
                "DELETE FROM uninstall_history WHERE started_at < ?1",
                "DELETE FROM cleanup_sessions WHERE started_at < ?1",
                "DELETE FROM scan_runs WHERE started_at < ?1",
                "DELETE FROM operation_logs WHERE started_at < ?1",
            ] {
                removed += tx.execute(sql, [date])?;
            }
            tx.commit()?;
            Ok(removed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::application::InstalledApp;
    use crate::models::history::{OperationStatus, UninstallMethod};

    #[test]
    fn history_lists_exports_and_clears() {
        let dir = tempfile::tempdir().unwrap();
        let platform = Arc::new(Platform::in_memory(dir.path().join("data")).unwrap());
        let service = HistoryService::new(platform.clone());
        let app = InstalledApp::new(
            "Zoom",
            "HKCU\\Software\\Zoom",
            crate::windows::registry::RegRoot::Hkcu,
            crate::windows::registry::RegView::System64,
        );
        let mut record = UninstallRecord::new(&app, UninstallMethod::Exe, true, false);
        record.status = OperationStatus::Success;
        record.verification = "gone".into();
        record.started_at = "2020-01-01T00:00:00Z".into();
        record.finished_at = Some("2020-01-01T00:00:01Z".into());
        platform
            .database
            .with(|conn| history::insert_uninstall(conn, &record))
            .unwrap();
        assert_eq!(service.uninstalls(10).unwrap().len(), 1);
        assert!(service.activities(10).unwrap().len() == 1);
        assert!(service.stats().unwrap().uninstall_count == 1);
        assert!(
            service.scans(10).unwrap().is_empty()
                && service.cleanups(5).unwrap().is_empty()
                && service.quarantine_sessions().unwrap().is_empty()
        );
        assert!(service.operation_logs(5).unwrap().is_empty());
        let json = service.export_json().unwrap();
        assert!(json.contains("Zoom") && json.contains("uninstalls"));
        let markdown = service.export_markdown().unwrap();
        assert!(markdown.contains("# Deep Uninstaller") && markdown.contains("| Zoom |"));
        let path = service
            .export_to(&dir.path().join("report.md"), true)
            .unwrap();
        assert!(path.exists());
        let path = service
            .export_to(&dir.path().join("report.json"), false)
            .unwrap();
        assert!(std::fs::read_to_string(path).unwrap().starts_with('{'));
        assert_eq!(service.clear_before("2021").unwrap(), 1);
        assert!(service.uninstalls(10).unwrap().is_empty());
        assert_eq!(
            service.clear_before("").unwrap(),
            0,
            "an empty prefix deletes everything (nothing left)"
        );
        let mut settings = Settings::default();
        settings.general.theme = crate::models::settings::Theme::Light;
        service.save_settings(&settings).unwrap();
        assert!(!service.load_settings().dark_theme(true));
        service.set("k", "v").unwrap();
        assert_eq!(service.get("k").unwrap().as_deref(), Some("v"));
        assert!(service.cleanup_items("none").unwrap().is_empty());
    }
}
