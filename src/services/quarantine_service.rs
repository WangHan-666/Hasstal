//! Quarantine as a service: sessions, restore, purge and database synchronisation.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::core::quarantine::Quarantine;
use crate::database::repository::{backups, quarantine as repo};
use crate::models::history::{OperationKind, OperationStatus};
use crate::models::quarantine::{QuarantineEntry, QuarantineSession, QuarantineStatus};
use crate::utils::{Error, Result};

use super::Platform;

/// Manages the quarantine directory and its database mirror.
pub struct QuarantineService {
    pub platform: Arc<Platform>,
    quarantine: Quarantine,
}

impl QuarantineService {
    pub fn new(platform: Arc<Platform>, root: Option<std::path::PathBuf>) -> Self {
        let root = root.unwrap_or_else(|| platform.quarantine_dir.clone());
        let _ = std::fs::create_dir_all(&root);
        QuarantineService {
            platform,
            quarantine: Quarantine::new(root),
        }
    }

    pub fn quarantine(&self) -> &Quarantine {
        &self.quarantine
    }

    pub fn root(&self) -> &std::path::Path {
        self.quarantine.root()
    }

    /// All sessions from disk (newest first) and their database mirror.
    pub fn sessions(&self) -> Vec<QuarantineSession> {
        self.quarantine.list_sessions()
    }

    pub fn entries(&self, session_id: &str) -> Result<Vec<QuarantineEntry>> {
        let manifest = self.quarantine.load_manifest(session_id)?;
        Ok(manifest.entries)
    }

    /// Restore one entry; the status is mirrored to the database.
    pub fn restore(&self, entry_id: &str, cancel: Arc<AtomicBool>) -> Result<QuarantineEntry> {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let entry = self
            .quarantine
            .restore_entry(self.platform.registry.as_ref(), entry_id)?;
        self.sync_after_change();
        Ok(entry)
    }

    pub fn purge(&self, entry_id: &str, cancel: Arc<AtomicBool>) -> Result<()> {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        self.quarantine.purge_entry(entry_id)?;
        self.sync_after_change();
        Ok(())
    }

    pub fn purge_session(&self, session_id: &str, cancel: Arc<AtomicBool>) -> Result<()> {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        self.quarantine.purge_session(session_id)?;
        self.sync_after_change();
        Ok(())
    }

    /// Mirror the sessions on disk into the database (history and dashboard counts).
    pub fn sync(&self) -> Result<()> {
        let sessions = self.quarantine.list_sessions();
        self.platform
            .database
            .with(|conn| repo::sync_sessions(conn, &sessions))?;
        let mut all = Vec::new();
        let mut restored: Vec<String> = Vec::new();
        for session in &sessions {
            let manifest = self.quarantine.load_manifest(&session.id)?;
            restored.extend(
                self.quarantine
                    .registry_backup_files(&manifest)?
                    .into_iter()
                    .filter(|(id, _)| {
                        manifest
                            .entries
                            .iter()
                            .any(|e| &e.id == id && e.status == QuarantineStatus::Restored)
                    })
                    .map(|(_, reg)| reg.to_string_lossy().to_string()),
            );
            all.extend(manifest.entries);
        }
        self.platform.database.with(|conn| {
            repo::sync_entries(conn, &all)?;
            let now = crate::utils::format::now_iso();
            for reg_file in &restored {
                backups::mark_restored_by_file(conn, reg_file, &now)?;
            }
            Ok(())
        })
    }

    /// Mirror the state to the database; a failure is logged, not propagated (the
    /// operation on disk already succeeded).
    fn sync_after_change(&self) {
        if let Err(error) = self.sync() {
            tracing::warn!(%error, "quarantine database sync failed");
        }
    }

    /// `(bytes, files)` occupied by quarantined objects.
    pub fn storage_usage(&self) -> (u64, u64) {
        self.quarantine.storage_usage()
    }

    /// Sessions that can be hidden from the default view (nothing restorable).
    pub fn has_restorable(&self, sessions: &[QuarantineSession]) -> bool {
        sessions.iter().any(|s| s.restorable_count > 0)
    }

    /// Create a history record for a restore or purge so that it appears in the history.
    pub fn record_operation(
        &self,
        kind: OperationKind,
        app_name: &str,
        status: OperationStatus,
        summary: &str,
    ) -> Result<i64> {
        self.platform.database.with(|conn| {
            crate::database::repository::logs::insert(
                conn,
                kind,
                status,
                Some(app_name),
                summary,
                None,
                0,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::quarantine::QuarantineStatus::*;

    #[test]
    fn restore_purge_and_sync() {
        let dir = tempfile::tempdir().unwrap();
        let platform = Arc::new(Platform::in_memory(dir.path().join("data")).unwrap());
        let service = QuarantineService::new(platform.clone(), Some(dir.path().join("data/q")));
        assert!(service.root().ends_with("q"));
        let app = dir.path().join("Apps/Zoom");
        std::fs::create_dir_all(app.join("bin")).unwrap();
        std::fs::write(app.join("bin/zoom.exe"), "binary").unwrap();
        let mut manifest = service
            .quarantine()
            .create_manifest("s1", "Zoom", "quarantine")
            .unwrap();
        let entry = service
            .quarantine()
            .quarantine_file(&mut manifest, &app, r"C:\Apps\Zoom", 6)
            .unwrap();
        service.sync().unwrap();
        assert_eq!(service.sessions()[0].restorable_count, 1);
        assert_eq!(service.entries("s1").unwrap()[0].id, entry.id);
        assert_eq!(service.storage_usage().0, 6);
        assert!(service.has_restorable(&service.sessions()));
        let restored = service
            .restore(&entry.id, Arc::new(AtomicBool::new(false)))
            .unwrap();
        assert_eq!(restored.status, Restored);
        assert!(app.join("bin/zoom.exe").exists());
        assert!(!service.has_restorable(&service.sessions()));
        assert!(
            service
                .restore(&entry.id, Arc::new(AtomicBool::new(true)))
                .is_err(),
            "cancelled"
        );
        let sessions = platform.database.with(repo::sessions).unwrap();
        assert_eq!(sessions[0].restorable_count, 0);
        let stored = platform
            .database
            .with(|conn| repo::entries(conn, "s1"))
            .unwrap();
        assert_eq!(stored[0].status, Restored);
        let mut manifest = service
            .quarantine()
            .create_manifest("s2", "Zoom", "quarantine")
            .unwrap();
        std::fs::create_dir_all(&app).unwrap();
        let entry2 = service
            .quarantine()
            .quarantine_file(&mut manifest, &app, r"C:\Apps\Zoom", 0)
            .unwrap();
        service
            .purge(&entry2.id, Arc::new(AtomicBool::new(false)))
            .unwrap();
        assert_eq!(service.entries("s2").unwrap()[0].status, Purged);
        let mut manifest = service
            .quarantine()
            .create_manifest("s3", "Zoom", "quarantine")
            .unwrap();
        std::fs::create_dir_all(&app).unwrap();
        service
            .quarantine()
            .quarantine_file(&mut manifest, &app, r"C:\Apps\Zoom", 0)
            .unwrap();
        service
            .purge_session("s3", Arc::new(AtomicBool::new(false)))
            .unwrap();
        assert!(service
            .purge_session("s3", Arc::new(AtomicBool::new(true)))
            .is_err());
        assert!(service.sessions().len() >= 3);
        let id = service
            .record_operation(
                OperationKind::Restore,
                "Zoom",
                OperationStatus::Success,
                "restored",
            )
            .unwrap();
        assert!(id > 0);
        assert!(service.entries("missing").is_err());
    }
}
