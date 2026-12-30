//! Installed application detection and snapshot management.

use std::sync::Arc;

use crate::core::detection::{detect_installed_apps, DetectionOptions, DetectionResult};
use crate::core::registry_cleaner::{find_orphan_uninstall_entries, OrphanEntry};
use crate::database::repository::apps;
use crate::models::application::InstalledApp;
use crate::utils::Result;

use super::Platform;

/// Detects installed applications and keeps the snapshot in the database.
pub struct AppService {
    platform: Arc<Platform>,
}

impl AppService {
    pub fn new(platform: Arc<Platform>) -> Self {
        AppService { platform }
    }

    /// Detect installed applications (read-only, no administrator rights needed).
    pub fn detect(&self, include_hidden: bool) -> DetectionResult {
        let options = DetectionOptions {
            include_hidden,
            include_appx: true,
            file_exists: Some(Arc::new(|path| std::path::Path::new(path).exists())),
        };
        detect_installed_apps(self.platform.registry.as_ref(), &options)
    }

    /// Detect and replace the database snapshot.
    pub fn refresh(&self, include_hidden: bool) -> Result<DetectionResult> {
        let result = self.detect(include_hidden);
        let stamp = crate::utils::format::now_iso();
        self.platform
            .database
            .with(|conn| apps::replace_snapshot(conn, &result.apps, &stamp))?;
        Ok(result)
    }

    /// Applications from the last snapshot (falls back to a fresh detection when empty).
    pub fn snapshot(&self, include_hidden: bool) -> Result<Vec<InstalledApp>> {
        let stored = self
            .platform
            .database
            .with(|conn| apps::list(conn, include_hidden))?;
        if stored.is_empty() {
            return Ok(self.detect(include_hidden).apps);
        }
        Ok(stored)
    }

    /// Whether a snapshot exists and when it was taken.
    pub fn snapshot_time(&self) -> Result<Option<String>> {
        self.platform.database.with(apps::snapshot_at)
    }

    pub fn find(&self, apps: &[InstalledApp], id: &str) -> Option<InstalledApp> {
        apps.iter().find(|a| a.id == id).cloned()
    }

    /// Uninstall registrations whose targets no longer exist.
    pub fn orphan_entries(&self) -> Vec<OrphanEntry> {
        find_orphan_uninstall_entries(self.platform.registry.as_ref(), &|path| {
            std::path::Path::new(path).exists()
        })
    }
}

/// Case-insensitive search over names and publishers.
pub fn search<'a>(apps: &'a [InstalledApp], query: &str) -> Vec<&'a InstalledApp> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return apps.iter().collect();
    }
    let terms: Vec<&str> = query.split_whitespace().collect();
    apps.iter()
        .filter(|app| {
            let haystack = format!(
                "{} {}",
                app.name,
                app.publisher.as_deref().unwrap_or_default()
            )
            .to_lowercase();
            terms.iter().all(|term| haystack.contains(term))
        })
        .collect()
}

/// Applications that are recorded as installed but whose installation directory is gone.
pub fn missing_installations(apps: &[InstalledApp]) -> Vec<&InstalledApp> {
    apps.iter()
        .filter(|app| {
            app.install_location.is_some()
                && !std::path::Path::new(&app.install_location_string().unwrap_or_default())
                    .exists()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::application::{Architecture, InstallType};
    use crate::utils::winpath;
    use crate::windows::registry::{RegRoot, RegValueData as V, RegView};

    fn platform() -> (
        tempfile::TempDir,
        Arc<Platform>,
        Arc<crate::windows::mock::MemoryRegistry>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(crate::windows::mock::MemoryRegistry::new());
        let platform = Arc::new(
            Platform::in_memory_with(
                dir.path().join("data"),
                registry.clone(),
                Arc::new(crate::windows::mock::MemoryServiceController::empty()),
                Arc::new(crate::windows::mock::MemoryTaskController::empty()),
            )
            .unwrap(),
        );
        (dir, platform, registry)
    }

    #[test]
    fn detection_and_snapshot_persist() {
        let (_dir, platform, registry) = platform();
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            vec![
                ("DisplayName", V::String("Zoom".into())),
                ("UninstallString", V::String(r"C:\Apps\Zoom\un.exe".into())),
            ],
        );
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Gone",
            vec![
                ("DisplayName", V::String("Gone".into())),
                ("UninstallString", V::String(r"C:\Apps\Gone\un.exe".into())),
            ],
        );
        let service = AppService::new(platform.clone());
        let fresh = service.detect(false);
        assert_eq!(fresh.apps.len(), 2, "{:?}", fresh.apps);
        assert_eq!(fresh.stats.duplicates_merged, 0);
        let result = service.refresh(false).unwrap();
        assert_eq!(result.apps.len(), 2);
        let stored = service.snapshot(false).unwrap();
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].architecture, Architecture::Unknown);
        assert_eq!(stored[0].install_type, InstallType::Win32);
        assert!(service.snapshot_time().unwrap().is_some());
        assert_eq!(service.find(&stored, "missing"), None);
        assert!(service.find(&stored, &stored[0].id).is_some());
        let searched = search(&stored, "zoom");
        assert_eq!(searched.len(), 1);
        assert_eq!(search(&stored, "").len(), 2);
        assert_eq!(
            search(&stored, "   ").len(),
            2,
            "blank queries match everything"
        );
        let orphans = service.orphan_entries();
        assert!(
            orphans.iter().any(|o| o.display_name == "Zoom"),
            "uninstallers under C:\\Apps do not exist here: {orphans:?}"
        );
        let mut missing = stored[0].clone();
        missing.install_location = Some(std::path::PathBuf::from(r"C:\Definitely\Missing"));
        assert_eq!(missing_installations(&[missing]).len(), 1);
        assert!(missing_installations(&stored).is_empty());
        assert!(winpath::key("C:\\A") == "c:/a");
    }
}
