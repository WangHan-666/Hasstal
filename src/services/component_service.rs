//! Windows components (services, scheduled tasks, startup entries) as a service.

use std::sync::Arc;

use crate::core::components::{self, ComponentCatalog, ComponentEntry};
use crate::models::application::InstalledApp;
use crate::models::history::{OperationKind, OperationStatus};
use crate::models::scan_result::ComponentKind;
use crate::utils::Result;

use super::Platform;

/// Lists components and their owners.
pub struct ComponentService {
    pub platform: Arc<Platform>,
}

impl ComponentService {
    pub fn new(platform: Arc<Platform>) -> Self {
        ComponentService { platform }
    }

    /// Collect all components and associate them with installed applications.
    pub fn list(&self) -> ComponentCatalog {
        components::collect(
            self.platform.services.as_ref(),
            self.platform.tasks.as_ref(),
            self.platform.registry.as_ref(),
            &self.platform.known,
        )
    }

    pub fn associate(
        &self,
        catalog: &ComponentCatalog,
        apps: &[InstalledApp],
    ) -> Vec<ComponentEntry> {
        components::associate(catalog, apps, &self.platform.known)
    }

    /// One call: collect and associate.
    pub fn entries(&self, apps: &[InstalledApp]) -> Vec<ComponentEntry> {
        let catalog = self.list();
        let mut entries = self.associate(&catalog, apps);
        for entry in entries
            .iter_mut()
            .filter(|e| e.item.kind == ComponentKind::StartupEntry)
        {
            entry.enabled = entry.startup_entry().and_then(|startup| {
                components::startup_enabled(self.platform.registry.as_ref(), &startup)
            });
        }
        entries
    }

    /// Counts for the Windows Components page.
    pub fn summary(&self, entries: &[ComponentEntry]) -> ComponentSummary {
        ComponentSummary {
            services: entries
                .iter()
                .filter(|e| e.item.kind == crate::models::scan_result::ComponentKind::Service)
                .count(),
            tasks: entries
                .iter()
                .filter(|e| e.item.kind == crate::models::scan_result::ComponentKind::ScheduledTask)
                .count(),
            startups: entries
                .iter()
                .filter(|e| e.item.kind == crate::models::scan_result::ComponentKind::StartupEntry)
                .count(),
            windows: entries.iter().filter(|e| e.windows_component).count(),
            unowned: entries.iter().filter(|e| e.owner.is_none()).count(),
        }
    }

    pub fn record(
        &self,
        kind: OperationKind,
        status: OperationStatus,
        name: &str,
        summary: &str,
    ) -> Result<i64> {
        self.platform.database.with(|conn| {
            crate::database::repository::logs::insert(
                conn,
                kind,
                status,
                Some(name),
                summary,
                None,
                0,
            )
        })
    }
}

/// Counts shown on the Windows Components page.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ComponentSummary {
    pub services: usize,
    pub tasks: usize,
    pub startups: usize,
    pub windows: usize,
    pub unowned: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::services::{ServiceInfo, ServiceStartType, ServiceState};

    #[test]
    fn lists_and_associates() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(crate::windows::mock::MemoryRegistry::new());
        let services = Arc::new(crate::windows::mock::MemoryServiceController::with(vec![
            ServiceInfo {
                name: "zoomsvc".into(),
                display_name: "Zoom Service".into(),
                raw_binary_path: None,
                binary_path: Some(r"C:\Program Files\Zoom\zoomsvc.exe".into()),
                arguments: None,
                state: ServiceState::Stopped,
                start_type: ServiceStartType::Auto,
                account: None,
            },
            ServiceInfo {
                name: "spooler".into(),
                display_name: "Spooler".into(),
                raw_binary_path: None,
                binary_path: Some(r"C:\Windows\System32\spoolsv.exe".into()),
                arguments: None,
                state: ServiceState::Running,
                start_type: ServiceStartType::Auto,
                account: None,
            },
        ]));
        let mut platform = Platform::in_memory_with(
            dir.path().join("data"),
            registry,
            services,
            Arc::new(crate::windows::mock::MemoryTaskController::empty()),
        )
        .unwrap();
        // The known locations point at the temporary tree, so no real Start Menu
        // startup folder of the test machine can leak into the catalog.
        platform.known = crate::windows::filesystem::KnownPaths::layout_under(dir.path());
        let platform = Arc::new(platform);
        let service = ComponentService::new(platform);
        let mut zoom = InstalledApp::new(
            "Zoom",
            "HKCU\\Software\\Zoom",
            crate::windows::registry::RegRoot::Hkcu,
            crate::windows::registry::RegView::System64,
        );
        zoom.install_location = Some(std::path::PathBuf::from(r"C:\Program Files\Zoom"));
        let entries = service.entries(&[zoom.clone()]);
        assert_eq!(entries.len(), 2);
        let summary = service.summary(&entries);
        assert_eq!(
            (summary.services, summary.windows, summary.unowned),
            (2, 1, 1)
        );
        assert!(
            service
                .record(
                    OperationKind::ComponentChange,
                    OperationStatus::Success,
                    "zoomsvc",
                    "disabled"
                )
                .unwrap()
                > 0
        );
        let catalog = service.list();
        assert_eq!(catalog.services.len(), 2);
        assert_eq!(service.associate(&catalog, &[zoom]).len(), 2);
    }
}
