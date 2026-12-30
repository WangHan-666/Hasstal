//! Leftover scanning as a service: builds the scanner, runs a scan, persists the report
//! and derives leftover targets from history and the application snapshot.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::core::scanner::{identity_for_target, ScanEvent, ScanPhase, Scanner};
use crate::database::repository::scans;
use crate::models::application::InstalledApp;
use crate::models::history::UninstallRecord;
use crate::models::scan_result::{ScanReport, ScanTarget};
use crate::models::settings::ScannerSettings;
use crate::utils::Result;

use super::task::ProgressSender;
use super::Platform;

/// Runs leftover scans and manages stored reports.
pub struct ScannerService {
    pub platform: Arc<Platform>,
    pub settings: ScannerSettings,
}

/// A suggested target for the Leftover Scanner page.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LeftoverTarget {
    pub target: ScanTarget,
    /// Why this target is suggested.
    pub reason: String,
    pub install_dir_present: bool,
    pub registry_entry_present: bool,
}

impl ScannerService {
    pub fn new(platform: Arc<Platform>, settings: ScannerSettings) -> Self {
        ScannerService { platform, settings }
    }

    pub fn with_settings(mut self, settings: ScannerSettings) -> Self {
        self.settings = settings;
        self
    }

    fn scanner(&self) -> Scanner {
        let p = &self.platform;
        Scanner::new(
            p.registry.clone(),
            p.services.clone(),
            p.tasks.clone(),
            p.known.clone(),
            self.settings.clone(),
        )
    }

    /// Suggested targets: applications that were uninstalled before (history) or whose
    /// installation directory has vanished, plus applications that are still installed
    /// (the user may scan them deliberately).
    pub fn leftover_targets(
        &self,
        history: &[UninstallRecord],
        apps: &[InstalledApp],
    ) -> Vec<LeftoverTarget> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for record in history
            .iter()
            .filter(|r| r.status != crate::models::history::OperationStatus::Cancelled)
        {
            if !seen.insert(record.app_name.to_lowercase()) {
                continue;
            }
            let traced: Option<InstalledApp> = record
                .app_trace
                .as_deref()
                .and_then(|t| serde_json::from_str(t).ok());
            let installed = apps
                .iter()
                .any(|a| a.name.eq_ignore_ascii_case(&record.app_name));
            let reason = match (record.registry_entry_removed, record.install_dir_removed) {
                (true, false) => "uninstalled earlier; the installation directory still existed",
                (true, true) => "uninstalled earlier; check for remaining traces",
                (false, _) => "uninstaller ran but the application was still registered",
            };
            out.push(LeftoverTarget {
                target: ScanTarget::adhoc(
                    &record.app_name,
                    record.publisher.as_deref(),
                    traced
                        .as_ref()
                        .and_then(|t| t.install_location_string())
                        .as_deref(),
                    Vec::new(),
                ),
                reason: if installed {
                    format!("{reason}; an entry with the same name is still installed")
                } else {
                    reason.to_string()
                },
                install_dir_present: traced
                    .as_ref()
                    .and_then(|t| t.install_location_string())
                    .is_some_and(|d| std::path::Path::new(&d).exists()),
                registry_entry_present: installed,
            });
        }
        for app in apps.iter().filter(|a| {
            a.install_location.is_some()
                && !std::path::Path::new(&a.install_location_string().unwrap_or_default()).exists()
        }) {
            if !seen.insert(app.name.to_lowercase()) {
                continue;
            }
            out.push(LeftoverTarget {
                target: ScanTarget::from_app(app),
                reason: "the installation directory no longer exists".to_string(),
                install_dir_present: false,
                registry_entry_present: true,
            });
        }
        out
    }

    /// Run a scan (blocking; call from a background job) and persist the report.
    pub fn scan(
        &self,
        target: ScanTarget,
        apps: &[InstalledApp],
        cancel: Arc<AtomicBool>,
        progress: ProgressSender<ScanPhase>,
    ) -> Result<ScanReport> {
        let report = self
            .scanner()
            .scan(&target, apps, cancel.as_ref(), &mut |event| {
                if let ScanEvent::Phase(phase) = event {
                    progress.send(phase);
                }
            });
        self.platform
            .database
            .with(|conn| scans::save_report(conn, &report))?;
        Ok(report)
    }

    pub fn recent(&self, limit: usize) -> Result<Vec<scans::ScanRunSummary>> {
        self.platform
            .database
            .with(|conn| scans::recent(conn, limit))
    }

    pub fn load_report(&self, id: &str) -> Result<Option<ScanReport>> {
        self.platform
            .database
            .with(|conn| scans::load_report(conn, id))
    }

    /// Identity of a target (for previews of the matching rules in the UI).
    pub fn identity_preview(&self, target: &ScanTarget) -> (String, Vec<String>, Vec<String>) {
        let (identity, apps) = identity_for_target(target);
        (
            identity.normalized_name.clone(),
            identity.exe_names.clone(),
            apps.iter().map(|a| a.name.to_string()).collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::application::InstallType;
    use crate::models::history::{OperationStatus, UninstallMethod};

    fn zoom(dir: &std::path::Path) -> InstalledApp {
        let mut app = InstalledApp::new(
            "Zoom",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            crate::windows::registry::RegRoot::Hklm,
            crate::windows::registry::RegView::System64,
        );
        app.publisher = Some("Zoom Video Communications".into());
        app.install_location = Some(dir.join("Apps/Zoom"));
        app.uninstall_string = Some(format!(
            "\"{}\"",
            dir.join("Apps/Zoom/un.exe").to_string_lossy()
        ));
        app.install_type = InstallType::Win32;
        app
    }

    #[test]
    fn scan_persists_and_targets_are_derived() {
        let dir = tempfile::tempdir().unwrap();
        let platform = Arc::new(Platform::in_memory(dir.path().join("data")).unwrap());
        std::fs::create_dir_all(dir.path().join("data/quarantine")).unwrap();
        std::fs::create_dir_all(dir.path().join("Apps/Zoom")).unwrap();
        std::fs::write(dir.path().join("Apps/Zoom/zoom.exe"), "x").unwrap();
        let app = zoom(dir.path());
        let service = ScannerService::new(platform.clone(), ScannerSettings::default());
        let report = service
            .scan(
                ScanTarget::from_app(&app),
                std::slice::from_ref(&app),
                Arc::new(AtomicBool::new(false)),
                ProgressSender::detached(),
            )
            .unwrap();
        assert!(
            report
                .items
                .iter()
                .any(|i| i.confidence == crate::models::scan_result::Confidence::High),
            "{:?}",
            report.items
        );
        let recent = service.recent(10).unwrap();
        assert_eq!(recent.len(), 1);
        assert!(service.load_report(&report.id).unwrap().is_some());
        let (name, exes, apps) = service.identity_preview(&ScanTarget::from_app(&app));
        assert_eq!(name, "zoom");
        assert!(exes.contains(&"zoom.exe".to_string()) || exes.contains(&"un.exe".to_string()));
        assert_eq!(apps, vec!["Zoom"]);
        let mut record = UninstallRecord::new(&app, UninstallMethod::Exe, false, false);
        record.status = OperationStatus::Success;
        record.registry_entry_removed = true;
        record.install_dir_removed = false;
        let targets = service.leftover_targets(&[record], std::slice::from_ref(&app));
        assert_eq!(targets.len(), 1);
        assert!(targets[0]
            .reason
            .contains("installation directory still existed"));
        let mut gone = app.clone();
        gone.install_location = Some(dir.path().join("Apps/Missing"));
        let targets = service.leftover_targets(&[], &[gone]);
        assert_eq!(targets.len(), 1);
        assert_eq!(
            targets[0].reason,
            "the installation directory no longer exists"
        );
        assert!(!targets[0].install_dir_present);
        let mut fresh = UninstallRecord::new(&app, UninstallMethod::Exe, false, false);
        fresh.registry_entry_removed = true;
        fresh.install_dir_removed = true;
        let targets = service.leftover_targets(&[fresh], &[]);
        assert!(
            targets[0].reason.contains("remaining traces"),
            "{}",
            targets[0].reason
        );
        let still = UninstallRecord::new(&app, UninstallMethod::Exe, false, false);
        assert!(service.leftover_targets(&[still], &[])[0]
            .reason
            .contains("still registered"));
        let mut cancelled = UninstallRecord::new(&app, UninstallMethod::Exe, false, false);
        cancelled.status = OperationStatus::Cancelled;
        assert!(
            service.leftover_targets(&[cancelled], &[]).is_empty(),
            "cancelled runs are not suggestions"
        );
        let _ = service.with_settings(ScannerSettings::default());
    }
}
