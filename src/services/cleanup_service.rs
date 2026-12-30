//! Cleanup orchestration: planning, dry runs, execution with re-validation, persistence
//! and the removal of orphaned uninstall registrations.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::core::quarantine::Quarantine;
use crate::core::registry_cleaner;
use crate::core::safety::SafetyPolicy;
use crate::core::{cleanup_engine, components};
use crate::database::repository::{backups, cleanup, history, quarantine as quarantine_repo};
use crate::models::cleanup_item::{CleanupMode, CleanupPlan, CleanupReport};
use crate::models::history::{CleanupRecord, OperationKind, OperationStatus};
use crate::models::quarantine::{QuarantineEntryKind, QuarantineManifest, RegistryBackup};
use crate::models::scan_result::{ComponentKind, Confidence, ScanItem};
use crate::models::settings::CleanupSettings;
use crate::utils::{Error, Result};

use super::task::ProgressSender;
use super::Platform;

/// Progress of a cleanup run.
#[derive(Debug, Clone, PartialEq)]
pub enum CleanupProgress {
    Planning,
    Item {
        index: usize,
        total: usize,
        label: String,
    },
    Finished,
}

/// The result of a cleanup run.
#[derive(Debug, Clone)]
pub struct CleanupOutcome {
    pub report: CleanupReport,
    pub manifest: Option<QuarantineManifest>,
}

/// Plans and executes cleanups.
pub struct CleanupService {
    pub platform: Arc<Platform>,
    pub settings: CleanupSettings,
}

impl CleanupService {
    pub fn new(platform: Arc<Platform>, settings: CleanupSettings) -> Self {
        CleanupService { platform, settings }
    }

    pub fn quarantine(&self) -> Quarantine {
        Quarantine::new(
            self.settings
                .quarantine_dir
                .clone()
                .unwrap_or_else(|| self.platform.quarantine_dir.clone()),
        )
    }

    pub fn elevated(&self) -> bool {
        self.platform.is_elevated()
    }

    /// The safety policy for the current elevation state.
    pub fn policy(&self) -> SafetyPolicy {
        SafetyPolicy::new(&self.platform.known, self.elevated(), &self.settings)
    }

    fn engine_for<'a>(
        &'a self,
        elevated: bool,
        quarantine: &'a Quarantine,
    ) -> cleanup_engine::CleanupEngine<'a> {
        let p = &self.platform;
        let policy = SafetyPolicy::new(&p.known, elevated, &self.settings);
        cleanup_engine::CleanupEngine::new(
            p.registry.as_ref(),
            p.services.as_ref(),
            p.tasks.as_ref(),
            quarantine,
            policy,
            elevated,
        )
    }

    /// Evaluate a plan without changing anything.
    pub fn plan(
        &self,
        items: &[ScanItem],
        mode: CleanupMode,
        accept_medium: bool,
    ) -> cleanup_engine::PreparedCleanup {
        let quarantine = self.quarantine();
        self.engine_for(self.elevated(), &quarantine)
            .plan(items, mode, accept_medium)
    }

    /// Dry run: same plan, no execution (use [`Self::plan`] with [`CleanupMode::DryRun`]).
    pub fn dry_run(&self, items: &[ScanItem], accept_medium: bool) -> CleanupPlan {
        self.plan(items, CleanupMode::DryRun, accept_medium).plan
    }

    /// Execute a prepared plan (blocking; run from a background job). `elevated` must
    /// reflect the token the operation runs with.
    pub fn execute(
        &self,
        prepared: &cleanup_engine::PreparedCleanup,
        app_name: &str,
        accept_medium: bool,
        elevated: bool,
        cancel: Arc<AtomicBool>,
        progress: ProgressSender<CleanupProgress>,
    ) -> Result<CleanupOutcome> {
        if self.settings.require_confirmation
            && !accept_medium
            && prepared
                .plan
                .items
                .iter()
                .any(|i| i.confidence == Confidence::Medium)
        {
            return Err(Error::Validation(
                "medium-confidence items need explicit confirmation".into(),
            ));
        }
        progress.send(CleanupProgress::Planning);
        let quarantine = self.quarantine();
        let (report, manifest) = self.engine_for(elevated, &quarantine).execute(
            prepared,
            app_name,
            accept_medium,
            cancel.as_ref(),
            &mut |event| match event {
                cleanup_engine::Progress::Started {
                    index,
                    total,
                    label,
                } => progress.send(CleanupProgress::Item {
                    index,
                    total,
                    label: label.to_string(),
                }),
                cleanup_engine::Progress::Finished { .. } => {}
            },
        );
        progress.send(CleanupProgress::Finished);
        let outcome = CleanupOutcome { report, manifest };
        self.persist(&outcome)?;
        let _ = cancel.load(Ordering::Relaxed);
        Ok(outcome)
    }

    /// Store the report (session + items) and sync the quarantine sessions. The session
    /// row doubles as the history entry of the cleanup.
    pub fn persist(&self, outcome: &CleanupOutcome) -> Result<()> {
        self.platform
            .database
            .with(|conn| cleanup::save_report(conn, &outcome.report))?;
        if let Some(manifest) = &outcome.manifest {
            let quarantine = self.quarantine();
            let backup_files = quarantine.registry_backup_files(manifest)?;
            let sessions = quarantine.list_sessions();
            self.platform.database.with(|conn| {
                quarantine_repo::sync_sessions(conn, &sessions)?;
                quarantine_repo::sync_entries(conn, &manifest.entries)?;
                for (entry_id, reg_file) in &backup_files {
                    let Some(backup) = manifest
                        .entries
                        .iter()
                        .find(|e| &e.id == entry_id)
                        .and_then(|e| e.registry_backup.as_ref())
                    else {
                        continue;
                    };
                    backups::insert(
                        conn,
                        backup,
                        Some(&reg_file.to_string_lossy()),
                        "registry cleanup",
                    )?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Remove an orphaned uninstall registration (backed up first).
    pub fn remove_orphan_entry(
        &self,
        orphan: &registry_cleaner::OrphanEntry,
        elevated: bool,
        cancel: Arc<AtomicBool>,
    ) -> Result<RegistryBackup> {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        if orphan.is_msi {
            return Err(Error::Validation(
                "MSI registrations are never removed".into(),
            ));
        }
        let _ = elevated;
        let backup = registry_cleaner::backup_key(
            self.platform.registry.as_ref(),
            orphan.root,
            orphan.view,
            &orphan.key_path,
        )?;
        let session_id = uuid::Uuid::new_v4().to_string();
        let quarantine = self.quarantine();
        let mut manifest =
            quarantine.create_manifest(&session_id, &orphan.display_name, "registry cleaner")?;
        quarantine.quarantine_registry(&mut manifest, &backup, QuarantineEntryKind::RegistryKey)?;
        self.platform
            .registry
            .delete_key(orphan.root, &orphan.key_path, orphan.view)?;
        let reg_path = quarantine.session_dir(&session_id)?.join("registry");
        self.platform.database.with(|conn| {
            backups::insert(
                conn,
                &backup,
                Some(&reg_path.to_string_lossy()),
                "orphaned uninstall entry",
            )
        })?;
        let _ = &self.platform.database.with(|conn| {
            history::insert_cleanup(
                conn,
                &CleanupRecord {
                    id: session_id,
                    kind: OperationKind::Cleanup,
                    app_name: orphan.display_name.clone(),
                    mode: "orphan_entry".into(),
                    status: OperationStatus::Success,
                    started_at: backup.captured_at.clone(),
                    finished_at: Some(crate::utils::format::now_iso()),
                    duration_ms: Some(0),
                    total_items: 1,
                    succeeded: 1,
                    failed: 0,
                    bytes_processed: 0,
                    backups: 1,
                    error: None,
                },
            )
        });
        Ok(backup)
    }

    /// Disable or enable a component (service, task, startup entry).
    pub fn toggle(
        &self,
        entry: &components::ComponentEntry,
        enabled: bool,
        elevated: bool,
    ) -> Result<()> {
        if !entry.is_modifiable() {
            return Err(Error::Validation(
                entry
                    .refusal()
                    .unwrap_or_else(|| "this component cannot be changed".into()),
            ));
        }
        if !elevated
            && matches!(
                entry.item.kind,
                ComponentKind::Service | ComponentKind::ScheduledTask
            )
        {
            return Err(Error::AccessDenied(entry.item.location.clone()));
        }
        match (
            &entry.item.details.service,
            &entry.item.details.task,
            &entry.item.details.startup_command,
        ) {
            (Some(service), _, _) => components::set_service_enabled(
                self.platform.services.as_ref(),
                &service.name,
                enabled,
            ),
            (_, Some(task), _) => {
                components::set_task_enabled(self.platform.tasks.as_ref(), &task.path, enabled)
            }
            (_, _, Some(_)) => entry
                .startup_entry()
                .map(|startup| {
                    components::set_startup_enabled(
                        self.platform.registry.as_ref(),
                        &startup,
                        enabled,
                    )
                })
                .unwrap_or(Err(Error::Unsupported(
                    "startup entry without registry coordinates".into(),
                ))),
            _ => Err(Error::Unsupported(
                "this component cannot be toggled".into(),
            )),
        }
    }
}

impl components::ComponentEntry {
    /// The startup entry of this component (registry-based or Startup-folder item).
    pub fn startup_entry(&self) -> Option<crate::windows::startup::StartupEntry> {
        if self.item.kind != ComponentKind::StartupEntry {
            return None;
        }
        if self.item.registry.is_none() && self.item.native_path.is_some() {
            return Some(crate::windows::startup::StartupEntry {
                source: crate::windows::startup::StartupSource::StartupFolder,
                name: self.item.name.clone(),
                command: self.item.details.startup_command.clone(),
                exe_path: None,
                arguments: None,
                registry: None,
                file_path: self.item.native_path.clone(),
                location: self.item.location.clone(),
            });
        }
        self.item
            .registry
            .as_ref()
            .map(|reference| crate::windows::startup::StartupEntry {
                source: crate::windows::startup::StartupSource::Run,
                name: self.item.name.clone(),
                command: self.item.details.startup_command.clone(),
                exe_path: self
                    .item
                    .details
                    .startup_command
                    .as_deref()
                    .and_then(|c| crate::core::uninstall::split_command_line(c).0),
                arguments: None,
                registry: Some(reference.clone()),
                file_path: self.item.native_path.clone(),
                location: self.item.location.clone(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::scan_result::{Evidence, RegistryRef, Signal};
    use crate::utils::winpath;
    use crate::windows::registry::{RegRoot, RegValueData as V, RegView};
    use crate::windows::services::{ServiceInfo, ServiceStartType, ServiceState};

    fn setup() -> (
        crate::test_support::Layout,
        Arc<Platform>,
        Arc<crate::windows::mock::MemoryRegistry>,
    ) {
        let layout = crate::test_support::Layout::new();
        let registry = Arc::new(crate::windows::mock::MemoryRegistry::new());
        let mut platform = Platform::in_memory_with(
            layout.dir.path().join("data"),
            registry.clone(),
            Arc::new(crate::windows::mock::MemoryServiceController::empty()),
            Arc::new(crate::windows::mock::MemoryTaskController::empty()),
        )
        .unwrap();
        platform.known = layout.known.clone();
        (layout, Arc::new(platform), registry)
    }

    fn dir_item(
        native: &std::path::Path,
        display: impl Into<String>,
        confidence: Confidence,
    ) -> ScanItem {
        let display = display.into();
        let name = winpath::file_name(&display).to_string();
        let mut item = ScanItem::new(ComponentKind::Directory, name, display);
        item.native_path = Some(native.to_path_buf());
        item.confidence = confidence;
        item.evidence = vec![Evidence {
            signal: Signal::NameExact,
            detail: "test".into(),
        }];
        item.size = Some(6);
        item
    }

    #[test]
    fn plan_execute_persist() {
        let (layout, platform, registry) = setup();
        let zoom = layout.path("Users/user/AppData/Roaming/Zoom");
        std::fs::create_dir_all(&zoom).unwrap();
        let item = dir_item(&zoom, layout.display(&zoom), Confidence::High);
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
            vec![("version", V::String("5".into()))],
        );
        let service = CleanupService::new(platform.clone(), CleanupSettings::default());
        let settings_dir = service.quarantine().root().to_path_buf();
        assert!(settings_dir.ends_with("quarantine"));
        let plan = service.plan(&[item], CleanupMode::Quarantine, false);
        assert!(plan.plan.items[0].allowed, "{:?}", plan.plan.items);
        let outcome = service
            .execute(
                &plan,
                "Zoom",
                false,
                false,
                Arc::new(AtomicBool::new(false)),
                ProgressSender::detached(),
            )
            .unwrap();
        assert_eq!(
            outcome.report.success_count(),
            1,
            "{:?}",
            outcome.report.results
        );
        assert!(!zoom.exists());
        assert_eq!(outcome.manifest.as_ref().map(|m| m.entries.len()), Some(1));
        let sessions = platform
            .database
            .with(|conn| cleanup::list_sessions(conn, 10))
            .unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].succeeded, 1);
        // The folder is gone: a dry run over the recorded location reports it as missing.
        let dry = service.dry_run(
            &[dir_item(&zoom, layout.display(&zoom), Confidence::High)],
            false,
        );
        assert!(dry.items[0].missing, "{:?}", dry.items[0]);
        let stats = platform.database.with(history::stats).unwrap();
        assert_eq!(stats.cleanup_count, 1);
        assert_eq!(stats.bytes_processed, 6);
    }

    #[test]
    fn orphan_entry_removal_backs_up() {
        let (_layout, platform, registry) = setup();
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Gone",
            vec![
                ("DisplayName", V::String("Gone".into())),
                ("UninstallString", V::String(r"C:\Nowhere\un.exe".into())),
            ],
        );
        let orphans = crate::core::registry_cleaner::find_orphan_uninstall_entries(
            registry.as_ref(),
            &|_| false,
        );
        assert_eq!(orphans.len(), 1);
        let service = CleanupService::new(platform.clone(), CleanupSettings::default());
        let backup = service
            .remove_orphan_entry(&orphans[0], false, Arc::new(AtomicBool::new(false)))
            .unwrap();
        assert_eq!(backup.key_path, orphans[0].key_path);
        assert!(!registry.contains(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Gone"
        ));
        assert_eq!(
            platform
                .database
                .with(|conn| backups::recent(conn, 10))
                .unwrap()
                .len(),
            1
        );
        assert!(
            service
                .remove_orphan_entry(
                    &registry_cleaner::OrphanEntry {
                        is_msi: true,
                        ..orphans[0].clone()
                    },
                    false,
                    Arc::new(AtomicBool::new(false))
                )
                .is_err(),
            "MSI registrations are never removed"
        );
        assert!(
            service
                .remove_orphan_entry(&orphans[0], false, Arc::new(AtomicBool::new(true)))
                .is_err(),
            "cancelled"
        );
        assert!(service.policy().accept_medium, "medium items are accepted once the user reviewed them (quarantine on, confirmation on)");
    }

    #[test]
    fn toggles_services_and_tasks() {
        let (layout, platform, _registry) = setup();
        let services = Arc::new(crate::windows::mock::MemoryServiceController::with(vec![
            ServiceInfo {
                name: "zoomsvc".into(),
                display_name: "Zoom Service".into(),
                raw_binary_path: None,
                binary_path: Some(
                    layout
                        .dir
                        .path()
                        .join("Apps/zoom.exe")
                        .to_string_lossy()
                        .to_string(),
                ),
                arguments: None,
                state: ServiceState::Stopped,
                start_type: ServiceStartType::Auto,
                account: None,
            },
        ]));
        let mut platform = Platform::in_memory_with(
            layout.dir.path().join("data2"),
            platform.registry.clone(),
            services,
            platform.tasks.clone(),
        )
        .unwrap();
        platform.known = layout.known.clone();
        let platform = Arc::new(platform);
        let catalog = components::collect(
            platform.services.as_ref(),
            platform.tasks.as_ref(),
            platform.registry.as_ref(),
            &platform.known,
        );
        let mut zoom = crate::models::application::InstalledApp::new(
            "Zoom",
            "HKCU\\Software\\Zoom",
            RegRoot::Hkcu,
            RegView::System64,
        );
        zoom.install_location = Some(layout.dir.path().join("Apps"));
        let entries = components::associate(&catalog, &[zoom], &platform.known);
        assert!(entries[0].is_modifiable(), "{:?}", entries[0]);
        let service_entry = entries
            .iter()
            .find(|e| e.item.kind == ComponentKind::Service)
            .unwrap();
        let service = CleanupService::new(platform.clone(), CleanupSettings::default());
        let error = service.toggle(service_entry, false, false);
        assert!(error.is_err(), "services need elevation: {error:?}");
        service.toggle(service_entry, false, true).unwrap();
        assert_eq!(
            platform.services.list().unwrap()[0].start_type,
            ServiceStartType::Disabled
        );
        assert!(service.toggle(service_entry, true, true).is_ok());
        assert!(service_entry.startup_entry().is_none());
        let mut startup = crate::core::components::ComponentEntry {
            item: ScanItem::new(ComponentKind::StartupEntry, "Zoom", "HKCU\\x\\Zoom"),
            owner: Some("Zoom".into()),
            ambiguous: false,
            windows_component: false,
            enabled: None,
        };
        startup.item.registry = Some(RegistryRef::new(
            RegRoot::Hkcu,
            RegView::System64,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ));
        startup.item.details.startup_command = Some(r"C:\Apps\Zoom\zoom.exe".into());
        startup.item.confidence = Confidence::High;
        assert!(
            service.toggle(&startup, false, false).is_ok(),
            "{:?}",
            service.toggle(&startup, false, false)
        );
        let value = platform
            .registry
            .as_ref()
            .open_key(
                RegRoot::Hkcu,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                RegView::System64,
                crate::windows::registry::RegAccess::Read,
            )
            .unwrap()
            .value("Zoom")
            .unwrap();
        assert_eq!(
            value,
            Some(V::Binary(vec![3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        );
        // The approval flag is what the UI shows as the entry's state.
        let entry = startup.startup_entry().expect("registry startup entry");
        assert!(
            !crate::core::components::startup_enabled(platform.registry.as_ref(), &entry).unwrap()
        );
        assert!(service.toggle(&startup, true, false).is_ok());
        assert!(
            crate::core::components::startup_enabled(platform.registry.as_ref(), &entry).unwrap()
        );
        let mut unowned = crate::core::components::ComponentEntry {
            item: ScanItem::new(ComponentKind::Service, "winmgmt", "winmgmt"),
            owner: None,
            ambiguous: false,
            windows_component: true,
            enabled: Some(true),
        };
        unowned.item.details.service = Some(ServiceInfo {
            name: "winmgmt".into(),
            display_name: "WMI".into(),
            raw_binary_path: None,
            binary_path: Some(r"C:\Windows\System32\svchost.exe".into()),
            arguments: None,
            state: ServiceState::Running,
            start_type: ServiceStartType::Auto,
            account: None,
        });
        assert!(
            service.toggle(&unowned, false, true).is_err(),
            "Windows components are never touched"
        );
    }
}
