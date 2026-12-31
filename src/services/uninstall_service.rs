//! Uninstall orchestration: plan, check running processes, launch (with elevation when
//! needed), monitor, verify, record history and scan for leftovers afterwards.
//!
//! The uninstaller is never killed and never assumed to have succeeded: the outcome is
//! judged from its exit code *and* from the verification of the registry entry, the
//! installation directory and running processes.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::core::uninstall::{self, RemovalVerification, UninstallOptions, UninstallPlan};
use crate::core::{bulk_uninstall, scanner as scanning};
use crate::database::repository::{apps, history, scans};
use crate::models::application::InstalledApp;
use crate::models::history::{OperationStatus, UninstallMethod, UninstallRecord};
use crate::models::scan_result::ScanReport;
use crate::models::settings::ScannerSettings;
use crate::utils::{Error, Result};
use crate::windows::processes::{LaunchSpec, ProcessLauncher, ProcessOutcome};
use crate::windows::registry::Registry;

use super::task::ProgressSender;
use super::Platform;

/// Progress of an uninstall.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UninstallProgress {
    Preparing,
    RestorePoint,
    Running(Duration),
    Verifying,
    Scanning(scanning::ScanPhase),
}

/// Everything known about one completed uninstall.
#[derive(Debug, Clone)]
pub struct UninstallOutcome {
    pub plan: UninstallPlan,
    pub record: UninstallRecord,
    pub verification: RemovalVerification,
    pub log_file: Option<String>,
    /// Processes of the application that were running before the uninstaller started.
    pub running_before: Vec<String>,
    pub leftovers: Option<ScanReport>,
}

impl UninstallOutcome {
    /// Whether the application is gone (entry or directory removed).
    pub fn removed(&self) -> bool {
        self.record.registry_entry_removed || self.record.install_dir_removed
    }
}

/// Runs uninstallers and records what happened.
pub struct UninstallService {
    pub platform: Arc<Platform>,
    pub launcher: Arc<dyn ProcessLauncher>,
    pub registry: Arc<dyn Registry>,
    pub timeout: Duration,
    pub scanner_settings: ScannerSettings,
    /// Run a leftover scan after each uninstall.
    pub scan_after_uninstall: bool,
    /// Create a System Restore point before the uninstaller starts.
    pub restore_point: bool,
}

impl UninstallService {
    pub fn new(platform: Arc<Platform>) -> Self {
        UninstallService {
            launcher: platform.launcher.clone(),
            registry: platform.registry.clone(),
            platform,
            timeout: Duration::from_secs(3600),
            scanner_settings: ScannerSettings::default(),
            scan_after_uninstall: true,
            restore_point: false,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The plan for an application (preview in the UI).
    pub fn plan(app: &InstalledApp, options: &UninstallOptions) -> UninstallPlan {
        uninstall::plan_uninstall(app, options)
    }

    /// Processes running from the application's installation directory.
    pub fn running_for(&self, app: &InstalledApp) -> Vec<String> {
        self.platform
            .running_for(app.install_location_string().as_deref())
    }

    fn scanner(&self) -> scanning::Scanner {
        let p = &self.platform;
        scanning::Scanner::new(
            p.registry.clone(),
            p.services.clone(),
            p.tasks.clone(),
            p.known.clone(),
            self.scanner_settings.clone(),
        )
    }

    fn other_apps(&self, app: &InstalledApp) -> Result<Vec<InstalledApp>> {
        Ok(self
            .platform
            .database
            .with(|conn| apps::list(conn, true))?
            .into_iter()
            .filter(|a| a.id != app.id)
            .collect())
    }

    /// Scan for leftovers of an application and store the report.
    pub fn scan_leftovers(
        &self,
        app: &InstalledApp,
        cancel: Arc<AtomicBool>,
        progress: Option<&ProgressSender<UninstallProgress>>,
    ) -> Result<ScanReport> {
        let report = self.scanner().scan(
            &crate::models::scan_result::ScanTarget::from_app(app),
            &self.other_apps(app)?,
            cancel.as_ref(),
            &mut |event| {
                if let (Some(progress), scanning::ScanEvent::Phase(phase)) = (progress, event) {
                    progress.send(UninstallProgress::Scanning(phase));
                }
            },
        );
        self.platform
            .database
            .with(|conn| scans::save_report(conn, &report))?;
        Ok(report)
    }

    /// Create a Windows System Restore point (needs administrator rights, so UAC may
    /// ask). `false` means Windows kept one it made in the last 24 hours instead.
    pub fn create_restore_point(&self, is_elevated: bool) -> Result<bool> {
        const SCRIPT: &str = "try { Checkpoint-Computer -Description 'Hasstal' \
            -RestorePointType APPLICATION_UNINSTALL -WarningVariable w -ErrorAction Stop; \
            if ($w) { exit 2 }; exit 0 } catch { exit 1 }";
        let mut spec = LaunchSpec::new(uninstall::system_program(
            r"WindowsPowerShell\v1.0\powershell.exe",
        ))
        .with_args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT]);
        spec.hide_window = true;
        spec.elevated = !is_elevated;
        let mut process = self.launcher.launch(&spec)?;
        let limit = Duration::from_secs(600);
        match uninstall::monitor_uninstaller(process.as_mut(), limit, |_| {})? {
            ProcessOutcome::Exited { code: Some(0) } => Ok(true),
            ProcessOutcome::Exited { code: Some(2) } => Ok(false),
            _ => Err(Error::Process(
                "the restore point could not be created (is System Protection on?); \
                 nothing was uninstalled. Untick the restore point to continue"
                    .to_string(),
            )),
        }
    }

    /// Blocking uninstall. Call from a background job. `cancel` is honoured only before the
    /// uninstaller is started; a running uninstaller is always awaited.
    pub fn uninstall(
        &self,
        app: &InstalledApp,
        options: &UninstallOptions,
        cancel: Arc<AtomicBool>,
        progress: ProgressSender<UninstallProgress>,
    ) -> Result<UninstallOutcome> {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        progress.send(UninstallProgress::Preparing);
        let plan = uninstall::plan_uninstall(app, options);
        if !plan.is_runnable() {
            return Err(Error::Validation(
                plan.blocked_reason
                    .clone()
                    .unwrap_or_else(|| "the uninstall command cannot be executed".to_string()),
            ));
        }
        let restore = if self.restore_point {
            progress.send(UninstallProgress::RestorePoint);
            Some(self.create_restore_point(options.is_elevated)?)
        } else {
            None
        };
        let running_before = self.running_for(app);
        let started = Instant::now();
        let mut record = UninstallRecord::new(
            app,
            history_method(app),
            options.quiet,
            options.elevated || plan.needs_elevation,
        );
        record.app_trace = serde_json::to_string(app).ok();
        let log_file = plan.log_file.clone();
        let Some(code) = self.launch(
            &uninstall::launch_spec(&plan),
            options,
            cancel.as_ref(),
            &progress,
        )?
        else {
            let message = "the uninstaller did not finish within the timeout and was left running"
                .to_string();
            record.status = OperationStatus::Failed;
            record.error = Some(message.clone());
            self.persist(&mut record, started)?;
            return Err(Error::Process(message));
        };
        progress.send(UninstallProgress::Verifying);
        let interpretation = uninstall::interpret_exit_code(plan.method, code);
        let mut verification = uninstall::verify_removal(
            app,
            self.registry.as_ref(),
            &self.platform.running_processes(),
        );
        if let Some(created) = restore {
            verification.summary.push_str(if created {
                "; restore point created"
            } else {
                "; no new restore point (Windows keeps one per 24 hours)"
            });
        }
        record.exit_code = code;
        record.reboot_required = interpretation.reboot_required;
        record.registry_entry_removed = verification.registry_entry_present == Some(false);
        record.install_dir_removed = verification.install_dir_present == Some(false);
        record.verification = verification.summary.clone();
        record.status = match (interpretation.success, verification.verdict) {
            (_, crate::core::uninstall::Verdict::StillPresent) => OperationStatus::Failed,
            (true, _) => OperationStatus::Success,
            (false, _) if interpretation.user_cancelled => OperationStatus::Cancelled,
            (false, _) => OperationStatus::Failed,
        };
        if record.status == OperationStatus::Failed {
            record.error = Some(interpretation.message.clone());
        }
        self.persist(&mut record, started)?;
        let leftovers = if self.scan_after_uninstall && record.status != OperationStatus::Cancelled
        {
            self.scan_leftovers(app, cancel.clone(), Some(&progress))
                .ok()
                .inspect(|report| {
                    let detected = report.items.len() as i64;
                    let _ = self.platform.database.with(|conn| {
                        history::update_uninstall_leftovers(conn, record.id, detected, 0, 0)
                    });
                })
        } else {
            None
        };
        Ok(UninstallOutcome {
            plan,
            record,
            verification,
            log_file,
            running_before,
            leftovers,
        })
    }

    fn persist(&self, record: &mut UninstallRecord, started: Instant) -> Result<()> {
        record.finished_at = Some(crate::utils::format::now_iso());
        record.duration_ms = Some(started.elapsed().as_millis() as u64);
        record.id = self
            .platform
            .database
            .with(|conn| history::insert_uninstall(conn, record))?;
        Ok(())
    }

    /// Launch the uninstaller, retrying with elevation when Windows reports
    /// `ERROR_ELEVATION_REQUIRED` (the user consents through the UAC prompt).
    fn launch(
        &self,
        spec: &LaunchSpec,
        options: &UninstallOptions,
        cancel: &AtomicBool,
        progress: &ProgressSender<UninstallProgress>,
    ) -> Result<Option<Option<i32>>> {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let started = Instant::now();
        let mut spec = spec.clone();
        if spec.elevated && options.is_elevated {
            spec.elevated = false;
        }
        let mut process = match self.launcher.launch(&spec) {
            Ok(process) => process,
            Err(error)
                if error.is_windows_code(uninstall::ERROR_ELEVATION_REQUIRED) && !spec.elevated =>
            {
                let mut elevated = spec.clone();
                elevated.elevated = true;
                self.launcher.launch(&elevated)?
            }
            Err(error) => return Err(error),
        };
        let mut last = Instant::now();
        let outcome = uninstall::monitor_uninstaller(process.as_mut(), self.timeout, |_| {
            if last.elapsed() >= Duration::from_secs(1) {
                progress.send(UninstallProgress::Running(started.elapsed()));
                last = Instant::now();
            }
        })?;
        Ok(match outcome {
            ProcessOutcome::Exited { code } => Some(code),
            _ => None,
        })
    }

    /// Bulk uninstall (sequential). Every application is recorded; successful removals are
    /// scanned for leftovers afterwards.
    pub fn bulk(
        &self,
        items: &mut [bulk_uninstall::BulkItem],
        options: &UninstallOptions,
        cancel: Arc<AtomicBool>,
        progress: ProgressSender<usize>,
    ) -> Result<Vec<(UninstallRecord, Option<ScanReport>)>> {
        self.bulk_observed(items, options, cancel, progress, &|_| {})
    }

    /// [`Self::bulk`] with an `observer` that receives every item whenever its state
    /// changes (used by the UI to show per-application progress without locking the queue).
    pub fn bulk_observed(
        &self,
        items: &mut [bulk_uninstall::BulkItem],
        options: &UninstallOptions,
        cancel: Arc<AtomicBool>,
        progress: ProgressSender<usize>,
        observer: &dyn Fn(&bulk_uninstall::BulkItem),
    ) -> Result<Vec<(UninstallRecord, Option<ScanReport>)>> {
        let bulk_options = bulk_uninstall::BulkOptions {
            uninstall: options.clone(),
            timeout: self.timeout,
            ..bulk_uninstall::BulkOptions::default()
        };
        bulk_uninstall::run(
            items,
            self.launcher.as_ref(),
            self.registry.as_ref(),
            &|| self.platform.running_processes(),
            &cancel,
            &bulk_options,
            &mut |event, item| {
                if let bulk_uninstall::BulkEvent::Started(index) = event {
                    progress.send(index);
                }
                observer(item);
            },
        );
        let mut out = Vec::new();
        for item in items.iter_mut() {
            let mut record = item.history_record(options);
            record.app_trace = serde_json::to_string(&item.app).ok();
            record.id = self
                .platform
                .database
                .with(|conn| history::insert_uninstall(conn, &record))?;
            let leftovers = if self.scan_after_uninstall
                && matches!(
                    item.state,
                    bulk_uninstall::BulkState::Succeeded
                        | bulk_uninstall::BulkState::RebootRequired
                )
                && !cancel.load(Ordering::Relaxed)
            {
                match self.scan_leftovers(&item.app, cancel.clone(), None) {
                    Ok(report) => {
                        let detected = report.items.len() as i64;
                        self.platform.database.with(|conn| {
                            history::update_uninstall_leftovers(conn, record.id, detected, 0, 0)
                        })?;
                        Some(report)
                    }
                    Err(error) => {
                        tracing::warn!(%error, "leftover scan after bulk uninstall failed");
                        None
                    }
                }
            } else {
                None
            };
            out.push((record, leftovers));
        }
        Ok(out)
    }
}

fn history_method(app: &InstalledApp) -> UninstallMethod {
    match app.install_type {
        crate::models::application::InstallType::Msi => UninstallMethod::Msi,
        crate::models::application::InstallType::Msix => UninstallMethod::Msix,
        _ => UninstallMethod::Exe,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::application::InstallType;
    use crate::windows::mock::MemoryRegistry;
    use crate::windows::processes::LaunchedProcess;
    use crate::windows::registry::{RegAccess, RegRoot, RegValueData as V, RegView, RegistryKey};

    struct Done;
    impl LaunchedProcess for Done {
        fn pid(&self) -> u32 {
            1
        }
        fn poll(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
            Ok(Some(exit(0)))
        }
        fn kill(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("never"))
        }
    }

    #[derive(Default)]
    struct RecordingLauncher {
        programs: std::sync::Mutex<Vec<String>>,
        elevated: std::sync::Mutex<Vec<bool>>,
    }
    impl ProcessLauncher for RecordingLauncher {
        fn launch(&self, spec: &LaunchSpec) -> Result<Box<dyn LaunchedProcess>> {
            self.programs
                .lock()
                .unwrap()
                .push(spec.program.to_string_lossy().to_string());
            self.elevated.lock().unwrap().push(spec.elevated);
            Ok(Box::new(Done))
        }
    }

    #[cfg(unix)]
    fn exit(code: i32) -> std::process::ExitStatus {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(code << 8)
    }
    #[cfg(windows)]
    fn exit(code: i32) -> std::process::ExitStatus {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(code as u32)
    }

    /// Memory registry that pretends the uninstaller removed the entry once the
    /// verification starts (the first `key_exists` call deletes the key).
    #[derive(Default)]
    struct RemovingRegistry {
        inner: MemoryRegistry,
        removed: std::sync::atomic::AtomicBool,
    }
    impl Registry for RemovingRegistry {
        fn open_key(
            &self,
            root: RegRoot,
            path: &str,
            view: RegView,
            access: RegAccess,
        ) -> Result<Box<dyn RegistryKey>> {
            self.inner.open_key(root, path, view, access)
        }
        fn create_key(
            &self,
            root: RegRoot,
            path: &str,
            view: RegView,
        ) -> Result<Box<dyn RegistryKey>> {
            self.inner.create_key(root, path, view)
        }
        fn delete_key(&self, root: RegRoot, path: &str, view: RegView) -> Result<()> {
            self.inner.delete_key(root, path, view)
        }
        fn key_exists(&self, root: RegRoot, path: &str, view: RegView) -> Result<bool> {
            if self.removed.swap(true, Ordering::SeqCst) {
                return self.inner.key_exists(root, path, view);
            }
            let _ = self.inner.delete_key(root, path, view);
            Ok(false)
        }
    }

    fn app(dir: &std::path::Path, name: &str) -> InstalledApp {
        std::fs::write(dir.join("un.exe"), "MZ").unwrap();
        std::fs::create_dir_all(dir.join("Apps/Zoom")).unwrap();
        let mut app = InstalledApp::new(
            name,
            format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{name}"),
            RegRoot::Hklm,
            RegView::System64,
        );
        app.uninstall_string = Some(format!("\"{}\" /S", dir.join("un.exe").to_string_lossy()));
        app.install_type = InstallType::Win32;
        app.install_location = Some(dir.join("Apps/Zoom"));
        app
    }

    #[test]
    fn uninstall_verifies_records_and_scans() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RemovingRegistry::default());
        registry.inner.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            vec![("DisplayName", V::String("Zoom".into()))],
        );
        let platform = Arc::new(
            Platform::in_memory_with(
                dir.path().join("data"),
                registry.clone(),
                Arc::new(crate::windows::mock::MemoryServiceController::empty()),
                Arc::new(crate::windows::mock::MemoryTaskController::empty()),
            )
            .unwrap(),
        );
        let app = app(dir.path(), "Zoom");
        let launcher = Arc::new(RecordingLauncher::default());
        let service = UninstallService {
            launcher: launcher.clone(),
            registry,
            ..UninstallService::new(platform.clone())
        };
        assert!(service.running_for(&app).is_empty());
        assert!(UninstallService::plan(&app, &UninstallOptions::default()).is_runnable());
        let outcome = service
            .uninstall(
                &app,
                &UninstallOptions {
                    quiet: true,
                    ..UninstallOptions::default()
                },
                Arc::new(AtomicBool::new(false)),
                ProgressSender::detached(),
            )
            .unwrap();
        assert!(
            outcome.record.registry_entry_removed,
            "the fake registry removed the entry"
        );
        assert_eq!(outcome.record.exit_code, Some(0));
        assert_eq!(outcome.record.status, OperationStatus::Success);
        assert!(outcome.log_file.is_none() && outcome.removed());
        assert!(
            outcome.leftovers.is_some(),
            "a leftover scan runs after the uninstall"
        );
        assert_eq!(
            launcher.elevated.lock().unwrap().as_slice(),
            &[false],
            "no elevation for a plain uninstaller"
        );
        assert!(launcher.programs.lock().unwrap()[0].ends_with("un.exe"));
        let stored = platform
            .database
            .with(|conn| history::list_uninstalls(conn, 10))
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].app_name, "Zoom");
        assert!(stored[0].app_trace.is_some());
        assert!(stored[0].detected_leftovers > 0);
        assert_eq!(
            outcome.verification.verdict,
            crate::core::uninstall::Verdict::PartiallyRemoved,
            "the install directory still exists"
        );
    }

    #[test]
    fn restore_point_runs_powershell_elevated() {
        let dir = tempfile::tempdir().unwrap();
        let platform = Arc::new(Platform::in_memory(dir.path().join("data")).unwrap());
        let launcher = Arc::new(RecordingLauncher::default());
        let service = UninstallService {
            launcher: launcher.clone(),
            ..UninstallService::new(platform)
        };
        assert!(service.create_restore_point(false).unwrap());
        assert!(launcher.programs.lock().unwrap()[0].ends_with("powershell.exe"));
        assert_eq!(launcher.elevated.lock().unwrap().as_slice(), &[true]);
    }

    #[test]
    fn blocked_and_cancelled_uninstalls() {
        let dir = tempfile::tempdir().unwrap();
        let platform = Arc::new(Platform::in_memory(dir.path().join("data")).unwrap());
        let service = UninstallService::new(platform.clone());
        let mut blocked =
            InstalledApp::new("X", r"HKCU\Software\X", RegRoot::Hkcu, RegView::System64);
        blocked.uninstall_string = Some(r"C:\Apps\X\un.bat".into());
        blocked.install_type = InstallType::Win32;
        let error = service
            .uninstall(
                &blocked,
                &UninstallOptions::default(),
                Arc::new(AtomicBool::new(false)),
                ProgressSender::detached(),
            )
            .unwrap_err();
        assert!(
            error.to_string().to_lowercase().contains("script")
                || error.to_string().to_lowercase().contains("not"),
            "{error}"
        );
        let ok = app(dir.path(), "Ok");
        let cancelled = service.uninstall(
            &ok,
            &UninstallOptions::default(),
            Arc::new(AtomicBool::new(true)),
            ProgressSender::detached(),
        );
        assert!(cancelled.is_err());
        assert_eq!(
            UninstallService::new(platform.clone())
                .with_timeout(Duration::from_secs(1))
                .timeout,
            Duration::from_secs(1)
        );
        assert_eq!(history_method(&ok), UninstallMethod::Exe);
        let mut msi = ok.clone();
        msi.install_type = crate::models::application::InstallType::Msi;
        assert_eq!(history_method(&msi), UninstallMethod::Msi);
        let mut items = vec![bulk_uninstall::BulkItem::new(ok.clone())];
        let bulk = service
            .bulk(
                &mut items,
                &UninstallOptions::default(),
                Arc::new(AtomicBool::new(false)),
                ProgressSender::detached(),
            )
            .unwrap();
        assert_eq!(bulk.len(), 1);
        assert_eq!(bulk[0].0.app_name, "Ok");
        assert_eq!(
            items[0].state,
            bulk_uninstall::BulkState::Failed,
            "the registry entry is still present in the in-memory registry"
        );
    }
}
