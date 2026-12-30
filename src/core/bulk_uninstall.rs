//! Bulk uninstall: run several uninstallers one after another, verify each removal and
//! report per-application progress.
//!
//! Rules: uninstallers run sequentially (never in parallel); each uninstaller is
//! monitored until it exits; an uninstaller is never killed; cancellation only takes
//! effect *between* applications; the outcome of each app is judged by its exit code
//! **and** by re-checking the registry entry, the installation directory and running
//! processes - a launched uninstaller is never assumed to have succeeded.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::core::uninstall::{self, UninstallOptions, UninstallPlan, Verdict};
use crate::models::application::InstalledApp;
use crate::models::history::{UninstallMethod as HistoryMethod, UninstallRecord};
use crate::utils::format::now_iso;
use crate::windows::processes::{ProcessLauncher, ProcessOutcome};
use crate::windows::registry::Registry;

/// State of one application in the bulk queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkState {
    Pending,
    Running,
    Succeeded,
    /// The uninstaller asks for a reboot to complete the removal.
    RebootRequired,
    Failed,
    /// The user cancelled before this application was started.
    Cancelled,
    /// Not started: no usable uninstaller or blocked by policy.
    Skipped,
}

impl BulkState {
    pub const fn label(self) -> &'static str {
        match self {
            BulkState::Pending => "Pending",
            BulkState::Running => "Uninstalling",
            BulkState::Succeeded => "Removed",
            BulkState::RebootRequired => "Reboot required",
            BulkState::Failed => "Failed",
            BulkState::Cancelled => "Cancelled",
            BulkState::Skipped => "Skipped",
        }
    }

    pub const fn is_finished(self) -> bool {
        !matches!(self, BulkState::Pending | BulkState::Running)
    }
}

/// Per-application result.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct BulkItem {
    pub app: InstalledApp,
    pub state: BulkState,
    pub message: String,
    pub exit_code: Option<i32>,
    pub verification: Option<uninstall::RemovalVerification>,
    pub duration_ms: u64,
    pub log_file: Option<String>,
    pub started_at: Option<String>,
}

impl BulkItem {
    pub fn new(app: InstalledApp) -> Self {
        BulkItem {
            app,
            state: BulkState::Pending,
            message: String::new(),
            exit_code: None,
            verification: None,
            duration_ms: 0,
            log_file: None,
            started_at: None,
        }
    }

    /// History record for a finished (or skipped) item.
    pub fn history_record(&self, options: &UninstallOptions) -> UninstallRecord {
        let status = match self.state {
            BulkState::Succeeded | BulkState::RebootRequired => {
                crate::models::history::OperationStatus::Success
            }
            BulkState::Failed => crate::models::history::OperationStatus::Failed,
            BulkState::Cancelled => crate::models::history::OperationStatus::Cancelled,
            BulkState::Skipped => crate::models::history::OperationStatus::Failed,
            BulkState::Pending | BulkState::Running => {
                crate::models::history::OperationStatus::Partial
            }
        };
        let mut record = UninstallRecord::new(
            &self.app,
            history_method(&self.app),
            options.quiet,
            options.elevated,
        );
        record.status = status;
        record.exit_code = self.exit_code;
        record.duration_ms = Some(self.duration_ms);
        record.finished_at = Some(now_iso());
        record.started_at = self.started_at.clone().unwrap_or_else(now_iso);
        record.reboot_required = self.state == BulkState::RebootRequired;
        record.verification = self
            .verification
            .as_ref()
            .map(|v| v.summary.clone())
            .unwrap_or_default();
        record.error = matches!(
            self.state,
            BulkState::Failed | BulkState::Skipped | BulkState::Cancelled
        )
        .then(|| self.message.clone());
        if let Some(verification) = &self.verification {
            record.registry_entry_removed = verification.registry_entry_present == Some(false);
            record.install_dir_removed = verification.install_dir_present == Some(false);
        }
        record
    }
}

fn history_method(app: &InstalledApp) -> HistoryMethod {
    match app.install_type {
        crate::models::application::InstallType::Msi => HistoryMethod::Msi,
        crate::models::application::InstallType::Msix => HistoryMethod::Msix,
        _ => HistoryMethod::Exe,
    }
}

/// Events emitted while the queue runs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BulkEvent {
    Started(usize),
    /// Elapsed time while an uninstaller is running.
    Running(usize, Duration),
    Finished(usize),
}

/// Options for a bulk run.
#[derive(Debug, Clone)]
pub struct BulkOptions {
    pub uninstall: UninstallOptions,
    pub timeout: Duration,
    /// Progress reporting interval while an uninstaller runs.
    pub progress_interval: Duration,
}

impl Default for BulkOptions {
    fn default() -> Self {
        BulkOptions {
            uninstall: UninstallOptions::default(),
            timeout: Duration::from_secs(3600),
            progress_interval: Duration::from_secs(1),
        }
    }
}

/// Run the queue. `running_processes` returns the image paths of running processes (used
/// by the verification step). `on_event` is called with the event and the item it concerns,
/// so callers can mirror the per-application progress without locking the queue.
pub fn run(
    items: &mut [BulkItem],
    launcher: &dyn ProcessLauncher,
    registry: &dyn Registry,
    running_processes: &dyn Fn() -> Vec<String>,
    cancel: &AtomicBool,
    options: &BulkOptions,
    on_event: &mut dyn FnMut(BulkEvent, &BulkItem),
) {
    for (index, item) in items.iter_mut().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            item.state = BulkState::Cancelled;
            item.message = "cancelled before the uninstaller was started".to_string();
            on_event(BulkEvent::Finished(index), item);
            continue;
        }
        let app = item.app.clone();
        let plan = uninstall::plan_uninstall(&app, &options.uninstall);
        item.log_file = plan.log_file.clone();
        if !plan.is_runnable() {
            item.state = BulkState::Skipped;
            item.message = plan
                .blocked_reason
                .clone()
                .unwrap_or_else(|| "the uninstall command is not executable".to_string());
            for warning in &plan.warnings {
                if !warning.is_empty() {
                    item.message.push_str("; ");
                    item.message.push_str(warning);
                }
            }
            on_event(BulkEvent::Finished(index), item);
            continue;
        }
        item.state = BulkState::Running;
        item.started_at = Some(now_iso());
        on_event(BulkEvent::Started(index), item);
        let started = Instant::now();
        let interval = options.progress_interval;
        let outcome = match launcher.launch(&uninstall::launch_spec(&plan)) {
            Ok(mut process) => {
                // An uninstaller is never killed: cancellation and timeouts are only
                // observed; the process is always awaited.
                let mut last = Instant::now();
                uninstall::monitor_uninstaller(process.as_mut(), options.timeout, |_| {
                    if last.elapsed() >= interval {
                        on_event(BulkEvent::Running(index, started.elapsed()), item);
                        last = Instant::now();
                    }
                })
            }
            Err(error) => Err(std::io::Error::other(error.to_string())),
        };
        item.duration_ms = started.elapsed().as_millis() as u64;
        let outcome = match outcome {
            Ok(ProcessOutcome::Exited { code }) => code,
            Ok(_) => {
                item.state = BulkState::Failed;
                item.message =
                    "the uninstaller did not finish within the timeout and was left running"
                        .to_string();
                on_event(BulkEvent::Finished(index), item);
                continue;
            }
            Err(error) => {
                item.state = BulkState::Failed;
                item.message = format!("could not run the uninstaller: {error}");
                on_event(BulkEvent::Finished(index), item);
                continue;
            }
        };
        item.exit_code = outcome;
        let verification = uninstall::verify_removal(&app, registry, &running_processes());
        let (state, message) = judge(plan.method, outcome, &verification);
        item.verification = Some(verification);
        item.state = state;
        item.message = message;
        on_event(BulkEvent::Finished(index), item);
    }
}

/// Judge an uninstaller run by its exit code *and* the verification of the removal.
pub fn judge(
    method: HistoryMethod,
    code: Option<i32>,
    verification: &uninstall::RemovalVerification,
) -> (BulkState, String) {
    let interpretation = uninstall::interpret_exit_code(method, code);
    let mut message = interpretation.message.clone();
    match verification.verdict {
        Verdict::StillPresent => message.push_str("; the application is still registered"),
        Verdict::PartiallyRemoved => message.push_str("; the installation directory still exists"),
        Verdict::Removed => message.push_str("; the uninstall entry is gone"),
        Verdict::Unknown => {}
    }
    let state = match (interpretation.success, verification.verdict) {
        (_, Verdict::StillPresent) => BulkState::Failed,
        (true, _) if interpretation.reboot_required => BulkState::RebootRequired,
        (true, _) => BulkState::Succeeded,
        (false, _) if interpretation.reboot_required => BulkState::RebootRequired,
        (false, _) => BulkState::Failed,
    };
    (state, message)
}

/// The plan of an item (for previews in the UI).
pub fn plan_for(item: &BulkItem, options: &BulkOptions) -> UninstallPlan {
    uninstall::plan_uninstall(&item.app, &options.uninstall)
}

/// Summary counts of a finished queue.
pub fn summarize(items: &[BulkItem]) -> BulkSummary {
    let mut summary = BulkSummary::default();
    for item in items {
        match item.state {
            BulkState::Succeeded => summary.succeeded += 1,
            BulkState::RebootRequired => summary.reboot_required += 1,
            BulkState::Failed => summary.failed += 1,
            BulkState::Cancelled => summary.cancelled += 1,
            BulkState::Skipped => summary.skipped += 1,
            BulkState::Pending | BulkState::Running => {}
        }
    }
    summary
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BulkSummary {
    pub succeeded: usize,
    pub reboot_required: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub skipped: usize,
}

impl BulkSummary {
    pub fn total(&self) -> usize {
        self.succeeded + self.reboot_required + self.failed + self.cancelled + self.skipped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::application::InstallType;
    use crate::utils::Error;
    use crate::windows::mock::MemoryRegistry;
    use crate::windows::processes::LaunchedProcess;
    use crate::windows::registry::{RegRoot, RegValueData, RegView};

    fn app(name: &str, code: i32, registry: &MemoryRegistry) -> InstalledApp {
        let key = format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{name}");
        registry.set(
            RegRoot::Hklm,
            RegView::System64,
            &format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{name}"),
            "DisplayName",
            RegValueData::String(name.into()),
        );
        let dir = std::env::temp_dir()
            .join(format!("du-bulk-{}", std::process::id()))
            .join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("un.exe"), b"MZ").unwrap();
        let mut app = InstalledApp::new(name, &key, RegRoot::Hklm, RegView::System64);
        app.uninstall_string = Some(format!(
            "\"{}\" --code={code}",
            dir.join("un.exe").to_string_lossy()
        ));
        app.install_type = InstallType::Win32;
        app
    }

    /// A launcher that pretends the uninstaller ran and returns the exit code encoded
    /// in the program's arguments. A `--code=-1` means "cannot launch".
    struct FakeLauncher;
    struct FakeProcess(Option<i32>);
    impl LaunchedProcess for FakeProcess {
        fn pid(&self) -> u32 {
            1
        }
        fn poll(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
            Ok(Some(exit_status(self.0.unwrap_or(0))))
        }
        fn kill(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("never"))
        }
    }
    impl ProcessLauncher for FakeLauncher {
        fn launch(
            &self,
            spec: &crate::windows::processes::LaunchSpec,
        ) -> crate::utils::Result<Box<dyn LaunchedProcess>> {
            let code = spec
                .args
                .iter()
                .find_map(|a| {
                    a.to_string_lossy()
                        .strip_prefix("--code=")
                        .map(str::to_string)
                })
                .and_then(|c| c.parse::<i32>().ok())
                .unwrap_or(0);
            if code == -1 {
                return Err(Error::Process("simulated launch failure".into()));
            }
            Ok(Box::new(FakeProcess(Some(code))))
        }
    }

    #[cfg(unix)]
    fn exit_status(code: i32) -> std::process::ExitStatus {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(code << 8)
    }

    #[cfg(windows)]
    fn exit_status(code: i32) -> std::process::ExitStatus {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(code as u32)
    }

    #[test]
    fn runs_sequentially_and_judges_by_code_and_verification() {
        let registry = MemoryRegistry::new();
        let mut items = vec![
            BulkItem::new(app("Ok", 0, &registry)),
            BulkItem::new(app("Code194", 194, &registry)),
            BulkItem::new(app("LaunchFail", -1, &registry)),
            BulkItem::new(app("Code1", 1, &registry)),
            BulkItem::new(InstalledApp::new(
                "NoUninstaller",
                "HKCU\\Software\\No",
                RegRoot::Hkcu,
                RegView::System64,
            )),
        ];
        // A registry wrapper that pretends each uninstaller removed its own entry: every
        // existence check deletes the key first.
        struct RemovingRegistry {
            inner: MemoryRegistry,
        }
        let wrapper = RemovingRegistry { inner: registry };
        impl Registry for RemovingRegistry {
            fn open_key(
                &self,
                root: RegRoot,
                path: &str,
                view: RegView,
                access: crate::windows::registry::RegAccess,
            ) -> crate::utils::Result<Box<dyn crate::windows::registry::RegistryKey>> {
                self.inner.open_key(root, path, view, access)
            }
            fn create_key(
                &self,
                root: RegRoot,
                path: &str,
                view: RegView,
            ) -> crate::utils::Result<Box<dyn crate::windows::registry::RegistryKey>> {
                self.inner.create_key(root, path, view)
            }
            fn delete_key(
                &self,
                root: RegRoot,
                path: &str,
                view: RegView,
            ) -> crate::utils::Result<()> {
                self.inner.delete_key(root, path, view)
            }
            fn key_exists(
                &self,
                root: RegRoot,
                path: &str,
                view: RegView,
            ) -> crate::utils::Result<bool> {
                let _ = self.inner.delete_key(root, path, view);
                self.inner.key_exists(root, path, view)
            }
        }
        let mut events = Vec::new();
        run(
            &mut items,
            &FakeLauncher,
            &wrapper,
            &|| vec![],
            &AtomicBool::new(false),
            &BulkOptions {
                progress_interval: Duration::from_millis(1),
                ..BulkOptions::default()
            },
            &mut |e, _| events.push(e),
        );
        assert_eq!(items[0].state, BulkState::Succeeded, "{}", items[0].message);
        assert!(
            items[0].message.contains("uninstall entry is gone"),
            "{}",
            items[0].message
        );
        assert_eq!(
            items[1].state,
            BulkState::Failed,
            "a failing exit code with the entry gone is still a failure: {}",
            items[1].message
        );
        assert_eq!(items[2].state, BulkState::Failed);
        assert!(items[2].message.contains("simulated launch failure"));
        assert_eq!(
            items[3].state,
            BulkState::Failed,
            "a failing exit code with the entry still present"
        );
        assert_eq!(items[4].state, BulkState::Skipped);
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, BulkEvent::Started(_)))
                .count(),
            4
        );
        // Every queue entry reports completion exactly once, including the skipped one.
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, BulkEvent::Finished(_)))
                .count(),
            items.len()
        );
        assert!(
            events.contains(&BulkEvent::Finished(4)),
            "skipped items report too"
        );
        let summary = summarize(&items);
        assert_eq!(
            (
                summary.succeeded,
                summary.reboot_required,
                summary.failed,
                summary.skipped
            ),
            (1, 0, 3, 1)
        );
        assert_eq!(summary.total(), 5);
        assert_eq!(BulkState::RebootRequired.label(), "Reboot required");
        assert!(!BulkState::Running.is_finished());
        let record = items[0].history_record(&UninstallOptions::default());
        assert_eq!(record.exit_code, Some(0));
        assert!(record.registry_entry_removed);
        assert_eq!(record.method, HistoryMethod::Exe);
        assert_eq!(
            record.status,
            crate::models::history::OperationStatus::Success
        );
        assert!(
            !items[1]
                .history_record(&UninstallOptions::default())
                .reboot_required
        );
    }

    #[test]
    fn judge_uses_code_and_verification() {
        let app = InstalledApp::new(
            "x",
            "HKCU\\\\Software\\\\x",
            RegRoot::Hkcu,
            RegView::System64,
        );
        let registry = MemoryRegistry::new();
        let gone = uninstall::verify_removal(&app, &registry, &[]);
        registry.set(
            RegRoot::Hkcu,
            RegView::System64,
            r"Software\present",
            "v",
            RegValueData::Dword(1),
        );
        let present = uninstall::verify_removal(
            &InstalledApp::new(
                "x",
                "HKCU\\Software\\present",
                RegRoot::Hkcu,
                RegView::System64,
            ),
            &registry,
            &[],
        );
        assert_eq!(
            judge(HistoryMethod::Exe, Some(0), &gone).0,
            BulkState::Succeeded
        );
        assert_eq!(
            judge(HistoryMethod::Msi, Some(3010), &gone).0,
            BulkState::RebootRequired,
            "ERROR_SUCCESS_REBOOT_REQUIRED"
        );
        assert_eq!(
            judge(HistoryMethod::Msi, Some(1641), &gone).0,
            BulkState::RebootRequired,
            "ERROR_SUCCESS_REBOOT_INITIATED"
        );
        assert_eq!(
            judge(HistoryMethod::Exe, Some(0), &present).0,
            BulkState::Failed,
            "exit code 0 but still registered is not a success"
        );
        assert!(judge(HistoryMethod::Exe, Some(0), &present)
            .1
            .contains("still registered"));
        assert_eq!(
            judge(HistoryMethod::Msi, Some(1602), &gone).0,
            BulkState::Failed,
            "user cancelled"
        );
        assert_eq!(
            judge(HistoryMethod::Exe, Some(5), &gone).0,
            BulkState::Failed
        );
        assert_eq!(
            judge(HistoryMethod::Msi, Some(3010), &present).0,
            BulkState::Failed,
            "a reboot request with the entry still present is not trusted"
        );
        assert_eq!(
            judge(HistoryMethod::Msix, Some(0), &gone).0,
            BulkState::Succeeded
        );
    }

    #[test]
    fn cancellation_marks_remaining_items() {
        let registry = MemoryRegistry::new();
        let mut items = vec![
            BulkItem::new(app("Ok", 0, &registry)),
            BulkItem::new(app("Two", 0, &registry)),
        ];
        run(
            &mut items,
            &FakeLauncher,
            &registry,
            &|| vec![],
            &AtomicBool::new(true),
            &BulkOptions::default(),
            &mut |_, _| {},
        );
        assert!(items.iter().all(|i| i.state == BulkState::Cancelled));
        assert!(items[0].message.contains("cancelled"));
        assert!(!plan_for(&items[0], &BulkOptions::default())
            .app_id
            .is_empty());
    }
}
