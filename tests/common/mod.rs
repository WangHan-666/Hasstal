//! Shared fixtures of the integration tests (not a test itself).
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deep_uninstaller::models::application::{InstallType, InstalledApp};
use deep_uninstaller::models::scan_result::ScanTarget;
use deep_uninstaller::services::Platform;
use deep_uninstaller::windows::filesystem::KnownPaths;
use deep_uninstaller::windows::mock::{
    MemoryRegistry, MemoryServiceController, MemoryTaskController,
};
use deep_uninstaller::windows::processes::{LaunchSpec, LaunchedProcess, ProcessLauncher};
use deep_uninstaller::windows::registry::{RegRoot, RegValueData as V, RegView};
use deep_uninstaller::windows::scheduled_tasks::TaskInfo;
use deep_uninstaller::windows::services::{ServiceInfo, ServiceStartType, ServiceState};

/// The classic uninstall registration of a machine-wide, 64-bit application.
pub const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// A syntactically valid MSI product code.
pub const CODE: &str = "{01234567-89AB-CDEF-0123-456789ABCDEF}";

/// A platform whose known paths live below a temporary directory.
pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub known: KnownPaths,
    pub registry: Arc<MemoryRegistry>,
    pub services: Arc<MemoryServiceController>,
    pub tasks: Arc<MemoryTaskController>,
    pub platform: Arc<Platform>,
}

impl Fixture {
    pub fn new(services: Vec<ServiceInfo>, tasks: Vec<TaskInfo>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let known = KnownPaths::layout_under(dir.path());
        let registry = Arc::new(MemoryRegistry::new());
        let services = Arc::new(MemoryServiceController::with(services));
        let tasks = Arc::new(MemoryTaskController::with(tasks));
        let mut platform = Platform::in_memory_with(
            dir.path().join("data"),
            registry.clone(),
            services.clone(),
            tasks.clone(),
        )
        .unwrap();
        platform.known = known.clone();
        Fixture {
            dir,
            known,
            registry,
            services,
            tasks,
            platform: Arc::new(platform),
        }
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }
}

pub fn service(
    name: &str,
    display: &str,
    binary: &str,
    start_type: ServiceStartType,
) -> ServiceInfo {
    ServiceInfo {
        name: name.into(),
        display_name: display.into(),
        raw_binary_path: Some(format!("\"{binary}\"")),
        binary_path: Some(binary.into()),
        arguments: None,
        state: ServiceState::Running,
        start_type,
        account: None,
    }
}

pub fn task(path: &str, executable: &str, enabled: bool) -> TaskInfo {
    TaskInfo {
        name: path.rsplit('\\').next().unwrap_or(path).to_string(),
        path: path.into(),
        enabled,
        state: if enabled {
            "Ready".into()
        } else {
            "Disabled".into()
        },
        executable: Some(executable.into()),
        arguments: None,
        working_directory: None,
        author: None,
        description: None,
    }
}

pub fn touch(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"x").unwrap();
}

/// The "Zoom" application: registration, installation folder and uninstaller on disk.
pub fn seed_zoom(fx: &Fixture) -> InstalledApp {
    let mut app = InstalledApp::new(
        "Zoom",
        format!(r"HKLM\{UNINSTALL}\Zoom"),
        RegRoot::Hklm,
        RegView::System64,
    );
    app.publisher = Some("Zoom Video Communications".into());
    app.version = Some("5.17.11".into());
    let dir = fx.known.program_files.as_ref().unwrap().join("Zoom");
    app.install_location = Some(dir.clone());
    let uninstaller = dir.join("uninstaller.exe");
    app.uninstall_string = Some(format!("\"{}\"", uninstaller.display()));
    app.quiet_uninstall_string = Some(format!("\"{}\" /S", uninstaller.display()));
    app.install_type = InstallType::Win32;
    touch(&dir.join("bin/Zoom.exe"));
    touch(&uninstaller);
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &format!(r"{UNINSTALL}\Zoom"),
        vec![
            ("DisplayName", V::String("Zoom".into())),
            ("Publisher", V::String("Zoom Video Communications".into())),
            ("DisplayVersion", V::String("5.17.11".into())),
            (
                "InstallLocation",
                V::String(dir.to_string_lossy().to_string()),
            ),
            (
                "UninstallString",
                V::String(format!("\"{}\"", uninstaller.display())),
            ),
            (
                "QuietUninstallString",
                V::String(format!("\"{}\" /S", uninstaller.display())),
            ),
        ],
    );
    app
}

pub fn adhoc(name: &str) -> ScanTarget {
    ScanTarget::adhoc(name, None, None, Vec::new())
}

pub fn cancel() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

/// `ExitStatus` with the given code (platform specific construction).
pub fn exit_status(code: i32) -> std::process::ExitStatus {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(code << 8)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(code as u32)
    }
}

/// A process that "exits" with a fixed code after one poll.
pub struct FakeProcess {
    pub code: i32,
    pub polls: u8,
}

impl LaunchedProcess for FakeProcess {
    fn pid(&self) -> u32 {
        4242
    }

    fn poll(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.polls += 1;
        Ok((self.polls >= 1).then(|| exit_status(self.code)))
    }

    fn kill(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub type LaunchAction =
    Arc<dyn Fn(&LaunchSpec) -> Result<(), deep_uninstaller::utils::Error> + Send + Sync>;

/// A launcher that never starts a real process: it records the launch and performs
/// `action` (simulating what the vendor's uninstaller would do).
pub struct FakeLauncher {
    pub calls: Mutex<Vec<String>>,
    pub action: Option<LaunchAction>,
}

impl FakeLauncher {
    pub fn new() -> Self {
        FakeLauncher {
            calls: Mutex::new(Vec::new()),
            action: None,
        }
    }

    pub fn with(action: LaunchAction) -> Self {
        FakeLauncher {
            calls: Mutex::new(Vec::new()),
            action: Some(action),
        }
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl ProcessLauncher for FakeLauncher {
    fn launch(
        &self,
        spec: &LaunchSpec,
    ) -> deep_uninstaller::utils::Result<Box<dyn LaunchedProcess>> {
        // Recorded as `<program> <args...>` (raw tail when present).
        let mut line = spec.program.to_string_lossy().to_string();
        if let Some(tail) = &spec.raw_tail {
            line.push(' ');
            line.push_str(tail);
        } else {
            for arg in &spec.args {
                line.push(' ');
                line.push_str(&arg.to_string_lossy());
            }
        }
        self.calls.lock().unwrap().push(line);
        if let Some(action) = &self.action {
            action(spec)?;
        }
        Ok(Box::new(FakeProcess { code: 0, polls: 0 }))
    }
}

/// An uninstaller that does nothing and exits with a non-zero code.
pub struct FailingLauncher {
    pub code: i32,
    pub calls: Mutex<usize>,
}

impl ProcessLauncher for FailingLauncher {
    fn launch(
        &self,
        spec: &LaunchSpec,
    ) -> deep_uninstaller::utils::Result<Box<dyn LaunchedProcess>> {
        *self.calls.lock().unwrap() += 1;
        let _ = spec;
        Ok(Box::new(FakeProcess {
            code: self.code,
            polls: 0,
        }))
    }
}

pub const TIMEOUT: Duration = Duration::from_secs(5);
