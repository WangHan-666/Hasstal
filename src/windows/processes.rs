//! Process launching and monitoring.
//!
//! Uninstallers are always launched directly (program path + arguments, never through a
//! shell), with the registered command line reproduced exactly. Elevation, when needed,
//! goes through the Windows shell `runas` verb which shows the standard UAC consent
//! dialog; the resulting process handle is monitored exactly like a normal child.

use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::utils::error::Result;
use crate::utils::winpath::is_within;

/// Everything needed to launch an external program.
#[derive(Debug, Clone)]
pub struct LaunchSpec {
    /// Absolute path of the executable (never resolved through `PATH`).
    pub program: PathBuf,
    /// Arguments passed one by one (quoted by the runtime with standard rules).
    pub args: Vec<std::ffi::OsString>,
    /// Windows only: verbatim command-line tail appended after the program path,
    /// used to reproduce a registered `UninstallString` byte for byte.
    pub raw_tail: Option<String>,
    pub working_dir: Option<PathBuf>,
    /// Hide the console window (for quiet uninstallers).
    pub hide_window: bool,
    /// Request elevation through UAC.
    pub elevated: bool,
}

impl LaunchSpec {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        LaunchSpec {
            program: program.into(),
            args: Vec::new(),
            raw_tail: None,
            working_dir: None,
            hide_window: false,
            elevated: false,
        }
    }

    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<std::ffi::OsString>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Single line description used in logs and reports.
    pub fn display(&self) -> String {
        let args = self
            .args
            .iter()
            .map(|a| a.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        let tail = self
            .raw_tail
            .as_deref()
            .map(|tail| tail.trim().to_string())
            .filter(|tail| !tail.is_empty())
            .unwrap_or(args);
        format!(
            "{}{}",
            self.program.display(),
            if tail.is_empty() {
                String::new()
            } else {
                format!(" {tail}")
            }
        )
    }
}

/// A running process started by a [`ProcessLauncher`].
pub trait LaunchedProcess: Send {
    fn pid(&self) -> u32;
    /// Non-blocking status check.
    fn poll(&mut self) -> io::Result<Option<std::process::ExitStatus>>;
    /// Terminate the process.
    fn kill(&mut self) -> io::Result<()>;
}

/// Launches external programs.
pub trait ProcessLauncher: Send + Sync {
    fn launch(&self, spec: &LaunchSpec) -> Result<Box<dyn LaunchedProcess>>;
}

/// Parameters of the monitoring loop.
#[derive(Debug, Clone)]
pub struct MonitorOptions {
    pub poll_interval: Duration,
    pub timeout: Option<Duration>,
    /// Set to request termination of the running process.
    pub cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Whether a cancellation may terminate the process while it runs. When `false`,
    /// cancellation is ignored once the process has started (unsafe to interrupt).
    pub allow_kill: bool,
}

impl Default for MonitorOptions {
    fn default() -> Self {
        MonitorOptions {
            poll_interval: Duration::from_millis(100),
            timeout: Some(Duration::from_secs(60 * 60)),
            cancel: None,
            allow_kill: false,
        }
    }
}

/// Outcome of running a process to completion with [`monitor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessOutcome {
    /// The process exited; `code` is `None` when it was terminated by the system.
    Exited { code: Option<i32> },
    /// The timeout elapsed; `killed` tells whether the process was terminated.
    TimedOut { killed: bool },
    /// A cancellation was requested; `killed` tells whether the process was terminated.
    Cancelled { killed: bool },
}

/// Poll `process` until it exits, the timeout elapses or a cancellation is requested.
pub fn monitor(
    process: &mut dyn LaunchedProcess,
    options: &MonitorOptions,
    mut on_tick: impl FnMut(Duration),
) -> io::Result<ProcessOutcome> {
    let start = Instant::now();
    loop {
        if let Some(status) = process.poll()? {
            return Ok(ProcessOutcome::Exited {
                code: status.code(),
            });
        }
        let elapsed = start.elapsed();
        on_tick(elapsed);
        if let Some(cancel) = &options.cancel {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                let killed = if options.allow_kill {
                    process.kill().is_ok()
                } else {
                    false
                };
                return Ok(ProcessOutcome::Cancelled { killed });
            }
        }
        if let Some(timeout) = options.timeout {
            if elapsed >= timeout {
                let killed = process.kill().is_ok();
                return Ok(ProcessOutcome::TimedOut { killed });
            }
        }
        std::thread::sleep(options.poll_interval.min(Duration::from_millis(250)));
    }
}

/// An uninstaller that is finished only when its helper processes are gone too.
///
/// NSIS and Inno Setup copy themselves to a temporary folder and the process that was
/// started can exit at once, while the real uninstaller is still open. Verifying and
/// scanning at that moment would find the application still installed.
pub struct WaitForHelpers {
    inner: Box<dyn LaunchedProcess>,
    /// Images that were already running before the launch.
    before: HashSet<String>,
    /// Folder of the uninstaller.
    dir: Option<String>,
    running: Box<dyn Fn() -> Vec<String> + Send>,
    exited: Option<std::process::ExitStatus>,
}

impl WaitForHelpers {
    /// Wrap a just launched process; `before` must be taken before the launch.
    pub fn new(
        inner: Box<dyn LaunchedProcess>,
        before: Vec<String>,
        dir: Option<String>,
        running: Box<dyn Fn() -> Vec<String> + Send>,
    ) -> Self {
        WaitForHelpers {
            inner,
            before: before.into_iter().collect(),
            dir,
            running,
            exited: None,
        }
    }

    /// A process started since the launch, from a temporary or the uninstaller folder.
    fn helper_running(&self) -> bool {
        (self.running)().iter().any(|image| {
            !self.before.contains(image)
                && (image.to_lowercase().contains(r"\temp\")
                    || self.dir.as_deref().is_some_and(|dir| is_within(image, dir)))
        })
    }
}

impl LaunchedProcess for WaitForHelpers {
    fn pid(&self) -> u32 {
        self.inner.pid()
    }

    fn poll(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        if self.exited.is_none() {
            self.exited = self.inner.poll()?;
        }
        Ok(self.exited.filter(|_| !self.helper_running()))
    }

    fn kill(&mut self) -> io::Result<()> {
        self.inner.kill()
    }
}

/// Standard launcher based on `std::process::Command`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdProcessLauncher;

impl ProcessLauncher for StdProcessLauncher {
    fn launch(&self, spec: &LaunchSpec) -> Result<Box<dyn LaunchedProcess>> {
        let mut command = std::process::Command::new(&spec.program);
        if let Some(tail) = spec
            .raw_tail
            .as_ref()
            .filter(|tail| !tail.trim().is_empty())
        {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                command.raw_arg(tail);
            }
            #[cfg(not(windows))]
            {
                let _ = tail;
                command.args(&spec.args);
            }
        } else {
            command.args(&spec.args);
        }
        if let Some(dir) = spec.working_dir.as_ref() {
            command.current_dir(dir);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if spec.hide_window {
                command.creation_flags(CREATE_NO_WINDOW);
            }
        }
        let child = command.spawn().map_err(|source| {
            crate::utils::error::Error::Process(format!(
                "cannot start {}: {source}",
                crate::utils::validator::redact(&spec.display())
            ))
        })?;
        Ok(Box::new(StdLaunchedProcess { child }))
    }
}

/// `std::process::Child` adapter.
pub struct StdLaunchedProcess {
    child: std::process::Child,
}

impl LaunchedProcess for StdLaunchedProcess {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn poll(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }

    fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }
}

/// The platform launcher. On Windows it dispatches elevated launches through the shell.
pub fn system_launcher() -> Arc<dyn ProcessLauncher> {
    #[cfg(windows)]
    {
        Arc::new(win32::Win32ProcessLauncher)
    }
    #[cfg(not(windows))]
    {
        Arc::new(StdProcessLauncher)
    }
}

#[cfg(windows)]
pub mod win32 {
    use super::*;
    use std::os::windows::process::ExitStatusExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NOZONECHECKS,
        SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    const ERROR_CANCELLED: u32 = 1223;

    /// Windows launcher: regular launches through `CreateProcess` (via `std`), elevated
    /// launches through `ShellExecuteExW` with the `runas` verb.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct Win32ProcessLauncher;

    impl ProcessLauncher for Win32ProcessLauncher {
        fn launch(&self, spec: &LaunchSpec) -> Result<Box<dyn LaunchedProcess>> {
            let before = super::running_process_images().unwrap_or_default();
            let process = if spec.elevated {
                launch_elevated(spec)?
            } else {
                StdProcessLauncher.launch(spec)?
            };
            Ok(Box::new(WaitForHelpers::new(
                process,
                before,
                spec.working_dir
                    .as_ref()
                    .map(|dir| dir.to_string_lossy().into_owned()),
                Box::new(|| super::running_process_images().unwrap_or_default()),
            )))
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Join arguments the way `ShellExecuteEx` expects (a single command-line tail).
    pub fn join_arguments(args: &[std::ffi::OsString]) -> String {
        args.iter()
            .map(|arg| quote_argument(&arg.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Quote one argument following the MS C runtime `CommandLineToArgvW` rules.
    pub fn quote_argument(arg: &str) -> String {
        if !arg.is_empty()
            && !arg
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '\\'))
        {
            return arg.to_string();
        }
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
                continue;
            }
            if ch == '"' {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
                continue;
            }
            out.extend(std::iter::repeat_n('\\', backslashes));
            backslashes = 0;
            out.push(ch);
        }
        out.extend(std::iter::repeat_n('\\', backslashes * 2));
        out.push('"');
        out
    }

    fn launch_elevated(spec: &LaunchSpec) -> Result<Box<dyn LaunchedProcess>> {
        let verb = wide("runas");
        let program = wide(&spec.program.to_string_lossy());
        let parameters = join_arguments(&spec.args);
        let parameters_wide = wide(&parameters);
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_NOZONECHECKS,
            lpVerb: PCWSTR::from_raw(verb.as_ptr()),
            lpFile: PCWSTR::from_raw(program.as_ptr()),
            lpParameters: if parameters.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR::from_raw(parameters_wide.as_ptr())
            },
            // 0 is SW_HIDE: a hidden launch must not flash a console window.
            nShow: if spec.hide_window { 0 } else { SW_SHOWNORMAL.0 },
            ..Default::default()
        };
        let ok = unsafe { ShellExecuteExW(&mut info) };
        if let Err(error) = ok {
            let code = crate::windows::services::win32::win_error("ShellExecuteExW(runas)", error);
            if code.is_access_denied()
                || matches!(
                    code,
                    crate::utils::error::Error::Windows {
                        code: ERROR_CANCELLED,
                        ..
                    }
                )
            {
                return Err(crate::utils::error::Error::Cancelled);
            }
            return Err(code);
        }
        if info.hProcess.is_invalid() {
            return Err(crate::utils::error::Error::Process(
                "the elevated process was started but no handle was returned; it cannot be monitored".to_string(),
            ));
        }
        Ok(Box::new(ElevatedProcess {
            handle: info.hProcess,
            finished: None,
        }))
    }

    struct ElevatedProcess {
        handle: HANDLE,
        finished: Option<std::process::ExitStatus>,
    }

    // SAFETY: a process `HANDLE` is an opaque kernel handle that may be waited on from
    // any thread; it is owned and closed exactly once by `Drop`.
    unsafe impl Send for ElevatedProcess {}

    impl Drop for ElevatedProcess {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }

    impl LaunchedProcess for ElevatedProcess {
        fn pid(&self) -> u32 {
            0
        }

        fn poll(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
            if let Some(status) = self.finished {
                return Ok(Some(status));
            }
            let wait = unsafe { WaitForSingleObject(self.handle, 0) };
            if wait != WAIT_OBJECT_0 {
                return Ok(None);
            }
            let mut code = 0u32;
            unsafe { GetExitCodeProcess(self.handle, &mut code) }.map_err(io::Error::other)?;
            let status = std::process::ExitStatus::from_raw(code);
            self.finished = Some(status);
            Ok(Some(status))
        }

        fn kill(&mut self) -> io::Result<()> {
            if self.finished.is_some() {
                return Ok(());
            }
            // Terminating an elevated process from a non-elevated parent is normally
            // refused by the OS; report the refusal instead of pretending success.
            let killed =
                unsafe { windows::Win32::System::Threading::TerminateProcess(self.handle, 1) };
            killed.map(|_| ()).map_err(io::Error::other)
        }
    }
}

/// Image paths of all running processes that can be queried (Windows only).
#[cfg(windows)]
pub fn running_process_images() -> crate::utils::Result<Vec<String>> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::EnumProcesses;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut pids = vec![0u32; 8192];
    let mut needed = 0u32;
    loop {
        unsafe { EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut needed) }
            .map_err(|error| super::services::win32::win_error("EnumProcesses", error))?;
        if (needed as usize) < pids.len() * 4 {
            break;
        }
        if pids.len() > 1_000_000 {
            break;
        }
        pids = vec![0u32; pids.len() * 2];
    }
    let mut images = Vec::new();
    for pid in &pids[..(needed as usize / 4).min(pids.len())] {
        if *pid == 0 {
            continue;
        }
        let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, *pid) })
        else {
            continue;
        };
        let mut buffer = vec![0u16; 32_768];
        let mut length = buffer.len() as u32;
        let status = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buffer.as_mut_ptr()),
                &mut length,
            )
        };
        if status.is_ok() {
            let path = String::from_utf16_lossy(&buffer[..length as usize]);
            images.push(path);
        }
        unsafe {
            let _ = CloseHandle(handle);
        }
    }
    Ok(images)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    /// Environment variables drive the behaviour of the test binary when it is run as
    /// a fake uninstaller (see [`fake_process_helper`]).
    const EXIT_CODE_VAR: &str = "DEEP_UNINSTALLER_TEST_EXIT_CODE";
    const SLEEP_MS_VAR: &str = "DEEP_UNINSTALLER_TEST_SLEEP_MS";

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Name of the helper test without the crate prefix that `module_path!` includes.
    fn helper_name() -> String {
        let path = module_path!();
        let path = path.split_once("::").map_or(path, |(_, rest)| rest);
        format!("{path}::fake_process_helper")
    }

    fn fake_spec() -> LaunchSpec {
        LaunchSpec::new(std::env::current_exe().expect("path of the test binary"))
            .with_args(["--exact", helper_name().as_str()])
    }

    /// Acts as a stand-in uninstaller: exits with `EXIT_CODE_VAR` after sleeping `SLEEP_MS_VAR`.
    #[test]
    fn fake_process_helper() {
        if let Ok(sleep) = std::env::var(SLEEP_MS_VAR) {
            std::thread::sleep(Duration::from_millis(sleep.parse().unwrap_or(0)));
        }
        if let Ok(code) = std::env::var(EXIT_CODE_VAR) {
            std::process::exit(code.parse().unwrap_or(0));
        }
    }

    #[test]
    fn reports_the_exit_code_of_a_finished_process() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::env::set_var(EXIT_CODE_VAR, "3");
        std::env::remove_var(SLEEP_MS_VAR);
        let mut process = StdProcessLauncher.launch(&fake_spec()).unwrap();
        let outcome = monitor(process.as_mut(), &MonitorOptions::default(), |_| {}).unwrap();
        std::env::remove_var(EXIT_CODE_VAR);
        assert_eq!(outcome, ProcessOutcome::Exited { code: Some(3) });
    }

    #[test]
    fn timeout_terminates_the_process() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::env::set_var(SLEEP_MS_VAR, "5000");
        std::env::remove_var(EXIT_CODE_VAR);
        let mut process = StdProcessLauncher.launch(&fake_spec()).unwrap();
        let options = MonitorOptions {
            poll_interval: Duration::from_millis(10),
            timeout: Some(Duration::from_millis(1)),
            cancel: None,
            allow_kill: false,
        };
        let outcome = monitor(process.as_mut(), &options, |_| {}).unwrap();
        std::env::remove_var(SLEEP_MS_VAR);
        assert_eq!(outcome, ProcessOutcome::TimedOut { killed: true });
    }

    #[test]
    fn cancellation_only_kills_when_allowed() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::env::set_var(SLEEP_MS_VAR, "5000");
        std::env::remove_var(EXIT_CODE_VAR);
        let spec = fake_spec();
        let cancel = Arc::new(AtomicBool::new(true));
        let mut process = StdProcessLauncher.launch(&spec).unwrap();
        let mut options = MonitorOptions {
            poll_interval: Duration::from_millis(10),
            timeout: Some(Duration::from_secs(5)),
            cancel: Some(cancel.clone()),
            allow_kill: false,
        };
        let outcome = monitor(process.as_mut(), &options, |_| {}).unwrap();
        assert_eq!(
            outcome,
            ProcessOutcome::Cancelled { killed: false },
            "not allowed to kill while running"
        );
        process.kill().expect("explicit kill works");

        let mut process = StdProcessLauncher.launch(&spec).unwrap();
        options.allow_kill = true;
        options.timeout = Some(Duration::from_secs(5));
        let outcome = monitor(process.as_mut(), &options, |_| {}).unwrap();
        std::env::remove_var(SLEEP_MS_VAR);
        assert_eq!(outcome, ProcessOutcome::Cancelled { killed: true });
    }

    #[test]
    fn launch_spec_display_and_failures() {
        let spec = LaunchSpec::new("/opt/app/uninstall.exe").with_args(["/S", "D=1"]);
        assert_eq!(spec.display(), "/opt/app/uninstall.exe /S D=1");
        let raw = LaunchSpec {
            raw_tail: Some("/x {GUID}".into()),
            ..spec.clone()
        };
        assert_eq!(raw.display(), "/opt/app/uninstall.exe /x {GUID}");
        let missing =
            StdProcessLauncher.launch(&LaunchSpec::new("/definitely/missing/uninstaller.exe"));
        assert!(missing.is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_argument_quoting() {
        use super::win32::quote_argument;
        assert_eq!(quote_argument("plain"), "plain");
        assert_eq!(quote_argument("with space"), "\"with space\"");
        assert_eq!(quote_argument("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_argument("C:\\dir\\"), "\"C:\\dir\\\\\"");
        assert_eq!(quote_argument(""), "\"\"");
    }

    #[test]
    fn waits_for_helper_processes_after_the_first_process_exits() {
        struct Exited;
        impl LaunchedProcess for Exited {
            fn pid(&self) -> u32 {
                1
            }
            fn poll(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
                Ok(Some(Default::default()))
            }
            fn kill(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let old = r"C:\Users\a\AppData\Local\Temp\old.exe";
        let other = r"C:\Program Files\Browser\browser.exe";
        for helper in [
            r"C:\Users\a\AppData\Local\Temp\~nsu.tmp\Au_.exe",
            r"C:\Apps\Zoom\cleanup.exe",
        ] {
            let running = Arc::new(Mutex::new(vec![old.to_string(), helper.to_string()]));
            let shared = running.clone();
            let mut process = WaitForHelpers::new(
                Box::new(Exited),
                vec![old.to_string()],
                Some(r"C:\Apps\Zoom".to_string()),
                Box::new(move || shared.lock().unwrap().clone()),
            );
            assert!(
                process.poll().unwrap().is_none(),
                "{helper} is still running"
            );
            *running.lock().unwrap() = vec![old.to_string(), other.to_string()];
            assert!(process.poll().unwrap().is_some());
        }
    }
}
