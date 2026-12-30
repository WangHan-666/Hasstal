//! Windows service enumeration and management (Service Control Manager).
//!
//! Read-only enumeration uses the least privilege required (`CONNECT | ENUMERATE_SERVICE`).
//! Mutations (disable, stop, delete) are explicit, separate operations so that callers
//! can demand confirmation and record a backup before changing anything.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::utils::Result;

/// Current state of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceState {
    Running,
    Stopped,
    Paused,
    StartPending,
    PausePending,
    ContinuePending,
    StopPending,
    Unknown,
}

impl ServiceState {
    pub const fn from_code(code: u32) -> ServiceState {
        match code {
            1 => ServiceState::Stopped,
            2 => ServiceState::StartPending,
            3 => ServiceState::StopPending,
            4 => ServiceState::Running,
            5 => ServiceState::ContinuePending,
            6 => ServiceState::PausePending,
            7 => ServiceState::Paused,
            _ => ServiceState::Unknown,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            ServiceState::Running => "Running",
            ServiceState::Stopped => "Stopped",
            ServiceState::Paused => "Paused",
            ServiceState::StartPending => "Starting",
            ServiceState::PausePending => "Pausing",
            ServiceState::ContinuePending => "Continuing",
            ServiceState::StopPending => "Stopping",
            ServiceState::Unknown => "Unknown",
        }
    }
}

/// Service start type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ServiceStartType {
    #[default]
    Manual,
    Auto,
    Disabled,
    Boot,
    System,
    Unknown,
}

impl ServiceStartType {
    pub const fn from_code(code: u32) -> ServiceStartType {
        match code {
            0 => ServiceStartType::Boot,
            1 => ServiceStartType::System,
            2 => ServiceStartType::Auto,
            3 => ServiceStartType::Manual,
            4 => ServiceStartType::Disabled,
            _ => ServiceStartType::Unknown,
        }
    }

    pub const fn code(self) -> u32 {
        match self {
            ServiceStartType::Boot => 0,
            ServiceStartType::System => 1,
            ServiceStartType::Auto => 2,
            ServiceStartType::Manual => 3,
            ServiceStartType::Disabled => 4,
            ServiceStartType::Unknown => u32::MAX,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            ServiceStartType::Manual => "Manual",
            ServiceStartType::Auto => "Automatic",
            ServiceStartType::Disabled => "Disabled",
            ServiceStartType::Boot => "Boot",
            ServiceStartType::System => "System",
            ServiceStartType::Unknown => "Unknown",
        }
    }
}

/// Describes one installed service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceInfo {
    /// Service name (short, used by the SCM).
    pub name: String,
    pub display_name: String,
    /// Binary path exactly as registered (may be quoted, may include arguments).
    pub raw_binary_path: Option<String>,
    /// Executable path extracted from `raw_binary_path` (environment expanded).
    pub binary_path: Option<String>,
    /// Arguments following the executable, if any.
    pub arguments: Option<String>,
    pub state: ServiceState,
    pub start_type: ServiceStartType,
    /// Account the service runs under.
    pub account: Option<String>,
}

/// Operations on the Service Control Manager.
pub trait ServiceController: Send + Sync {
    /// All Win32 services (own and shared process), regardless of state.
    fn list(&self) -> Result<Vec<ServiceInfo>>;
    fn set_start_type(&self, name: &str, start_type: ServiceStartType) -> Result<()>;
    /// Stop a running service and wait until it is stopped or the timeout elapses.
    fn stop(&self, name: &str, timeout: Duration) -> Result<()>;
    fn start(&self, name: &str) -> Result<()>;
    /// Mark a stopped service for deletion.
    fn delete(&self, name: &str) -> Result<()>;
}

/// Split a service `ImagePath` into the executable path and its arguments.
///
/// Handles quoted paths, unquoted paths with `.exe`, NT paths (`\??\C:\...`) and
/// environment variables (expanded when known). The path is returned even when it
/// does not exist so that leftovers can be detected.
pub fn split_service_command(command: &str) -> (Option<String>, Option<String>) {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        return split_service_command(rest);
    }
    if let Some(stripped) = trimmed.strip_prefix('"') {
        if let Some(end) = stripped.find('"') {
            let program = &stripped[..end];
            let arguments = stripped[end + 1..].trim();
            return (clean_path(program), non_empty(arguments));
        }
    }
    let lower = trimmed.to_lowercase();
    if let Some(position) = lower.find(".exe") {
        let after_extension = position + 4;
        let end = trimmed[after_extension..]
            .find(' ')
            .map_or(trimmed.len(), |offset| after_extension + offset);
        let program = &trimmed[..end];
        let arguments = trimmed[end..].trim();
        return (clean_path(program), non_empty(arguments));
    }
    match trimmed.find(' ') {
        Some(index) => (
            clean_path(&trimmed[..index]),
            non_empty(&trimmed[index + 1..]),
        ),
        None => (clean_path(trimmed), None),
    }
}

fn non_empty(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

fn clean_path(program: &str) -> Option<String> {
    let (expanded, _) = crate::utils::expand_env(program);
    (!expanded.is_empty()).then_some(expanded)
}

/// The platform service controller.
pub fn system_service_controller() -> Arc<dyn ServiceController> {
    #[cfg(windows)]
    {
        Arc::new(win32::Win32ServiceController)
    }
    #[cfg(not(windows))]
    {
        Arc::new(crate::windows::mock::MemoryServiceController::empty())
    }
}

#[cfg(windows)]
pub mod win32 {
    use super::*;
    use crate::utils::Error;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_MORE_DATA;
    use windows::Win32::System::Services::*;

    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    /// `DELETE` access right (`0x00010000`): `DeleteService` needs it together with
    /// `SERVICE_QUERY_STATUS`. The generic rights are not exported by the `windows` crate
    /// as plain numbers, so the documented value is used.
    const SERVICE_DELETE_RIGHT: u32 = 0x0001_0000;

    /// Converts a `windows` crate error into the application error, keeping the low
    /// Win32 code for the `is_access_denied` style predicates.
    pub fn win_error(function: &str, error: windows::core::Error) -> Error {
        let raw = error.code().0 as u32;
        let code = if (raw >> 16) & 0x7FF == 7 {
            raw & 0xFFFF
        } else {
            raw
        };
        Error::windows(function, code, error.message())
    }

    unsafe fn pstr(pointer: windows::core::PWSTR) -> String {
        if pointer.is_null() {
            return String::new();
        }
        let mut length = 0usize;
        while *pointer.0.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(pointer.0, length))
    }

    fn config_string(pointer: windows::core::PWSTR) -> Option<String> {
        unsafe {
            (!pointer.is_null())
                .then(|| pstr(pointer))
                .filter(|s| !s.is_empty())
        }
    }

    /// Owned SCM handle closed on drop.
    struct ScHandle(SC_HANDLE);

    impl Drop for ScHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct Win32ServiceController;

    impl Win32ServiceController {
        fn open_manager(&self) -> Result<ScHandle> {
            let handle = unsafe {
                OpenSCManagerW(
                    PCWSTR::null(),
                    PCWSTR::null(),
                    SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
                )
            }
            .map_err(|error| win_error("OpenSCManagerW", error))?;
            Ok(ScHandle(handle))
        }

        fn open_service(manager: &ScHandle, name: &str, access: u32) -> Result<ScHandle> {
            let name_wide = wide(name);
            let handle =
                unsafe { OpenServiceW(manager.0, PCWSTR::from_raw(name_wide.as_ptr()), access) }
                    .map_err(|error| win_error("OpenServiceW", error))?;
            Ok(ScHandle(handle))
        }

        fn read_config(
            service: &ScHandle,
        ) -> Result<(ServiceStartType, Option<String>, Option<String>)> {
            let mut buffer: Vec<u64> = vec![0u64; 128];
            let mut needed = 0u32;
            for _ in 0..4 {
                let byte_len = buffer.len() * 8;
                let pointer = buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
                let result = unsafe {
                    QueryServiceConfigW(service.0, Some(pointer), byte_len as u32, &mut needed)
                };
                match result {
                    Ok(()) => {
                        let config = unsafe { &*pointer };
                        return Ok((
                            ServiceStartType::from_code(config.dwStartType.0),
                            config_string(config.lpServiceStartName),
                            config_string(config.lpBinaryPathName),
                        ));
                    }
                    Err(error) => {
                        let code = win32_code(&error);
                        if code != ERROR_MORE_DATA.0 && code != ERROR_INSUFFICIENT_BUFFER {
                            return Err(win_error("QueryServiceConfigW", error));
                        }
                        let grow = (needed as usize + 256).max(byte_len * 2);
                        buffer = vec![0u64; grow.div_ceil(8)];
                    }
                }
            }
            Err(Error::Component(
                "service configuration buffer never stabilized".to_string(),
            ))
        }

        fn read_state(service: &ScHandle) -> Result<ServiceState> {
            let mut buffer = [0u64; 8];
            let mut needed = 0u32;
            let pointer = buffer.as_mut_ptr() as *mut u8;
            unsafe {
                QueryServiceStatusEx(
                    service.0,
                    SC_STATUS_PROCESS_INFO,
                    Some(std::slice::from_raw_parts_mut(pointer, 64)),
                    &mut needed,
                )
            }
            .map_err(|error| win_error("QueryServiceStatusEx", error))?;
            let status = unsafe { *(pointer as *const SERVICE_STATUS_PROCESS) };
            Ok(ServiceState::from_code(status.dwCurrentState.0))
        }
    }

    pub fn win32_code(error: &windows::core::Error) -> u32 {
        let raw = error.code().0 as u32;
        if (raw >> 16) & 0x7FF == 7 {
            raw & 0xFFFF
        } else {
            raw
        }
    }

    impl ServiceController for Win32ServiceController {
        fn list(&self) -> Result<Vec<ServiceInfo>> {
            let manager = self.open_manager()?;
            let mut services: Vec<ServiceInfo> = Vec::new();
            let mut buffer: Vec<u8> = Vec::new();
            let mut resume: u32 = 0;
            // Bounded loop: the resume handle guarantees progress; the bound guarantees termination.
            for _ in 0..256 {
                let mut needed = 0u32;
                let mut returned = 0u32;
                let slice: Option<&mut [u8]> =
                    (!buffer.is_empty()).then_some(buffer.as_mut_slice());
                let result = unsafe {
                    EnumServicesStatusExW(
                        manager.0,
                        SC_ENUM_PROCESS_INFO,
                        SERVICE_WIN32,
                        SERVICE_STATE_ALL,
                        slice,
                        &mut needed,
                        &mut returned,
                        Some(&mut resume),
                        PCWSTR::null(),
                    )
                };
                match result {
                    Ok(()) => {
                        collect_entries(&buffer, returned, &manager, &mut services)?;
                        break;
                    }
                    Err(error) => {
                        let code = win32_code(&error);
                        if code != ERROR_MORE_DATA.0 && code != ERROR_INSUFFICIENT_BUFFER {
                            return Err(win_error("EnumServicesStatusExW", error));
                        }
                        collect_entries(&buffer, returned, &manager, &mut services)?;
                        let grow = (needed as usize + 4096)
                            .max(buffer.len() * 2)
                            .max(16 * 1024);
                        buffer = vec![0u8; grow];
                    }
                }
            }
            services.sort_by_key(|service| service.name.to_lowercase());
            Ok(services)
        }

        fn set_start_type(&self, name: &str, start_type: ServiceStartType) -> Result<()> {
            if matches!(
                start_type,
                ServiceStartType::Unknown | ServiceStartType::Boot | ServiceStartType::System
            ) {
                return Err(Error::Validation(format!(
                    "start type {} cannot be assigned",
                    start_type.label()
                )));
            }
            let manager = self.open_manager()?;
            let service = Self::open_service(&manager, name, SERVICE_CHANGE_CONFIG)?;
            let no_change = u32::MAX;
            unsafe {
                ChangeServiceConfigW(
                    service.0,
                    ENUM_SERVICE_TYPE(no_change),
                    SERVICE_START_TYPE(start_type.code()),
                    SERVICE_ERROR(no_change),
                    None::<&PCWSTR>,
                    None,
                    None,
                    None::<&PCWSTR>,
                    None::<&PCWSTR>,
                    None::<&PCWSTR>,
                    None::<&PCWSTR>,
                )
            }
            .map_err(|error| win_error("ChangeServiceConfigW", error))
        }

        fn stop(&self, name: &str, timeout: Duration) -> Result<()> {
            let manager = self.open_manager()?;
            let service = Self::open_service(
                &manager,
                name,
                SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )?;
            let mut status = SERVICE_STATUS::default();
            unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) }
                .map_err(|error| win_error("ControlService", error))?;
            let deadline = std::time::Instant::now() + timeout;
            loop {
                match Self::read_state(&service) {
                    Ok(ServiceState::Stopped) => return Ok(()),
                    Ok(_) => {}
                    Err(error) if error.is_access_denied() => return Err(error),
                    Err(error) => {
                        // The service disappeared (marked for deletion) - treat as stopped.
                        if error.is_not_found() {
                            return Ok(());
                        }
                        return Err(error);
                    }
                }
                if std::time::Instant::now() >= deadline {
                    return Err(Error::Component(format!(
                        "service \"{name}\" did not stop within the timeout"
                    )));
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }

        fn start(&self, name: &str) -> Result<()> {
            let manager = self.open_manager()?;
            let service = Self::open_service(&manager, name, SERVICE_START)?;
            unsafe { StartServiceW(service.0, None) }
                .map_err(|error| win_error("StartServiceW", error))
        }

        fn delete(&self, name: &str) -> Result<()> {
            let manager = self.open_manager()?;
            let service =
                Self::open_service(&manager, name, SERVICE_DELETE_RIGHT | SERVICE_QUERY_STATUS)?;
            if Self::read_state(&service)? != ServiceState::Stopped {
                return Err(Error::Validation(
                    "the service must be stopped before it can be deleted".to_string(),
                ));
            }
            unsafe { DeleteService(service.0) }.map_err(|error| win_error("DeleteService", error))
        }
    }

    fn collect_entries(
        buffer: &[u8],
        returned: u32,
        manager: &ScHandle,
        services: &mut Vec<ServiceInfo>,
    ) -> Result<()> {
        let stride = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        for index in 0..returned as usize {
            let offset = index * stride;
            if offset + stride > buffer.len() {
                break;
            }
            let entry =
                unsafe { &*(buffer.as_ptr().add(offset) as *const ENUM_SERVICE_STATUS_PROCESSW) };
            let name = unsafe { pstr(entry.lpServiceName) };
            if name.is_empty() {
                continue;
            }
            let display_name = unsafe { pstr(entry.lpDisplayName) };
            let state = ServiceState::from_code(entry.ServiceStatusProcess.dwCurrentState.0);
            let mut info = ServiceInfo {
                name,
                display_name,
                raw_binary_path: None,
                binary_path: None,
                arguments: None,
                state,
                start_type: ServiceStartType::Unknown,
                account: None,
            };
            if let Ok(service) =
                Win32ServiceController::open_service(manager, &info.name, SERVICE_QUERY_CONFIG)
            {
                if let Ok((start_type, account, binary)) =
                    Win32ServiceController::read_config(&service)
                {
                    info.start_type = start_type;
                    info.account = account;
                    info.raw_binary_path = binary.clone();
                    let (path, arguments) = binary
                        .as_deref()
                        .map(super::split_service_command)
                        .unwrap_or((None, None));
                    info.binary_path = path;
                    info.arguments = arguments;
                }
            }
            services.push(info);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_command_splitting() {
        assert_eq!(
            split_service_command(r#""C:\Program Files\App\svc.exe" --root "C:\data dir""#),
            (
                Some(r"C:\Program Files\App\svc.exe".to_string()),
                Some("--root \"C:\\data dir\"".to_string())
            )
        );
        assert_eq!(
            split_service_command(r"C:\Windows\System32\app.exe -k netsvcs -p"),
            (
                Some(r"C:\Windows\System32\app.exe".to_string()),
                Some("-k netsvcs -p".to_string())
            )
        );
        assert_eq!(
            split_service_command(r"\??\C:\Windows\system32\drivers\wd\drv.sys"),
            (
                Some(r"C:\Windows\system32\drivers\wd\drv.sys".to_string()),
                None
            )
        );
        assert_eq!(
            split_service_command("svchost.exe"),
            (Some("svchost.exe".to_string()), None)
        );
        assert_eq!(
            split_service_command("broken\"quote"),
            (Some("broken\"quote".to_string()), None)
        );
        assert_eq!(split_service_command("   "), (None, None));
        assert_eq!(ServiceState::from_code(4), ServiceState::Running);
        assert_eq!(ServiceStartType::from_code(2), ServiceStartType::Auto);
        assert_eq!(ServiceStartType::Auto.code(), 2);
        assert_eq!(ServiceStartType::from_code(99), ServiceStartType::Unknown);
    }
}
