//! Privilege handling: elevation detection and explicit, user-consented relaunch.
//!
//! The application manifest declares `asInvoker`: all read-only work runs with standard
//! user rights. Administrative rights are requested only for operations that need them
//! (HKLM registry writes, Program Files/ProgramData changes, service/task changes), by
//! relaunching the executable through the Windows shell `runas` verb (UAC consent dialog).

use std::sync::Arc;

use crate::utils::error::Result;
use crate::windows::registry::RegRoot;

/// Provides privilege information and elevation.
pub trait Privileges: Send + Sync {
    /// Whether the current process runs with an elevated (administrator) token.
    fn is_elevated(&self) -> Result<bool>;
    /// Relaunch this executable with administrator rights and the given arguments.
    fn relaunch_elevated(&self, arguments: &[String]) -> Result<()>;
    /// Whether writing to the given registry root normally needs elevation.
    fn registry_write_needs_elevation(&self, root: RegRoot) -> bool {
        root == RegRoot::Hklm
    }
}

/// The platform privilege provider.
pub fn system_privileges() -> Arc<dyn Privileges> {
    #[cfg(windows)]
    {
        Arc::new(win32::Win32Privileges)
    }
    #[cfg(not(windows))]
    {
        Arc::new(crate::windows::mock::StaticPrivileges(false))
    }
}

#[cfg(windows)]
pub mod win32 {
    use super::*;
    use crate::utils::error::Error;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOZONECHECKS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct Win32Privileges;

    impl Privileges for Win32Privileges {
        fn is_elevated(&self) -> Result<bool> {
            unsafe {
                let mut token = HANDLE(std::ptr::null_mut());
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(
                    |error| super::super::services::win32::win_error("OpenProcessToken", error),
                )?;
                let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
                let mut returned = 0u32;
                let status = GetTokenInformation(
                    token,
                    TokenElevation,
                    Some(&mut elevation as *mut TOKEN_ELEVATION as *mut core::ffi::c_void),
                    std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                    &mut returned,
                );
                let _ = CloseHandle(token);
                status.map_err(|error| {
                    super::super::services::win32::win_error("GetTokenInformation", error)
                })?;
                Ok(elevation.TokenIsElevated != 0)
            }
        }

        fn relaunch_elevated(&self, arguments: &[String]) -> Result<()> {
            let exe = std::env::current_exe().map_err(|source| {
                Error::Process(format!("cannot locate the executable: {source}"))
            })?;
            let parameters = super::super::processes::win32::join_arguments(
                &arguments
                    .iter()
                    .map(std::ffi::OsString::from)
                    .collect::<Vec<_>>(),
            );
            let verb = wide("runas");
            let program = wide(&exe.to_string_lossy());
            let parameters_wide = wide(&parameters);
            let mut info = SHELLEXECUTEINFOW {
                cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
                fMask: SEE_MASK_NOASYNC | SEE_MASK_NOZONECHECKS,
                lpVerb: PCWSTR::from_raw(verb.as_ptr()),
                lpFile: PCWSTR::from_raw(program.as_ptr()),
                lpParameters: if parameters.is_empty() {
                    PCWSTR::null()
                } else {
                    PCWSTR::from_raw(parameters_wide.as_ptr())
                },
                nShow: SW_SHOWNORMAL.0,
                ..Default::default()
            };
            unsafe { ShellExecuteExW(&mut info) }.map_err(|error| {
                super::super::services::win32::win_error("ShellExecuteExW(runas)", error)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_registry_writes_need_elevation() {
        let privileges = crate::windows::mock::StaticPrivileges(true);
        assert!(privileges.registry_write_needs_elevation(RegRoot::Hklm));
        assert!(!privileges.registry_write_needs_elevation(RegRoot::Hkcu));
    }
}
