//! Windows system integration layer.
//!
//! Every external surface (registry, services, scheduled tasks, startup entries,
//! processes, privileges, files, icons) is exposed through small traits or pure helpers.
//! Real Win32 implementations live in `win32` submodules compiled only for Windows;
//! in-memory implementations in [`mock`] make the core testable everywhere.

pub mod appx;
pub mod filesystem;
pub mod icons;
pub mod mock;
pub mod permissions;
pub mod processes;
pub mod registry;
pub mod scheduled_tasks;
pub mod services;
pub mod shortcuts;
pub mod startup;

pub use filesystem::{KnownPaths, SizeLimits};
pub use permissions::{system_privileges, Privileges};
pub use processes::{system_launcher, LaunchSpec, LaunchedProcess, ProcessLauncher};
pub use registry::{
    system_registry, RegAccess, RegKeyInfo, RegRoot, RegValue, RegValueData, RegView, Registry,
    RegistryKey,
};
pub use scheduled_tasks::{system_task_controller, TaskController, TaskInfo};
pub use services::{
    system_service_controller, ServiceController, ServiceInfo, ServiceStartType, ServiceState,
};
pub use startup::StartupEntry;

/// Image paths of running processes (Windows) or an empty list elsewhere.
pub fn running_process_images() -> crate::utils::Result<Vec<String>> {
    #[cfg(windows)]
    {
        processes::running_process_images()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}
