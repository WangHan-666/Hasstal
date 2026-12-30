//! The platform providers of a running instance (registry, services, tasks, processes,
//! privileges, known paths, database and the quarantine). On Windows these are the Win32
//! implementations; elsewhere in-memory stand-ins so that the library builds everywhere.

use std::sync::Arc;

use crate::database::Database;
use crate::utils::Result;
use crate::windows::filesystem::KnownPaths;
use crate::windows::mock::StaticPrivileges;
use crate::windows::permissions::Privileges;
use crate::windows::processes::ProcessLauncher;
use crate::windows::registry::Registry;
use crate::windows::scheduled_tasks::TaskController;
use crate::windows::services::ServiceController;

/// Providers of the current machine.
pub struct Platform {
    pub registry: Arc<dyn Registry>,
    pub services: Arc<dyn ServiceController>,
    pub tasks: Arc<dyn TaskController>,
    pub launcher: Arc<dyn ProcessLauncher>,
    pub privileges: Arc<dyn Privileges>,
    pub known: KnownPaths,
    /// Directory for application data (database, logs, quarantine).
    pub data_dir: std::path::PathBuf,
    /// Directory for log files (see `utils::logger`).
    pub log_dir: std::path::PathBuf,
    /// The quarantine root (defaults to `<data>/quarantine`, configurable in settings).
    pub quarantine_dir: std::path::PathBuf,
    pub database: Arc<Database>,
}

impl Platform {
    /// Assemble the platform from the real providers.
    pub fn system(
        data_dir: std::path::PathBuf,
        quarantine_dir: Option<std::path::PathBuf>,
    ) -> Result<Platform> {
        let log_dir = data_dir.join("logs");
        let quarantine_dir = quarantine_dir.unwrap_or_else(|| data_dir.join("quarantine"));
        std::fs::create_dir_all(&log_dir)?;
        std::fs::create_dir_all(&quarantine_dir)?;
        let database = Arc::new(Database::open(data_dir.join("deep-uninstaller.db"))?);
        Ok(Platform {
            registry: crate::windows::registry::system_registry(),
            services: crate::windows::services::system_service_controller(),
            tasks: crate::windows::scheduled_tasks::system_task_controller(),
            launcher: crate::windows::processes::system_launcher(),
            privileges: crate::windows::permissions::system_privileges(),
            known: KnownPaths::discover(),
            data_dir,
            log_dir,
            quarantine_dir,
            database,
        })
    }

    /// Whether the current process is elevated (administrator).
    pub fn is_elevated(&self) -> bool {
        self.privileges.is_elevated().unwrap_or(false)
    }

    /// Relaunch this executable as administrator.
    pub fn relaunch_elevated(&self, arguments: &[String]) -> Result<()> {
        self.privileges.relaunch_elevated(arguments)
    }

    /// Running process image paths on the machine (`None` where unsupported).
    pub fn running_processes(&self) -> Vec<String> {
        crate::windows::running_process_images().unwrap_or_default()
    }

    /// Process paths that run from the application's installation directory.
    pub fn running_for(&self, install_dir: Option<&str>) -> Vec<String> {
        let Some(install_dir) = install_dir else {
            return Vec::new();
        };
        let key = crate::utils::winpath::key(install_dir);
        self.running_processes()
            .into_iter()
            .filter(|path| {
                crate::utils::winpath::is_within(&crate::utils::winpath::key(path), &key)
            })
            .collect()
    }

    /// A platform with in-memory providers for tests and demos.
    pub fn in_memory(dir: std::path::PathBuf) -> Result<Platform> {
        Self::in_memory_with(
            dir,
            Arc::new(crate::windows::mock::MemoryRegistry::new()),
            Arc::new(crate::windows::mock::MemoryServiceController::empty()),
            Arc::new(crate::windows::mock::MemoryTaskController::empty()),
        )
    }

    /// A platform with the given in-memory providers (tests).
    pub fn in_memory_with(
        dir: std::path::PathBuf,
        registry: Arc<dyn Registry>,
        services: Arc<dyn ServiceController>,
        tasks: Arc<dyn TaskController>,
    ) -> Result<Platform> {
        std::fs::create_dir_all(&dir)?;
        let database = Arc::new(Database::open(dir.join("test.db"))?);
        let quarantine_dir = dir.join("quarantine");
        std::fs::create_dir_all(&quarantine_dir)?;
        Ok(Platform {
            registry,
            services,
            tasks,
            launcher: Arc::new(crate::windows::processes::StdProcessLauncher),
            privileges: Arc::new(StaticPrivileges(false)),
            known: KnownPaths::discover(),
            data_dir: dir.clone(),
            log_dir: dir.join("logs"),
            quarantine_dir,
            database,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_assembles_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let platform = Platform::in_memory(dir.path().join("data")).unwrap();
        assert!(platform.data_dir.exists() && platform.quarantine_dir.exists());
        assert!(platform.database.healthy());
        assert!(!platform.is_elevated());
        assert!(platform.running_for(None).is_empty());
        assert!(
            platform
                .running_for(Some(r"C:\Program Files\Zoom"))
                .is_empty()
                || cfg!(windows)
        );
        assert!(
            platform.relaunch_elevated(&[]).is_err(),
            "the static provider cannot relaunch"
        );
        let _ = platform.services.list().unwrap();
        let _ = platform.tasks.list().unwrap();
        assert_eq!(
            platform.log_dir.file_name().unwrap().to_str().unwrap(),
            "logs"
        );
        assert!(platform
            .registry
            .key_exists(
                crate::windows::registry::RegRoot::Hkcu,
                "Software",
                crate::windows::registry::RegView::System64
            )
            .is_ok());
    }
}
