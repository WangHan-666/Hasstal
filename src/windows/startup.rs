//! Startup entries: registry `Run`/`RunOnce` values in every hive/view and the Startup folders.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::utils::winpath;
use crate::windows::filesystem::KnownPaths;
use crate::windows::registry::{RegAccess, RegRoot, RegView, Registry, RUNONCE_PATH, RUN_PATH};

/// Where a startup entry was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSource {
    Run,
    RunOnce,
    StartupFolder,
}

impl StartupSource {
    pub const fn label(self) -> &'static str {
        match self {
            StartupSource::Run => "Run key",
            StartupSource::RunOnce => "RunOnce key",
            StartupSource::StartupFolder => "Startup folder",
        }
    }
}

/// One autostart entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub source: StartupSource,
    pub name: String,
    pub command: Option<String>,
    /// Executable referenced by the command (environment expanded).
    pub exe_path: Option<String>,
    pub arguments: Option<String>,
    /// Registry coordinates for registry-based entries.
    pub registry: Option<crate::models::scan_result::RegistryRef>,
    /// File path for Startup folder entries.
    pub file_path: Option<PathBuf>,
    /// Display location (`HKCU\...\Run` or the folder path).
    pub location: String,
}

impl StartupEntry {
    /// Stable identifier for selection and logging.
    pub fn id(&self) -> String {
        crate::models::application::InstalledApp::stable_id(&format!(
            "startup:{}:{}:{}",
            self.source as u8, self.location, self.name
        ))
    }

    /// Whether the entry's executable lies inside `install_location_key` (a path key).
    pub fn targets_installation(&self, install_location_key: &str) -> bool {
        self.exe_path
            .as_deref()
            .is_some_and(|exe| winpath::is_within(exe, install_location_key))
    }
}

/// All `Run`/`RunOnce` entries across HKCU/HKLM and both registry views.
pub fn collect_registry_startups(registry: &dyn Registry) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    for root in [RegRoot::Hkcu, RegRoot::Hklm] {
        for view in [RegView::System64, RegView::System32] {
            for (source, path) in [
                (StartupSource::Run, RUN_PATH),
                (StartupSource::RunOnce, RUNONCE_PATH),
            ] {
                let Ok(Some(key)) = registry.open_key_optional(root, path, view) else {
                    continue;
                };
                let Ok(values) = key.values() else { continue };
                for value in values {
                    let Some(command) = value.data.as_str().map(str::to_string) else {
                        continue;
                    };
                    let (program, arguments) = crate::core::uninstall::split_command_line(&command);
                    entries.push(StartupEntry {
                        source,
                        name: value.name.clone(),
                        command: Some(command.clone()),
                        exe_path: program,
                        arguments,
                        registry: Some(crate::models::scan_result::RegistryRef {
                            root,
                            view,
                            key_path: path.to_string(),
                            value_name: Some(value.name),
                        }),
                        file_path: None,
                        location: format!("{}\\{}", root.display(), path),
                    });
                }
            }
        }
    }
    entries
}

/// Known Startup folders (per-user and all users) that exist.
pub fn startup_folder_paths(paths: &KnownPaths) -> Vec<PathBuf> {
    let mut folders = Vec::new();
    if let Some(roaming) = &paths.app_data_roaming {
        folders.push(roaming.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Some(program_data) = &paths.program_data {
        folders.push(program_data.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    folders
        .into_iter()
        .filter(|folder| folder.is_dir())
        .collect()
}

/// Entries in the Startup folders (shortcuts are parsed for their target).
pub fn collect_startup_folder_entries(paths: &KnownPaths) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    for folder in startup_folder_paths(paths) {
        let Ok(read) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in read.flatten() {
            let path = entry.path();
            if path.is_dir() {
                continue;
            }
            let name = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| path.to_string_lossy().to_string());
            let (command, exe_path, arguments) = if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
            {
                match crate::windows::shortcuts::read_lnk(&path) {
                    Ok(shortcut) => {
                        let joined = match (&shortcut.target, &shortcut.arguments) {
                            (Some(target), Some(args)) => Some(format!("{target} {args}")),
                            (Some(target), None) => Some(target.clone()),
                            _ => None,
                        };
                        let (program, arguments) = joined
                            .as_deref()
                            .map(crate::core::uninstall::split_command_line)
                            .unwrap_or((None, None));
                        (joined, program.or(shortcut.target.clone()), arguments)
                    }
                    Err(_) => (None, None, None),
                }
            } else {
                let text = path.to_string_lossy().to_string();
                (Some(text.clone()), Some(text), None)
            };
            entries.push(StartupEntry {
                source: StartupSource::StartupFolder,
                name,
                command,
                exe_path,
                arguments,
                registry: None,
                file_path: Some(path.clone()),
                location: folder.to_string_lossy().to_string(),
            });
        }
    }
    entries
}

/// Registry key path of a registry-based startup entry (for backups and removal).
pub fn registry_key_of(entry: &StartupEntry) -> Option<(RegRoot, RegView, String, String)> {
    entry.registry.as_ref().map(|r| {
        (
            r.root,
            r.view,
            r.key_path.clone(),
            r.value_name.clone().unwrap_or_default(),
        )
    })
}

/// Read-only access helper for tests and diagnostics.
pub fn open_run_key(
    registry: &dyn Registry,
    root: RegRoot,
    view: RegView,
) -> crate::utils::Result<Box<dyn crate::windows::registry::RegistryKey>> {
    registry.open_key(root, RUN_PATH, view, RegAccess::Read)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::mock::MemoryRegistry;
    use crate::windows::registry::RegValueData;

    fn temp_home() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn collects_run_entries_in_every_view() {
        let registry = MemoryRegistry::new();
        registry.set(
            RegRoot::Hkcu,
            RegView::System64,
            RUN_PATH,
            "Zoom",
            RegValueData::String(r#""C:\Program Files\Zoom\Zoom.exe" --autostart"#.into()),
        );
        registry.set(
            RegRoot::Hklm,
            RegView::System64,
            RUN_PATH,
            "Plain",
            RegValueData::String(r"C:\Apps\plain.exe -x".into()),
        );
        registry.set(
            RegRoot::Hklm,
            RegView::System32,
            RUNONCE_PATH,
            "Once",
            RegValueData::Dword(1),
        );
        let entries = collect_registry_startups(&registry);
        assert_eq!(entries.len(), 2, "non-string values are ignored");
        let zoom = entries.iter().find(|e| e.name == "Zoom").unwrap();
        assert_eq!(
            zoom.exe_path.as_deref(),
            Some(r"C:\Program Files\Zoom\Zoom.exe")
        );
        assert_eq!(zoom.arguments.as_deref(), Some("--autostart"));
        assert!(zoom.targets_installation(r"c:\program files\zoom"));
        let plain = entries.iter().find(|e| e.name == "Plain").unwrap();
        assert_eq!(plain.exe_path.as_deref(), Some(r"C:\Apps\plain.exe"));
        assert_eq!(
            registry_key_of(plain),
            Some((
                RegRoot::Hklm,
                RegView::System64,
                RUN_PATH.to_string(),
                "Plain".to_string()
            ))
        );
        assert!(!zoom.id().is_empty());
    }

    #[test]
    fn startup_folder_entries_parse_shortcuts_and_files() {
        let home = temp_home();
        let folder = home
            .path()
            .join("roaming")
            .join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("tool.bat"), "echo hi").unwrap();
        let paths = KnownPaths {
            app_data_roaming: Some(home.path().join("roaming")),
            ..KnownPaths::default()
        };
        let entries = collect_startup_folder_entries(&paths);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "tool");
        assert_eq!(entries[0].source, StartupSource::StartupFolder);
        assert!(entries[0].file_path.is_some());
        assert!(startup_folder_paths(&KnownPaths::default()).is_empty());
    }
}
