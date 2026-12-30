//! Quarantine, registry backup and restore models.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::models::scan_result::ComponentKind;
use crate::windows::registry::{RegRoot, RegValue, RegView};
use crate::windows::scheduled_tasks::TaskInfo;
use crate::windows::services::ServiceInfo;
use crate::windows::startup::StartupEntry;

/// Kind of a quarantined component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineEntryKind {
    File,
    Directory,
    RegistryKey,
    RegistryValue,
    Service,
    ScheduledTask,
    StartupEntry,
}

impl QuarantineEntryKind {
    pub fn from_component(kind: ComponentKind) -> Self {
        match kind {
            ComponentKind::File => QuarantineEntryKind::File,
            ComponentKind::Directory => QuarantineEntryKind::Directory,
            ComponentKind::RegistryKey => QuarantineEntryKind::RegistryKey,
            ComponentKind::RegistryValue => QuarantineEntryKind::RegistryValue,
            ComponentKind::Service => QuarantineEntryKind::Service,
            ComponentKind::ScheduledTask => QuarantineEntryKind::ScheduledTask,
            ComponentKind::StartupEntry => QuarantineEntryKind::StartupEntry,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            QuarantineEntryKind::File => "File",
            QuarantineEntryKind::Directory => "Folder",
            QuarantineEntryKind::RegistryKey => "Registry key",
            QuarantineEntryKind::RegistryValue => "Registry value",
            QuarantineEntryKind::Service => "Service",
            QuarantineEntryKind::ScheduledTask => "Scheduled task",
            QuarantineEntryKind::StartupEntry => "Startup entry",
        }
    }
}

/// Lifecycle state of a quarantine entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    Quarantined,
    Restored,
    Purged,
    RestoreFailed,
}

impl QuarantineStatus {
    pub const fn label(self) -> &'static str {
        match self {
            QuarantineStatus::Quarantined => "Quarantined",
            QuarantineStatus::Restored => "Restored",
            QuarantineStatus::Purged => "Permanently deleted",
            QuarantineStatus::RestoreFailed => "Restore failed",
        }
    }
}

/// A recursive snapshot of a registry key (values and sub keys with types preserved).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryBackup {
    pub root: RegRoot,
    pub view: RegView,
    pub key_path: String,
    pub values: Vec<RegValue>,
    pub subkeys: Vec<RegistryBackup>,
    pub captured_at: String,
}

impl RegistryBackup {
    pub fn full_path(&self) -> String {
        self.root.full_path(&self.key_path)
    }

    /// Number of values in the whole tree.
    pub fn value_count(&self) -> usize {
        self.values.len()
            + self
                .subkeys
                .iter()
                .map(RegistryBackup::value_count)
                .sum::<usize>()
    }

    pub fn key_count(&self) -> usize {
        1 + self
            .subkeys
            .iter()
            .map(RegistryBackup::key_count)
            .sum::<usize>()
    }
}

/// Backup of a background component (services cannot be quarantined, only recorded).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ComponentBackup {
    Service { info: ServiceInfo },
    Task { info: TaskInfo, xml: String },
    Startup { entry: StartupEntry },
}

impl ComponentBackup {
    pub fn label(&self) -> &'static str {
        match self {
            ComponentBackup::Service { .. } => "Service configuration",
            ComponentBackup::Task { .. } => "Task definition (XML)",
            ComponentBackup::Startup { .. } => "Startup entry",
        }
    }
}

/// One quarantined (or formerly quarantined) component.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub session_id: String,
    pub kind: QuarantineEntryKind,
    /// Original location (path or registry path) as displayed to the user.
    pub original_location: String,
    /// Native path of the original file-system item.
    pub original_native: Option<PathBuf>,
    /// Path of the quarantined copy relative to the quarantine root.
    pub stored_path: Option<PathBuf>,
    pub size: u64,
    pub created_at: String,
    pub status: QuarantineStatus,
    pub restored_at: Option<String>,
    pub registry_backup: Option<RegistryBackup>,
    pub component_backup: Option<ComponentBackup>,
}

impl QuarantineEntry {
    pub fn is_filesystem(&self) -> bool {
        matches!(
            self.kind,
            QuarantineEntryKind::File | QuarantineEntryKind::Directory
        )
    }

    pub fn is_restorable(&self) -> bool {
        matches!(
            (self.kind, self.status),
            (
                QuarantineEntryKind::File
                    | QuarantineEntryKind::Directory
                    | QuarantineEntryKind::RegistryKey
                    | QuarantineEntryKind::RegistryValue,
                QuarantineStatus::Quarantined | QuarantineStatus::RestoreFailed
            )
        ) && self.stored_path.is_some() == self.is_filesystem()
    }
}

/// A cleanup session (one cleanup operation = one session).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineSession {
    pub id: String,
    pub created_at: String,
    pub app_name: String,
    pub entry_count: usize,
    pub restorable_count: usize,
    pub total_size: u64,
    pub status: crate::models::history::OperationStatus,
}

/// The manifest written with every cleanup session (`sessions/<id>/manifest.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineManifest {
    pub format_version: u32,
    pub session_id: String,
    pub created_at: String,
    pub app_name: String,
    pub mode: String,
    pub entries: Vec<QuarantineEntry>,
}

impl QuarantineManifest {
    pub const FORMAT_VERSION: u32 = 1;

    pub fn new(session_id: &str, app_name: &str, mode: &str) -> Self {
        QuarantineManifest {
            format_version: Self::FORMAT_VERSION,
            session_id: session_id.to_string(),
            created_at: crate::utils::format::now_iso(),
            app_name: app_name.to_string(),
            mode: mode.to_string(),
            entries: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.format_version != Self::FORMAT_VERSION {
            return Err(format!(
                "unsupported manifest version {}",
                self.format_version
            ));
        }
        if self.session_id.is_empty() {
            return Err("manifest has no session id".to_string());
        }
        for entry in &self.entries {
            if entry.session_id != self.session_id {
                return Err(format!("entry {} belongs to a different session", entry.id));
            }
            if let Some(stored) = &entry.stored_path {
                let text = stored.to_string_lossy();
                if text.starts_with(['\\', '/']) || text.contains("..") {
                    return Err(format!("entry {} has an unsafe stored path", entry.id));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backup(depth: usize) -> RegistryBackup {
        RegistryBackup {
            root: RegRoot::Hkcu,
            view: RegView::System64,
            key_path: format!("Software\\K{depth}"),
            values: vec![RegValue::new(
                "v",
                crate::windows::registry::RegValueData::Dword(1),
            )],
            subkeys: if depth > 0 {
                vec![backup(depth - 1)]
            } else {
                Default::default()
            },
            captured_at: "t".into(),
        }
    }

    fn entry(id: &str, stored: Option<&str>) -> QuarantineEntry {
        QuarantineEntry {
            id: id.into(),
            session_id: "s".into(),
            kind: QuarantineEntryKind::Directory,
            original_location: "C:\\x".into(),
            original_native: Some(PathBuf::from("C:\\x")),
            stored_path: stored.map(PathBuf::from),
            size: 1,
            created_at: "t".into(),
            status: QuarantineStatus::Quarantined,
            restored_at: None,
            registry_backup: None,
            component_backup: None,
        }
    }

    #[test]
    fn registry_backup_counts() {
        let tree = backup(2);
        assert_eq!(tree.value_count(), 3);
        assert_eq!(tree.key_count(), 3);
        assert_eq!(tree.full_path(), "HKCU\\Software\\K2");
    }

    #[test]
    fn manifest_validation() {
        let mut manifest = QuarantineManifest::new("s", "App", "quarantine");
        manifest.entries = vec![entry("1", Some("s/C/x"))];
        assert!(manifest.validate().is_ok());
        manifest.entries.push(entry("2", Some("../escape")));
        assert!(
            manifest.validate().is_err(),
            "traversal in stored path refused"
        );
        manifest.entries[1] = entry("3", Some("/abs/path"));
        assert!(
            manifest.validate().is_err(),
            "absolute stored paths refused"
        );
        manifest.entries[1] = QuarantineEntry {
            session_id: "other".into(),
            ..entry("4", Some("ok"))
        };
        assert!(manifest.validate().is_err(), "foreign session refused");
        assert!(
            !entry("1", None).is_restorable(),
            "file entries need a stored copy"
        );
        assert!(entry("1", Some("x")).is_restorable());
        assert_eq!(
            QuarantineEntryKind::from_component(ComponentKind::Service),
            QuarantineEntryKind::Service
        );
        assert_eq!(
            ComponentBackup::Service {
                info: ServiceInfo {
                    name: "n".into(),
                    display_name: "d".into(),
                    raw_binary_path: None,
                    binary_path: None,
                    arguments: None,
                    state: crate::windows::services::ServiceState::Stopped,
                    start_type: crate::windows::services::ServiceStartType::Manual,
                    account: None
                }
            }
            .label(),
            "Service configuration"
        );
    }
}
