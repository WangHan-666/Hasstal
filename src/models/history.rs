//! Operation history models.

use serde::{Deserialize, Serialize};

/// Kind of recorded operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Uninstall,
    Cleanup,
    Restore,
    Purge,
    ComponentChange,
    Scan,
}

impl OperationKind {
    pub const fn label(self) -> &'static str {
        match self {
            OperationKind::Uninstall => "Uninstall",
            OperationKind::Cleanup => "Cleanup",
            OperationKind::Restore => "Restore",
            OperationKind::Purge => "Purge",
            OperationKind::ComponentChange => "Component change",
            OperationKind::Scan => "Scan",
        }
    }
}

/// Outcome of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Success,
    Partial,
    Failed,
    Cancelled,
}

impl OperationStatus {
    pub const fn label(self) -> &'static str {
        match self {
            OperationStatus::Success => "Success",
            OperationStatus::Partial => "Partially completed",
            OperationStatus::Failed => "Failed",
            OperationStatus::Cancelled => "Cancelled",
        }
    }

    pub fn from_db(value: &str) -> OperationStatus {
        match value {
            "success" => OperationStatus::Success,
            "partial" => OperationStatus::Partial,
            "failed" => OperationStatus::Failed,
            _ => OperationStatus::Cancelled,
        }
    }
}

/// Uninstall methods as recorded in history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallMethod {
    Msi,
    Exe,
    Msix,
    None,
}

impl UninstallMethod {
    pub const fn label(self) -> &'static str {
        match self {
            UninstallMethod::Msi => "MSI (msiexec)",
            UninstallMethod::Exe => "Executable uninstaller",
            UninstallMethod::Msix => "MSIX package",
            UninstallMethod::None => "None",
        }
    }

    pub fn from_db(value: &str) -> UninstallMethod {
        match value {
            "msi" => UninstallMethod::Msi,
            "exe" => UninstallMethod::Exe,
            "msix" => UninstallMethod::Msix,
            _ => UninstallMethod::None,
        }
    }
}

/// A recorded uninstall attempt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UninstallRecord {
    pub id: i64,
    pub app_id: String,
    pub app_name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub method: UninstallMethod,
    pub quiet: bool,
    pub elevated: bool,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub duration_ms: Option<u64>,
    pub exit_code: Option<i32>,
    pub status: OperationStatus,
    pub reboot_required: bool,
    pub registry_entry_removed: bool,
    pub install_dir_removed: bool,
    pub verification: String,
    pub error: Option<String>,
    /// Full application snapshot (JSON) kept as a trace for later leftover scans.
    pub app_trace: Option<String>,
    pub detected_leftovers: i64,
    pub removed_items: i64,
    pub quarantined_items: i64,
}

impl UninstallRecord {
    pub fn new(
        app: &crate::models::application::InstalledApp,
        method: UninstallMethod,
        quiet: bool,
        elevated: bool,
    ) -> Self {
        UninstallRecord {
            id: 0,
            app_id: app.id.clone(),
            app_name: app.name.clone(),
            publisher: app.publisher.clone(),
            version: app.version.clone(),
            method,
            quiet,
            elevated,
            started_at: crate::utils::format::now_iso(),
            finished_at: None,
            duration_ms: None,
            exit_code: None,
            status: OperationStatus::Failed,
            reboot_required: false,
            registry_entry_removed: false,
            install_dir_removed: false,
            verification: String::new(),
            error: None,
            app_trace: Some(serde_json::to_string(app).unwrap_or_default()),
            detected_leftovers: 0,
            removed_items: 0,
            quarantined_items: 0,
        }
    }
}

/// A recorded cleanup/restore/purge session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupRecord {
    pub id: String,
    pub kind: OperationKind,
    pub app_name: String,
    pub mode: String,
    pub status: OperationStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub duration_ms: Option<u64>,
    pub total_items: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub bytes_processed: u64,
    pub backups: i64,
    pub error: Option<String>,
}

/// One line of the dashboard activity feed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Activity {
    pub kind: OperationKind,
    pub title: String,
    pub status: OperationStatus,
    pub timestamp: String,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_round_trip_and_map() {
        assert_eq!(
            OperationStatus::from_db("partial"),
            OperationStatus::Partial
        );
        assert_eq!(
            OperationStatus::from_db("anything"),
            OperationStatus::Cancelled
        );
        assert_eq!(UninstallMethod::from_db("msi"), UninstallMethod::Msi);
        assert_eq!(UninstallMethod::from_db("?"), UninstallMethod::None);
        let json = serde_json::to_string(&OperationKind::Purge).unwrap();
        assert_eq!(json, "\"purge\"");
        assert_eq!(OperationKind::Purge.label(), "Purge");
        assert_eq!(OperationStatus::Partial.label(), "Partially completed");
    }

    #[test]
    fn uninstall_record_from_app() {
        let app = crate::models::application::InstalledApp::new(
            "App",
            r"HKCU\Software\App",
            crate::windows::registry::RegRoot::Hkcu,
            crate::windows::registry::RegView::System64,
        );
        let record = UninstallRecord::new(&app, UninstallMethod::Exe, true, false);
        assert_eq!(record.app_name, "App");
        assert!(record.app_trace.is_some());
        assert_eq!(record.status, OperationStatus::Failed);
        let json = serde_json::to_string(&record).unwrap();
        assert_eq!(
            serde_json::from_str::<UninstallRecord>(&json).unwrap(),
            record
        );
    }
}
