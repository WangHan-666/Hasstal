//! Cleanup planning and reporting models.
//!
//! A cleanup always goes through three stages: the selected scan items are turned into
//! a [`CleanupPlan`] (one [`CleanupAction`] per item, each evaluated against the safety
//! policy), the plan is previewed (optionally executed as a dry run) and confirmed by
//! the user, and the execution produces a [`CleanupReport`] with per-item outcomes.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::models::scan_result::Confidence;
use crate::windows::registry::{RegRoot, RegView};

/// How a cleanup is executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CleanupMode {
    /// Nothing is changed; only the plan is evaluated.
    #[default]
    DryRun,
    /// Files are moved into quarantine, registry data is backed up before removal.
    Quarantine,
    /// Files and keys are deleted permanently (no restore possible).
    PermanentDelete,
}

impl CleanupMode {
    pub const fn label(self) -> &'static str {
        match self {
            CleanupMode::DryRun => "Dry run",
            CleanupMode::Quarantine => "Quarantine",
            CleanupMode::PermanentDelete => "Permanent delete",
        }
    }

    pub const fn is_dry_run(self) -> bool {
        matches!(self, CleanupMode::DryRun)
    }
}

/// A concrete, validated operation on one component.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CleanupAction {
    /// Move a file or directory into quarantine (or delete it in permanent mode).
    QuarantinePath { path: PathBuf, is_directory: bool },
    /// Delete a registry key with all sub keys and values (after backup).
    DeleteRegistryKey {
        root: RegRoot,
        view: RegView,
        key_path: String,
    },
    /// Delete a single registry value (after backup).
    DeleteRegistryValue {
        root: RegRoot,
        view: RegView,
        key_path: String,
        value_name: String,
    },
    /// Stop (if running) and delete a service.
    DeleteService { name: String },
    /// Delete a scheduled task (after XML backup).
    DeleteScheduledTask { path: String },
    /// Stop a running service without deleting it.
    StopService { name: String },
}

impl CleanupAction {
    pub fn label(&self) -> &'static str {
        match self {
            CleanupAction::QuarantinePath {
                is_directory: true, ..
            } => "Quarantine folder",
            CleanupAction::QuarantinePath { .. } => "Quarantine file",
            CleanupAction::DeleteRegistryKey { .. } => "Back up and delete registry key",
            CleanupAction::DeleteRegistryValue { .. } => "Back up and delete registry value",
            CleanupAction::DeleteService { .. } => "Stop and delete service",
            CleanupAction::DeleteScheduledTask { .. } => "Back up and delete scheduled task",
            CleanupAction::StopService { .. } => "Stop service",
        }
    }

    /// Whether the action modifies the registry.
    pub fn is_registry(&self) -> bool {
        matches!(
            self,
            CleanupAction::DeleteRegistryKey { .. } | CleanupAction::DeleteRegistryValue { .. }
        )
    }
}

/// One planned operation with its safety verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedItem {
    pub action: CleanupAction,
    /// Short label of the component.
    pub label: String,
    /// Display location.
    pub location: String,
    pub size: Option<u64>,
    pub confidence: Confidence,
    /// `false` when the safety policy refused the operation (`reasons` explains why).
    pub allowed: bool,
    pub reasons: Vec<String>,
    /// The operation normally requires administrator rights.
    pub requires_admin: bool,
    /// A restore point (quarantine copy, registry backup, XML export) will be created.
    pub has_backup: bool,
    /// Nothing would be done because the target no longer exists.
    pub missing: bool,
}

/// The evaluated plan for a set of selected scan items.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub mode: CleanupMode,
    pub items: Vec<PlannedItem>,
}

impl CleanupPlan {
    pub fn allowed(&self) -> impl Iterator<Item = &PlannedItem> {
        self.items
            .iter()
            .filter(|item| item.allowed && !item.missing)
    }

    pub fn blocked(&self) -> impl Iterator<Item = &PlannedItem> {
        self.items.iter().filter(|item| !item.allowed)
    }

    pub fn total_bytes(&self) -> u64 {
        self.allowed().filter_map(|item| item.size).sum()
    }

    pub fn requires_admin(&self) -> bool {
        self.allowed().any(|item| item.requires_admin)
    }
}

/// Result of one executed action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ItemOutcome {
    /// Executed (or simulated in dry-run mode); `bytes` is the amount removed from the system.
    Success {
        bytes: u64,
        backup: Option<String>,
        simulated: bool,
    },
    Failed {
        message: String,
    },
    /// The item was left untouched (blocked, missing target, cancelled before execution).
    Skipped {
        reason: String,
    },
}

/// Per-item execution result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupItemResult {
    pub label: String,
    pub location: String,
    pub action: String,
    pub outcome: ItemOutcome,
    pub duration_ms: u64,
}

impl CleanupItemResult {
    pub fn success(&self) -> bool {
        matches!(self.outcome, ItemOutcome::Success { .. })
    }

    pub fn failed(&self) -> bool {
        matches!(self.outcome, ItemOutcome::Failed { .. })
    }

    pub fn simulated(&self) -> bool {
        matches!(
            self.outcome,
            ItemOutcome::Success {
                simulated: true,
                ..
            }
        )
    }
}

/// Result of a cleanup session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupReport {
    pub session_id: String,
    pub app_name: String,
    pub mode: CleanupMode,
    pub started_at: String,
    pub finished_at: String,
    pub cancelled: bool,
    pub results: Vec<CleanupItemResult>,
}

impl CleanupReport {
    pub fn new(session_id: &str, app_name: &str, mode: CleanupMode) -> Self {
        CleanupReport {
            session_id: session_id.to_string(),
            app_name: app_name.to_string(),
            mode,
            started_at: crate::utils::format::now_iso(),
            finished_at: String::new(),
            cancelled: false,
            results: Vec::new(),
        }
    }

    pub fn success_count(&self) -> usize {
        self.results.iter().filter(|r| r.success()).count()
    }

    pub fn failed_count(&self) -> usize {
        self.results.iter().filter(|r| r.failed()).count()
    }

    pub fn skipped_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| matches!(r.outcome, ItemOutcome::Skipped { .. }))
            .count()
    }

    pub fn processed_bytes(&self) -> u64 {
        self.results
            .iter()
            .filter_map(|r| match &r.outcome {
                ItemOutcome::Success {
                    bytes,
                    simulated: false,
                    ..
                } => Some(*bytes),
                _ => None,
            })
            .sum()
    }

    pub fn backup_count(&self) -> usize {
        self.results
            .iter()
            .filter(|r| {
                matches!(
                    &r.outcome,
                    ItemOutcome::Success {
                        backup: Some(_),
                        ..
                    }
                )
            })
            .count()
    }

    pub fn status(&self) -> crate::models::history::OperationStatus {
        if self.cancelled {
            crate::models::history::OperationStatus::Cancelled
        } else if self.success_count() == 0 && self.failed_count() > 0 {
            crate::models::history::OperationStatus::Failed
        } else if self.failed_count() > 0 {
            crate::models::history::OperationStatus::Partial
        } else {
            crate::models::history::OperationStatus::Success
        }
    }
}

/// Convenience: build a quarantine action from a path.
pub fn quarantine_path(path: impl Into<PathBuf>, is_directory: bool) -> CleanupAction {
    CleanupAction::QuarantinePath {
        path: path.into(),
        is_directory,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::scheduled_tasks::TaskInfo;
    use crate::windows::services::ServiceInfo;

    fn result(outcome: ItemOutcome) -> CleanupItemResult {
        CleanupItemResult {
            label: "l".into(),
            location: "C:\\x".into(),
            action: "a".into(),
            outcome,
            duration_ms: 1,
        }
    }

    #[test]
    fn report_counts() {
        let mut report = CleanupReport::new("s", "App", CleanupMode::Quarantine);
        report.results = vec![
            result(ItemOutcome::Success {
                bytes: 100,
                backup: Some("b".into()),
                simulated: false,
            }),
            result(ItemOutcome::Success {
                bytes: 5,
                backup: None,
                simulated: false,
            }),
            result(ItemOutcome::Success {
                bytes: 50,
                backup: None,
                simulated: true,
            }),
            result(ItemOutcome::Failed {
                message: "denied".into(),
            }),
            result(ItemOutcome::Skipped {
                reason: "blocked".into(),
            }),
        ];
        assert_eq!(
            (
                report.success_count(),
                report.failed_count(),
                report.skipped_count()
            ),
            (3, 1, 1)
        );
        assert_eq!(report.processed_bytes(), 105);
        assert_eq!(report.backup_count(), 1);
        assert_eq!(
            report.status(),
            crate::models::history::OperationStatus::Partial
        );
        report.results.remove(3);
        assert_eq!(
            report.status(),
            crate::models::history::OperationStatus::Success
        );
        report.cancelled = true;
        assert_eq!(
            report.status(),
            crate::models::history::OperationStatus::Cancelled
        );
        assert!(
            CleanupMode::DryRun.is_dry_run()
                && CleanupAction::DeleteService { name: "x".into() }.label()
                    == "Stop and delete service"
        );
    }

    #[test]
    fn plan_filters() {
        let plan = CleanupPlan {
            mode: CleanupMode::Quarantine,
            items: vec![
                PlannedItem {
                    action: CleanupAction::DeleteRegistryKey {
                        root: RegRoot::Hklm,
                        view: RegView::System64,
                        key_path: "Software\\A".into(),
                    },
                    label: "A".into(),
                    location: "HKLM\\Software\\A".into(),
                    size: None,
                    confidence: Confidence::High,
                    allowed: true,
                    reasons: vec![],
                    requires_admin: true,
                    has_backup: true,
                    missing: false,
                },
                PlannedItem {
                    action: quarantine_path("C:\\x", false),
                    label: "x".into(),
                    location: "C:\\x".into(),
                    size: Some(10),
                    confidence: Confidence::Low,
                    allowed: false,
                    reasons: vec!["Low confidence".into()],
                    requires_admin: false,
                    has_backup: true,
                    missing: false,
                },
                PlannedItem {
                    action: quarantine_path("C:\\gone", true),
                    label: "g".into(),
                    location: "C:\\gone".into(),
                    size: None,
                    confidence: Confidence::High,
                    allowed: true,
                    reasons: vec![],
                    requires_admin: false,
                    has_backup: true,
                    missing: true,
                },
            ],
        };
        assert_eq!(plan.allowed().count(), 1);
        assert_eq!(plan.blocked().count(), 1);
        assert!(plan.requires_admin());
        assert_eq!(plan.total_bytes(), 0);
    }

    #[test]
    fn services_and_tasks_round_trip_through_json() {
        let service = ServiceInfo {
            name: "svc".into(),
            display_name: "Svc".into(),
            raw_binary_path: Some("x".into()),
            binary_path: Some("x.exe".into()),
            arguments: None,
            state: crate::windows::services::ServiceState::Running,
            start_type: crate::windows::services::ServiceStartType::Auto,
            account: None,
        };
        let task = TaskInfo {
            name: "t".into(),
            path: "\\t".into(),
            enabled: true,
            state: "Ready".into(),
            executable: None,
            arguments: None,
            working_directory: None,
            author: None,
            description: None,
        };
        let json = serde_json::to_string(&(&service, &task)).unwrap();
        let decoded: (ServiceInfo, TaskInfo) = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, (service, task));
    }
}
