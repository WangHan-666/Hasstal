//! Cleanup engine: turns selected scan items into a validated plan and executes it.
//!
//! Rules that are enforced here, independent of the UI:
//!
//! * every item is validated twice: when the plan is built and again right before it is
//!   executed (the state of the system may have changed since the scan);
//! * Low-confidence items are never processed; Medium-confidence items only when the
//!   caller confirms that the user reviewed them explicitly; ambiguous items never;
//! * permanent deletion additionally requires High confidence and excludes locations that
//!   may hold personal data;
//! * registry modifications always create a backup first (JSON + `.reg`);
//! * services and tasks are recorded (configuration/XML) before removal;
//! * dry-run mode computes the exact plan without touching anything;
//! * cancellation is honoured between items; an item in progress is completed.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::core::quarantine::Quarantine;
use crate::core::registry_cleaner;
use crate::core::safety::{SafetyCheck, SafetyPolicy};
use crate::models::cleanup_item::{
    quarantine_path, CleanupAction, CleanupItemResult, CleanupMode, CleanupPlan, CleanupReport,
    ItemOutcome, PlannedItem,
};
use crate::models::quarantine::{ComponentBackup, QuarantineEntryKind, QuarantineManifest};
use crate::models::scan_result::{ComponentKind, Confidence, ScanItem};
use crate::windows::filesystem;
use crate::windows::registry::{RegRoot, RegView, Registry};
use crate::windows::scheduled_tasks::TaskController;
use crate::windows::services::ServiceController;

/// A validated plan together with the scan items it was built from (aligned by index).
#[derive(Debug, Clone)]
pub struct PreparedCleanup {
    pub plan: CleanupPlan,
    pub items: Vec<ScanItem>,
}

/// The cleanup engine.
pub struct CleanupEngine<'a> {
    pub registry: &'a dyn Registry,
    pub services: &'a dyn ServiceController,
    pub tasks: &'a dyn TaskController,
    pub quarantine: &'a Quarantine,
    pub policy: SafetyPolicy,
    pub elevated: bool,
}

impl<'a> CleanupEngine<'a> {
    pub fn new(
        registry: &'a dyn Registry,
        services: &'a dyn ServiceController,
        tasks: &'a dyn TaskController,
        quarantine: &'a Quarantine,
        policy: SafetyPolicy,
        elevated: bool,
    ) -> Self {
        CleanupEngine {
            registry,
            services,
            tasks,
            quarantine,
            policy,
            elevated,
        }
    }

    /// Build the plan for the selected items. `accept_medium` must only be `true` when the
    /// user has explicitly reviewed the Medium-confidence items in the selection.
    pub fn plan(
        &self,
        items: &[ScanItem],
        mode: CleanupMode,
        accept_medium: bool,
    ) -> PreparedCleanup {
        let mut policy = self.policy.clone();
        policy.accept_medium = accept_medium && policy.medium_allowed;
        let planned: Vec<PlannedItem> = items
            .iter()
            .map(|item| self.plan_item(item, mode, &policy))
            .collect();
        PreparedCleanup {
            plan: CleanupPlan {
                mode,
                items: planned,
            },
            items: items.to_vec(),
        }
    }

    fn plan_item(&self, item: &ScanItem, mode: CleanupMode, policy: &SafetyPolicy) -> PlannedItem {
        let (action, mut check) = match item.kind {
            ComponentKind::File | ComponentKind::Directory => {
                let native = self.native_path(item);
                let check = match &native {
                    Some(path) => policy.inspect_filesystem(item, path),
                    None => SafetyCheck::blocked("The item has no file-system path"),
                };
                (
                    quarantine_path(
                        native.unwrap_or_default(),
                        item.kind == ComponentKind::Directory,
                    ),
                    check,
                )
            }
            ComponentKind::RegistryKey => match &item.registry {
                Some(reference) => (
                    CleanupAction::DeleteRegistryKey {
                        root: reference.root,
                        view: reference.view,
                        key_path: reference.key_path.clone(),
                    },
                    policy.check_registry_key(
                        reference.root,
                        reference.view,
                        &reference.key_path,
                        item,
                    ),
                ),
                None => (
                    CleanupAction::DeleteRegistryKey {
                        root: RegRoot::Hkcu,
                        view: RegView::System64,
                        key_path: String::new(),
                    },
                    SafetyCheck::blocked("The item has no registry coordinates"),
                ),
            },
            ComponentKind::RegistryValue => match &item.registry {
                Some(reference) => {
                    let name = reference.value_name.clone().unwrap_or_default();
                    (
                        CleanupAction::DeleteRegistryValue {
                            root: reference.root,
                            view: reference.view,
                            key_path: reference.key_path.clone(),
                            value_name: name.clone(),
                        },
                        policy.check_registry_value(
                            reference.root,
                            reference.view,
                            &reference.key_path,
                            &name,
                            item,
                        ),
                    )
                }
                None => (
                    CleanupAction::DeleteRegistryValue {
                        root: RegRoot::Hkcu,
                        view: RegView::System64,
                        key_path: String::new(),
                        value_name: String::new(),
                    },
                    SafetyCheck::blocked("The item has no registry coordinates"),
                ),
            },
            ComponentKind::Service => {
                let name = item
                    .details
                    .service
                    .as_ref()
                    .map(|s| s.name.clone())
                    .unwrap_or_default();
                (
                    CleanupAction::DeleteService { name },
                    policy.check_component(item),
                )
            }
            ComponentKind::ScheduledTask => {
                let path = item
                    .details
                    .task
                    .as_ref()
                    .map(|t| t.path.clone())
                    .unwrap_or_default();
                (
                    CleanupAction::DeleteScheduledTask { path },
                    policy.check_component(item),
                )
            }
            ComponentKind::StartupEntry => match (&item.registry, &item.details.startup_command) {
                (Some(reference), _) => {
                    let name = reference
                        .value_name
                        .clone()
                        .unwrap_or_else(|| item.name.clone());
                    (
                        CleanupAction::DeleteRegistryValue {
                            root: reference.root,
                            view: reference.view,
                            key_path: reference.key_path.clone(),
                            value_name: name.clone(),
                        },
                        policy.check_registry_value(
                            reference.root,
                            reference.view,
                            &reference.key_path,
                            &name,
                            item,
                        ),
                    )
                }
                (None, Some(_)) => match self.native_path(item) {
                    Some(path) => (
                        quarantine_path(path.clone(), false),
                        policy.inspect_filesystem(item, &path),
                    ),
                    None => (
                        quarantine_path(PathBuf::new(), false),
                        SafetyCheck::blocked("The startup entry has no file path"),
                    ),
                },
                (None, None) => (
                    CleanupAction::StopService {
                        name: String::new(),
                    },
                    SafetyCheck::blocked("The startup entry has no removable target"),
                ),
            },
        };
        let missing = self.is_missing(item, &action);
        if missing && check.allowed {
            check
                .reasons
                .push("The target no longer exists".to_string());
            check.allowed = false;
        }
        if mode == CleanupMode::PermanentDelete
            && check.allowed
            && (item.confidence != Confidence::High || item.may_contain_user_data)
        {
            check = check.with_reason("Permanent deletion requires high confidence and excludes locations that may hold personal data".to_string());
        }
        if let (CleanupAction::QuarantinePath { path, .. }, true) = (&action, check.contains_links)
        {
            if !same_volume(path, self.quarantine.root()) {
                check = check.with_reason(
                    "The tree contains links and the quarantine is on another volume".to_string(),
                );
            }
        }
        let has_backup = !matches!(mode, CleanupMode::PermanentDelete) || action.is_registry();
        PlannedItem {
            label: item.name.clone(),
            location: item.location.clone(),
            size: item.size,
            confidence: item.confidence,
            allowed: check.allowed,
            reasons: check.reasons,
            requires_admin: check.requires_admin,
            has_backup,
            missing,
            action,
        }
    }

    fn native_path(&self, item: &ScanItem) -> Option<PathBuf> {
        if let Some(path) = &item.native_path {
            return Some(path.clone());
        }
        if item.kind.is_filesystem() {
            return Some(crate::core::scanner::native_path(&item.location));
        }
        None
    }

    /// Whether the target of the action has disappeared since the scan.
    fn is_missing(&self, _item: &ScanItem, action: &CleanupAction) -> bool {
        match action {
            CleanupAction::QuarantinePath { path, .. } => !path.symlink_metadata().is_ok(),
            CleanupAction::DeleteRegistryKey {
                root,
                view,
                key_path,
                ..
            } => !self
                .registry
                .key_exists(*root, key_path, *view)
                .unwrap_or(true),
            CleanupAction::DeleteRegistryValue {
                root,
                view,
                key_path,
                value_name,
                ..
            } => match self.registry.open_key_optional(*root, key_path, *view) {
                Ok(Some(key)) => key.value(value_name).ok().flatten().is_none(),
                _ => true,
            },
            CleanupAction::DeleteService { name } | CleanupAction::StopService { name } => self
                .services
                .list()
                .map(|list| !list.iter().any(|s| s.name.eq_ignore_ascii_case(name)))
                .unwrap_or(true),
            CleanupAction::DeleteScheduledTask { path } => self
                .tasks
                .list()
                .map(|list| !list.iter().any(|t| t.path == *path))
                .unwrap_or(true),
        }
    }

    /// Execute a prepared plan. Returns the report and the quarantine manifest (when
    /// anything was stored). `on_progress` is called with `(index, total, label)` before
    /// each item and with the result afterwards.
    pub fn execute(
        &self,
        prepared: &PreparedCleanup,
        app_name: &str,
        accept_medium: bool,
        cancel: &AtomicBool,
        on_progress: &mut dyn FnMut(Progress<'_>),
    ) -> (CleanupReport, Option<QuarantineManifest>) {
        let mode = prepared.plan.mode;
        let session_id = uuid::Uuid::new_v4().to_string();
        let mut report = CleanupReport::new(&session_id, app_name, mode);
        let mut policy = self.policy.clone();
        policy.accept_medium = accept_medium && policy.medium_allowed;
        let mut manifest: Option<QuarantineManifest> = None;
        let total = prepared.plan.items.len();
        for (index, (planned, item)) in prepared.plan.items.iter().zip(&prepared.items).enumerate()
        {
            if cancel.load(Ordering::Relaxed) {
                report.cancelled = true;
                report.results.push(CleanupItemResult {
                    label: planned.label.clone(),
                    location: planned.location.clone(),
                    action: planned.action.label().to_string(),
                    outcome: ItemOutcome::Skipped {
                        reason: "cancelled".to_string(),
                    },
                    duration_ms: 0,
                });
                continue;
            }
            on_progress(Progress::Started {
                index,
                total,
                label: &planned.label,
            });
            let started = Instant::now();
            let outcome = if !planned.allowed || planned.missing {
                ItemOutcome::Skipped {
                    reason: if planned.missing {
                        "the target no longer exists".to_string()
                    } else {
                        planned.reasons.join("; ")
                    },
                }
            } else {
                let fresh = self.plan_item(item, mode, &policy);
                if !fresh.allowed || fresh.missing {
                    ItemOutcome::Skipped {
                        reason: format!(
                            "re-validated: {}",
                            if fresh.missing {
                                "the target no longer exists".to_string()
                            } else {
                                fresh.reasons.join("; ")
                            }
                        ),
                    }
                } else {
                    match mode {
                        CleanupMode::DryRun => ItemOutcome::Success {
                            bytes: item.size.unwrap_or(0),
                            backup: None,
                            simulated: true,
                        },
                        _ => match self.execute_item(
                            item,
                            &fresh.action,
                            mode,
                            &session_id,
                            app_name,
                            &mut manifest,
                        ) {
                            Ok(outcome) => outcome,
                            Err(error) => ItemOutcome::Failed {
                                message: crate::utils::validator::redact(&error.to_string()),
                            },
                        },
                    }
                }
            };
            let outcome = match outcome {
                ItemOutcome::Success {
                    bytes: 0,
                    backup,
                    simulated,
                } => ItemOutcome::Success {
                    bytes: item.size.unwrap_or(0),
                    backup,
                    simulated,
                },
                other => other,
            };
            let result = CleanupItemResult {
                label: planned.label.clone(),
                location: planned.location.clone(),
                action: planned.action.label().to_string(),
                outcome,
                duration_ms: started.elapsed().as_millis() as u64,
            };
            report.results.push(result);
            on_progress(Progress::Finished {
                index,
                total,
                result: report.results.last().expect("just pushed"),
            });
        }
        report.finished_at = crate::utils::format::now_iso();
        (report, manifest)
    }

    fn execute_item(
        &self,
        item: &ScanItem,
        action: &CleanupAction,
        mode: CleanupMode,
        session_id: &str,
        app_name: &str,
        manifest: &mut Option<QuarantineManifest>,
    ) -> crate::utils::Result<ItemOutcome> {
        match action {
            CleanupAction::QuarantinePath { path, .. } => {
                let kind = filesystem::entry_kind(path)
                    .map_err(|e| crate::utils::Error::io(path.to_string_lossy(), e))?;
                let size = match kind {
                    filesystem::EntryKind::Directory => {
                        filesystem::measure(
                            path,
                            &filesystem::SizeLimits {
                                max_files: 50_000,
                                deadline: None,
                            },
                        )
                        .0
                    }
                    _ => std::fs::symlink_metadata(path)
                        .map(|m| m.len())
                        .unwrap_or(0),
                };
                if mode == CleanupMode::Quarantine {
                    let manifest =
                        ensure_manifest(self.quarantine, manifest, session_id, app_name, mode)?;
                    let entry =
                        self.quarantine
                            .quarantine_file(manifest, path, &item.location, size)?;
                    Ok(ItemOutcome::Success {
                        bytes: size,
                        backup: Some(
                            entry
                                .stored_path
                                .map(|p| p.to_string_lossy().to_string())
                                .unwrap_or_default(),
                        ),
                        simulated: false,
                    })
                } else {
                    filesystem::delete_tree_no_follow(path)
                        .map_err(|e| crate::utils::Error::io(path.to_string_lossy(), e))?;
                    Ok(ItemOutcome::Success {
                        bytes: size,
                        backup: None,
                        simulated: false,
                    })
                }
            }
            CleanupAction::DeleteRegistryKey {
                root,
                view,
                key_path,
            } => {
                let backup = registry_cleaner::backup_key(self.registry, *root, *view, key_path)?;
                let manifest =
                    ensure_manifest(self.quarantine, manifest, session_id, app_name, mode)?;
                self.quarantine.quarantine_registry(
                    manifest,
                    &backup,
                    QuarantineEntryKind::RegistryKey,
                )?;
                self.registry.delete_key(*root, key_path, *view)?;
                Ok(ItemOutcome::Success {
                    bytes: 0,
                    backup: Some(backup.full_path()),
                    simulated: false,
                })
            }
            CleanupAction::DeleteRegistryValue {
                root,
                view,
                key_path,
                value_name,
            } => {
                let backup = registry_cleaner::backup_value(
                    self.registry,
                    *root,
                    *view,
                    key_path,
                    value_name,
                )?;
                let manifest =
                    ensure_manifest(self.quarantine, manifest, session_id, app_name, mode)?;
                self.quarantine.quarantine_registry(
                    manifest,
                    &backup,
                    QuarantineEntryKind::RegistryValue,
                )?;
                self.registry
                    .open_key(
                        *root,
                        key_path,
                        *view,
                        crate::windows::registry::RegAccess::Write,
                    )?
                    .delete_value(value_name)?;
                Ok(ItemOutcome::Success {
                    bytes: 0,
                    backup: Some(registry_display(&backup.full_path(), value_name)),
                    simulated: false,
                })
            }
            CleanupAction::DeleteService { name } => {
                let info = item.details.service.clone().ok_or_else(|| {
                    crate::utils::Error::Validation("service details missing".into())
                })?;
                let manifest =
                    ensure_manifest(self.quarantine, manifest, session_id, app_name, mode)?;
                self.quarantine.record_component(
                    manifest,
                    QuarantineEntryKind::Service,
                    &item.location,
                    ComponentBackup::Service { info: info.clone() },
                )?;
                if info.state != crate::windows::services::ServiceState::Stopped
                    && self.services.stop(name, STOP_TIMEOUT).is_err()
                {
                    // Deletion below fails for running services; the error is reported honestly.
                }
                self.services.delete(name)?;
                Ok(ItemOutcome::Success {
                    bytes: 0,
                    backup: Some("service configuration recorded".to_string()),
                    simulated: false,
                })
            }
            CleanupAction::DeleteScheduledTask { path } => {
                let info = item.details.task.clone().ok_or_else(|| {
                    crate::utils::Error::Validation("task details missing".into())
                })?;
                let xml = self.tasks.export_xml(path).unwrap_or_default();
                let manifest =
                    ensure_manifest(self.quarantine, manifest, session_id, app_name, mode)?;
                self.quarantine.record_component(
                    manifest,
                    QuarantineEntryKind::ScheduledTask,
                    &item.location,
                    ComponentBackup::Task { info, xml },
                )?;
                self.tasks.delete(path)?;
                Ok(ItemOutcome::Success {
                    bytes: 0,
                    backup: Some("task XML recorded".to_string()),
                    simulated: false,
                })
            }
            CleanupAction::StopService { name } => {
                self.services.stop(name, STOP_TIMEOUT)?;
                Ok(ItemOutcome::Success {
                    bytes: 0,
                    backup: None,
                    simulated: false,
                })
            }
        }
    }
}

/// Create the session manifest lazily on first use.
fn ensure_manifest<'a>(
    quarantine: &Quarantine,
    manifest: &'a mut Option<QuarantineManifest>,
    session_id: &str,
    app_name: &str,
    mode: CleanupMode,
) -> crate::utils::Result<&'a mut QuarantineManifest> {
    if manifest.is_none() {
        *manifest = Some(quarantine.create_manifest(session_id, app_name, mode_label(mode))?);
    }
    Ok(manifest.as_mut().expect("manifest was just created"))
}

/// `HKCU\\Software\\Zoom\\ValueName` style display for registry value backups.
fn registry_display(key: &str, value_name: &str) -> String {
    [key, value_name].join("\\")
}

/// Time to wait for a service to stop before its deletion is attempted anyway.
const STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Progress events during execution.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Progress<'a> {
    Started {
        index: usize,
        total: usize,
        label: &'a str,
    },
    Finished {
        index: usize,
        total: usize,
        result: &'a CleanupItemResult,
    },
}

fn mode_label(mode: CleanupMode) -> &'static str {
    match mode {
        CleanupMode::DryRun => "dry-run",
        CleanupMode::Quarantine => "quarantine",
        CleanupMode::PermanentDelete => "permanent delete (registry backups only)",
    }
}

/// Whether two paths live on the same volume (drive or UNC share).
fn same_volume(a: &Path, b: &Path) -> bool {
    fn root(path: &Path) -> Option<String> {
        match path.components().next()? {
            std::path::Component::Prefix(prefix) => {
                Some(prefix.as_os_str().to_string_lossy().to_lowercase())
            }
            std::path::Component::RootDir => Some("/".to_string()),
            _ => None,
        }
    }
    match (root(a), root(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::safety::SafetyCheck;
    use crate::models::scan_result::{Evidence, RegistryRef, Signal};
    use crate::models::settings::CleanupSettings;
    use crate::utils::winpath;
    use crate::windows::filesystem::KnownPaths;
    use crate::windows::mock::{MemoryRegistry, MemoryServiceController, MemoryTaskController};
    use crate::windows::registry::RegValueData as V;
    use crate::windows::scheduled_tasks::TaskInfo;
    use crate::windows::services::{ServiceInfo, ServiceStartType, ServiceState};

    /// Policy on the canonical Windows layout (display paths are `C:\...`); real files
    /// live in a temporary directory (native paths).
    fn setup() -> (
        tempfile::TempDir,
        MemoryRegistry,
        MemoryServiceController,
        MemoryTaskController,
        Quarantine,
        KnownPaths,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let quarantine = Quarantine::new(dir.path().join("Quarantine"));
        (
            dir,
            MemoryRegistry::new(),
            MemoryServiceController::empty(),
            MemoryTaskController::empty(),
            quarantine,
            KnownPaths::windows_layout(),
        )
    }

    fn policy(known: &KnownPaths, elevated: bool) -> SafetyPolicy {
        SafetyPolicy::new(known, elevated, &CleanupSettings::default())
    }

    fn dir_item(native: &Path, display: &str, confidence: Confidence) -> ScanItem {
        let mut item = ScanItem::new(
            ComponentKind::Directory,
            winpath::file_name(display),
            display,
        );
        item.native_path = Some(native.to_path_buf());
        item.confidence = confidence;
        item.evidence = vec![Evidence {
            signal: Signal::NameExact,
            detail: "test".into(),
        }];
        item.size = Some(6);
        item
    }

    #[test]
    fn dry_run_plans_without_changes() {
        let (dir, registry, services, tasks, quarantine, known) = setup();
        let zoom = dir.path().join("Roaming/Zoom");
        std::fs::create_dir_all(&zoom).unwrap();
        let item = dir_item(
            &zoom,
            r"C:\Users\user\AppData\Roaming\Zoom",
            Confidence::High,
        );
        let engine = CleanupEngine::new(
            &registry,
            &services,
            &tasks,
            &quarantine,
            policy(&known, false),
            false,
        );
        let prepared = engine.plan(&[item], CleanupMode::DryRun, false);
        assert!(
            prepared.plan.items[0].allowed && prepared.plan.items[0].has_backup,
            "{:?}",
            prepared.plan.items[0]
        );
        assert!(
            !prepared.plan.items[0].requires_admin,
            "per-user locations need no elevation"
        );
        let (report, manifest) = engine.execute(
            &prepared,
            "Zoom",
            false,
            &AtomicBool::new(false),
            &mut |_| {},
        );
        assert!(
            report.success_count() == 1 && report.results[0].simulated(),
            "{:?}",
            report.results
        );
        assert!(manifest.is_none(), "dry run creates no quarantine session");
        assert!(zoom.is_dir(), "nothing is moved in a dry run");
        assert_eq!(
            report.status(),
            crate::models::history::OperationStatus::Success
        );
        assert_eq!(
            report.processed_bytes(),
            0,
            "simulated bytes do not count as processed"
        );
    }

    #[test]
    fn quarantine_mode_moves_backs_up_and_reports() {
        let (dir, registry, services, tasks, quarantine, known) = setup();
        let zoom = dir.path().join("Roaming/Zoom");
        std::fs::create_dir_all(zoom.join("data")).unwrap();
        std::fs::write(zoom.join("data/settings.ini"), "x".repeat(10)).unwrap();
        let mut item = dir_item(
            &zoom,
            r"C:\Users\user\AppData\Roaming\Zoom",
            Confidence::High,
        );
        item.size = Some(10);
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
            vec![("version", V::String("5".into()))],
        );
        let mut reg = ScanItem::new(ComponentKind::RegistryKey, "Zoom", r"HKCU\SOFTWARE\Zoom");
        reg.registry = Some(RegistryRef::new(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
        ));
        reg.confidence = Confidence::High;
        let engine = CleanupEngine::new(
            &registry,
            &services,
            &tasks,
            &quarantine,
            policy(&known, true),
            true,
        );
        let prepared = engine.plan(&[item, reg], CleanupMode::Quarantine, false);
        assert!(
            prepared.plan.items.iter().all(|i| i.allowed),
            "{:?}",
            prepared.plan.items
        );
        assert!(prepared.plan.items.iter().all(|i| i.has_backup));
        let mut progress = Vec::new();
        let (report, manifest) = engine.execute(
            &prepared,
            "Zoom",
            false,
            &AtomicBool::new(false),
            &mut |event| match event {
                Progress::Started { index, .. } => progress.push(format!("start {index}")),
                Progress::Finished { index, result, .. } => {
                    progress.push(format!("done {index} {}", result.success()))
                }
            },
        );
        assert_eq!(report.success_count(), 2, "{:?}", report.results);
        assert_eq!(report.backup_count(), 2);
        assert_eq!(
            report.status(),
            crate::models::history::OperationStatus::Success
        );
        assert!(!zoom.exists(), "the folder was moved to quarantine");
        assert_eq!(quarantine.list_sessions()[0].entry_count, 2);
        let manifest = manifest.unwrap();
        assert_eq!(manifest.mode, "quarantine");
        assert_eq!(
            progress,
            vec!["start 0", "done 0 true", "start 1", "done 1 true"]
        );
        assert_eq!(report.processed_bytes(), 10);
        let entry = &manifest.entries[0];
        let stored = quarantine.stored_path(entry).unwrap();
        assert_eq!(
            std::fs::read_to_string(stored.join("data/settings.ini")).unwrap(),
            "x".repeat(10)
        );
        assert_eq!(
            entry.original_location,
            r"C:\Users\user\AppData\Roaming\Zoom"
        );
        assert!(
            !registry.contains(RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom"),
            "the key was deleted after backup"
        );
        quarantine
            .restore_entry(&registry, &manifest.entries[1].id)
            .unwrap();
        assert_eq!(
            registry.get(
                RegRoot::Hkcu,
                RegView::System64,
                r"SOFTWARE\Zoom",
                "version"
            ),
            Some(V::String("5".into()))
        );
    }

    #[test]
    fn safety_blocks_apply_at_planning_and_execution() {
        let (dir, registry, services, tasks, quarantine, known) = setup();
        let windows = dir.path().join("WindowsTemp/Leftover");
        std::fs::create_dir_all(&windows).unwrap();
        let protected = dir_item(&windows, r"C:\Windows\Temp\Leftover", Confidence::High);
        let medium_path = dir.path().join("Roaming/Zoomish");
        std::fs::create_dir_all(&medium_path).unwrap();
        let medium = dir_item(
            &medium_path,
            r"C:\Users\user\AppData\Roaming\Zoomish",
            Confidence::Medium,
        );
        let ambiguous_path = dir.path().join("Roaming/Ambi");
        std::fs::create_dir_all(&ambiguous_path).unwrap();
        let mut ambiguous = dir_item(
            &ambiguous_path,
            r"C:\Users\user\AppData\Roaming\Ambi",
            Confidence::High,
        );
        ambiguous.ambiguous = true;
        let outside = dir.path().join("Elsewhere/App");
        std::fs::create_dir_all(&outside).unwrap();
        let outside_item = dir_item(&outside, r"D:\Apps\App", Confidence::Medium);
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Zoom",
            vec![("version", V::String("5".into()))],
        );
        let mut hklm = ScanItem::new(ComponentKind::RegistryKey, "Zoom", r"HKLM\SOFTWARE\Zoom");
        hklm.registry = Some(RegistryRef::new(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Zoom",
        ));
        hklm.confidence = Confidence::High;
        let mut run_key = ScanItem::new(
            ComponentKind::RegistryKey,
            "Run",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        );
        run_key.registry = Some(RegistryRef::new(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ));
        run_key.confidence = Confidence::High;
        let engine = CleanupEngine::new(
            &registry,
            &services,
            &tasks,
            &quarantine,
            policy(&known, false),
            false,
        );
        let items = &[
            protected,
            medium.clone(),
            ambiguous,
            hklm.clone(),
            outside_item,
            run_key,
        ];
        let prepared = engine.plan(items, CleanupMode::Quarantine, false);
        let plan = &prepared.plan.items;
        assert!(
            !plan[0].allowed && plan[0].reasons[0].contains("Windows"),
            "{:?}",
            plan[0]
        );
        assert!(
            !plan[1].allowed && plan[1].reasons.iter().any(|r| r.contains("Medium")),
            "medium needs explicit review"
        );
        assert!(
            !plan[2].allowed
                && plan[2]
                    .reasons
                    .iter()
                    .any(|r| r.contains("Another installed")),
            "{:?}",
            plan[2]
        );
        assert!(
            plan[3].allowed && plan[3].requires_admin,
            "HKLM needs elevation: {:#?}",
            plan[3]
        );
        assert!(
            !plan[4].allowed
                && plan[4]
                    .reasons
                    .iter()
                    .any(|r| r.contains("Outside standard")),
            "{:?}",
            plan[4]
        );
        assert!(
            !plan[5].allowed && plan[5].reasons.iter().any(|r| r.contains("protected")),
            "system keys are refused: {:?}",
            plan[5]
        );
        assert_eq!(prepared.plan.blocked().count(), 5);
        let reviewed = engine.plan(std::slice::from_ref(&medium), CleanupMode::Quarantine, true);
        assert!(reviewed.plan.items[0].allowed, "{:?}", reviewed.plan.items);
        let permanent = engine.plan(
            &[medium.clone(), hklm.clone()],
            CleanupMode::PermanentDelete,
            true,
        );
        assert!(
            !permanent.plan.items[0].allowed
                && permanent.plan.items[0]
                    .reasons
                    .iter()
                    .any(|r| r.contains("Permanent")),
            "permanent deletion needs high confidence: {:?}",
            permanent.plan.items[0]
        );
        assert!(
            permanent.plan.items[1].allowed && permanent.plan.items[1].has_backup,
            "registry changes are always backed up"
        );
        assert_eq!(
            engine
                .plan(std::slice::from_ref(&medium), CleanupMode::Quarantine, true)
                .plan
                .total_bytes(),
            6
        );
        assert_eq!(SafetyCheck::blocked("x").summary(), "x");
        let mut user_data = dir_item(
            &medium_path,
            r"C:\Users\user\AppData\Roaming\Zoomish",
            Confidence::High,
        );
        user_data.may_contain_user_data = true;
        assert!(
            engine
                .plan(&[user_data.clone()], CleanupMode::PermanentDelete, false)
                .plan
                .items[0]
                .reasons
                .iter()
                .any(|r| r.contains("personal")),
            "user data is never deleted permanently"
        );
        assert!(
            engine
                .plan(&[user_data], CleanupMode::Quarantine, false)
                .plan
                .items[0]
                .allowed,
            "but can be quarantined"
        );
        let (report, _) = engine.execute(
            &prepared,
            "Zoom",
            false,
            &AtomicBool::new(false),
            &mut |_| {},
        );
        assert_eq!(report.skipped_count(), 5);
        assert_eq!(
            report.success_count(),
            1,
            "only the allowed HKLM key is processed: {:?}",
            report.results
        );
        assert!(!registry.contains(RegRoot::Hklm, RegView::System64, r"SOFTWARE\Zoom"));
    }

    #[test]
    fn missing_items_are_skipped_and_cancellation_is_honoured() {
        let (dir, registry, services, tasks, quarantine, known) = setup();
        let gone = dir.path().join("Roaming/Gone");
        let missing = dir_item(
            &gone,
            r"C:\Users\user\AppData\Roaming\Gone",
            Confidence::High,
        );
        let mut reg = ScanItem::new(
            ComponentKind::RegistryValue,
            "Zoom",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Zoom",
        );
        reg.registry = Some(RegistryRef::new(
            RegRoot::Hkcu,
            RegView::System64,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ));
        reg.registry.as_mut().unwrap().value_name = Some("Zoom".into());
        reg.confidence = Confidence::High;
        let engine = CleanupEngine::new(
            &registry,
            &services,
            &tasks,
            &quarantine,
            policy(&known, false),
            false,
        );
        let prepared = engine.plan(
            &[missing.clone(), reg.clone()],
            CleanupMode::Quarantine,
            false,
        );
        assert!(
            !prepared.plan.items[0].allowed && prepared.plan.items[0].missing,
            "{:?}",
            prepared.plan.items[0]
        );
        assert!(
            !prepared.plan.items[1].allowed && prepared.plan.items[1].missing,
            "value does not exist"
        );
        let (report, _) = engine.execute(
            &prepared,
            "Zoom",
            false,
            &AtomicBool::new(false),
            &mut |_| {},
        );
        assert_eq!(report.skipped_count(), 2);
        assert_eq!(
            report.status(),
            crate::models::history::OperationStatus::Success,
            "skipping missing targets is not a failure"
        );
        // The targets appear, are planned, and disappear again before execution.
        std::fs::create_dir_all(&gone).unwrap();
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            vec![("Zoom", V::String(r#""C:\Apps\Zoom.exe""#.into()))],
        );
        let prepared = engine.plan(
            &[missing.clone(), reg.clone()],
            CleanupMode::Quarantine,
            false,
        );
        assert!(
            prepared.plan.items.iter().all(|i| i.allowed),
            "{:?}",
            prepared.plan.items
        );
        std::fs::remove_dir_all(&gone).unwrap();
        let (report, _) = engine.execute(
            &prepared,
            "Zoom",
            false,
            &AtomicBool::new(false),
            &mut |_| {},
        );
        assert!(
            matches!(&report.results[0].outcome, ItemOutcome::Skipped { reason } if reason.contains("re-validated")),
            "{:?}",
            report.results[0]
        );
        assert!(report.results[1].success(), "{:?}", report.results[1]);
        assert!(
            registry
                .values(
                    RegRoot::Hkcu,
                    RegView::System64,
                    r"Software\Microsoft\Windows\CurrentVersion\Run"
                )
                .is_empty(),
            "startup value removed"
        );
        let cancel = AtomicBool::new(true);
        let (report, _) = engine.execute(&prepared, "Zoom", false, &cancel, &mut |_| {});
        assert!(
            report.cancelled
                && report.skipped_count() == 2
                && report.status() == crate::models::history::OperationStatus::Cancelled
        );
    }

    #[test]
    fn services_tasks_and_startup_entries() {
        let (dir, registry, _services, _tasks, quarantine, known) = setup();
        let app_dir = dir.path().join("Roaming/Zoom");
        let services = MemoryServiceController::with(vec![ServiceInfo {
            name: "zoomsvc".into(),
            display_name: "Zoom Service".into(),
            raw_binary_path: None,
            binary_path: Some(app_dir.join("zoomsvc.exe").to_string_lossy().to_string()),
            arguments: None,
            state: ServiceState::Running,
            start_type: ServiceStartType::Auto,
            account: None,
        }]);
        let tasks = MemoryTaskController::with(vec![TaskInfo {
            name: "Zoom Updater".into(),
            path: r"\Zoom\Zoom Updater".into(),
            enabled: true,
            state: "Ready".into(),
            executable: Some(app_dir.join("zoom.exe").to_string_lossy().to_string()),
            arguments: None,
            working_directory: None,
            author: None,
            description: None,
        }]);
        let run_key = r"Software\Microsoft\Windows\CurrentVersion\Run";
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            run_key,
            vec![("Zoom", V::String(r#""C:\Apps\Zoom\zoom.exe""#.into()))],
        );
        let mut service = ScanItem::new(ComponentKind::Service, "zoomsvc", "zoomsvc");
        service.confidence = Confidence::High;
        service.details.service = services.list().unwrap().into_iter().next();
        let mut task = ScanItem::new(
            ComponentKind::ScheduledTask,
            "Zoom Updater",
            r"\Zoom\Zoom Updater",
        );
        task.confidence = Confidence::High;
        task.details.task = tasks.list().unwrap().into_iter().next();
        let mut startup = ScanItem::new(
            ComponentKind::StartupEntry,
            "Zoom",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Zoom",
        );
        startup.registry = Some(RegistryRef::new(RegRoot::Hkcu, RegView::System64, run_key));
        startup.registry.as_mut().unwrap().value_name = Some("Zoom".into());
        startup.details.startup_command = Some(r#""C:\Apps\Zoom\zoom.exe""#.into());
        startup.confidence = Confidence::High;
        let engine = CleanupEngine::new(
            &registry,
            &services,
            &tasks,
            &quarantine,
            policy(&known, true),
            true,
        );
        let prepared = engine.plan(&[service, task, startup], CleanupMode::Quarantine, false);
        assert!(
            prepared.plan.items.iter().all(|i| i.allowed),
            "{:?}",
            prepared.plan.items
        );
        let (report, manifest) = engine.execute(
            &prepared,
            "Zoom",
            false,
            &AtomicBool::new(false),
            &mut |_| {},
        );
        assert_eq!(report.success_count(), 3, "{:?}", report.results);
        assert!(services.list().unwrap().is_empty(), "service deleted");
        assert!(
            services.operations().iter().any(|op| op == "stop:zoomsvc"),
            "running services are stopped first: {:?}",
            services.operations()
        );
        assert!(tasks.list().unwrap().is_empty(), "task deleted");
        assert!(
            registry
                .values(RegRoot::Hkcu, RegView::System64, run_key)
                .is_empty(),
            "startup value removed"
        );
        let manifest = manifest.unwrap();
        assert_eq!(manifest.entries.len(), 3);
        assert!(
            manifest.entries[0].component_backup.is_some()
                && manifest.entries[1].component_backup.is_some()
                && manifest.entries[2].registry_backup.is_some()
        );
        assert!(!manifest.entries[0].is_restorable());
        quarantine
            .restore_entry(&registry, &manifest.entries[2].id)
            .unwrap();
        assert_eq!(
            registry.get(RegRoot::Hkcu, RegView::System64, run_key, "Zoom"),
            Some(V::String(r#""C:\Apps\Zoom\zoom.exe""#.into()))
        );
        assert!(dir.path().join("Quarantine/sessions").is_dir());
    }

    #[test]
    fn permanent_delete_and_volumes() {
        let (dir, registry, services, tasks, quarantine, known) = setup();
        let zoom = dir.path().join("Roaming/Zoom");
        std::fs::create_dir_all(&zoom).unwrap();
        let mut item = dir_item(
            &zoom,
            r"C:\Users\user\AppData\Roaming\Zoom",
            Confidence::High,
        );
        item.size = Some(0);
        let engine = CleanupEngine::new(
            &registry,
            &services,
            &tasks,
            &quarantine,
            policy(&known, false),
            false,
        );
        let prepared = engine.plan(&[item], CleanupMode::PermanentDelete, false);
        assert!(
            prepared.plan.items[0].allowed && !prepared.plan.items[0].has_backup,
            "{:?}",
            prepared.plan.items[0]
        );
        let (report, manifest) = engine.execute(
            &prepared,
            "Zoom",
            false,
            &AtomicBool::new(false),
            &mut |_| {},
        );
        assert_eq!(report.success_count(), 1);
        assert!(!zoom.exists(), "permanently deleted");
        assert!(
            manifest.is_none(),
            "no backup for a permanent file deletion"
        );
        assert_eq!(
            mode_label(CleanupMode::PermanentDelete),
            "permanent delete (registry backups only)"
        );
        assert_eq!(
            same_volume(Path::new("/a"), Path::new("/b")),
            cfg!(unix),
            "unix paths share the root volume"
        );
        assert_eq!(
            same_volume(Path::new(r"C:\a"), Path::new(r"C:\b")),
            cfg!(windows),
            "drive prefixes decide on Windows"
        );
        assert!(!same_volume(Path::new("relative"), Path::new("relative")));
    }
}
