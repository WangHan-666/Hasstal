//! End-to-end cleanup flows through the service layer: dry run, quarantine with
//! registry backups, restore, purge, permanent deletion limits, blocked items,
//! cancellation and medium-confidence confirmation.
//!
//! Display paths follow the canonical Windows layout (the policy only accepts absolute
//! Windows paths); the real files live below a temporary directory.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use common::cancel;
use deep_uninstaller::core::cleanup_engine::PreparedCleanup;
use deep_uninstaller::database::repository::{backups, cleanup, quarantine as quarantine_repo};
use deep_uninstaller::models::cleanup_item::{CleanupMode, ItemOutcome};
use deep_uninstaller::models::quarantine::{QuarantineEntryKind, QuarantineStatus};
use deep_uninstaller::models::scan_result::{
    ComponentKind, Confidence, Evidence, RegistryRef, ScanItem, Signal,
};
use deep_uninstaller::models::settings::CleanupSettings;
use deep_uninstaller::services::cleanup_service::{CleanupOutcome, CleanupService};
use deep_uninstaller::services::history_service::HistoryService;
use deep_uninstaller::services::quarantine_service::QuarantineService;
use deep_uninstaller::services::task::ProgressSender;
use deep_uninstaller::services::Platform;
use deep_uninstaller::windows::filesystem::KnownPaths;
use deep_uninstaller::windows::mock::{
    MemoryRegistry, MemoryServiceController, MemoryTaskController,
};
use deep_uninstaller::windows::registry::{RegRoot, RegValueData as V, RegView};

const ROAMING_TREE: &str = "Users/user/AppData/Roaming/Zoom";
const ZOOM_KEY: &str = r"SOFTWARE\Zoom";

struct Flow {
    dir: tempfile::TempDir,
    registry: Arc<MemoryRegistry>,
    platform: Arc<Platform>,
}

impl Flow {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let native = KnownPaths::layout_under(dir.path());
        let registry = Arc::new(MemoryRegistry::new());
        let mut platform = Platform::in_memory_with(
            dir.path().join("data"),
            registry.clone(),
            Arc::new(MemoryServiceController::empty()),
            Arc::new(MemoryTaskController::empty()),
        )
        .unwrap();
        // On Windows the policy requires the display path and the path on disk to be
        // the same, so the known locations are the temporary tree itself. Elsewhere the
        // policy evaluates the canonical Windows layout while the files live in the tree.
        platform.known = if cfg!(windows) {
            native.clone()
        } else {
            KnownPaths::windows_layout()
        };
        Flow {
            dir,
            registry,
            platform: Arc::new(platform),
        }
    }

    /// The display location of a path inside the temporary tree (see `new`).
    fn display(&self, native: &Path) -> String {
        if cfg!(windows) {
            return native.to_string_lossy().to_string();
        }
        let relative = native
            .strip_prefix(self.dir.path())
            .expect("path inside the fixture");
        let mut text = String::from(r"C:\");
        for (index, component) in relative.components().enumerate() {
            if index > 0 {
                text.push('\\');
            }
            text.push_str(&component.as_os_str().to_string_lossy());
        }
        text
    }

    fn tree(&self, relative: &str, files: &[(&str, &str)]) -> PathBuf {
        let root = self.dir.path().join(relative);
        for (file, text) in files {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        root
    }

    fn seed_zoom_data(&self) -> PathBuf {
        self.tree(
            ROAMING_TREE,
            &[("data/settings.ini", "xxxxxxxxxx"), ("zoom.exe", "bin")],
        )
    }

    fn seed_zoom_key(&self) {
        self.registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            ZOOM_KEY,
            vec![
                ("version", V::String("5.17.11".into())),
                ("channel", V::String("stable".into())),
            ],
        );
    }

    fn service(&self) -> CleanupService {
        CleanupService::new(self.platform.clone(), CleanupSettings::default())
    }

    fn quarantine(&self) -> QuarantineService {
        QuarantineService::new(self.platform.clone(), None)
    }

    fn history(&self) -> HistoryService {
        HistoryService::new(self.platform.clone())
    }
}

fn directory(native: &Path, display: impl Into<String>, confidence: Confidence) -> ScanItem {
    let mut item = ScanItem::new(ComponentKind::Directory, "Zoom", display);
    item.confidence = confidence;
    item.evidence = vec![Evidence {
        signal: Signal::NameExact,
        detail: "registered product name".into(),
    }];
    item.native_path = Some(native.to_path_buf());
    item.size = Some(13);
    item
}

fn value(key: &str, name: &str, confidence: Confidence) -> ScanItem {
    let mut item = ScanItem::new(
        ComponentKind::RegistryValue,
        name,
        format!(r"HKCU\{key}\{name}"),
    );
    item.confidence = confidence;
    item.evidence = vec![Evidence {
        signal: Signal::NameExact,
        detail: "registered product name".into(),
    }];
    item.registry = Some(RegistryRef {
        root: RegRoot::Hkcu,
        view: RegView::System64,
        key_path: key.to_string(),
        value_name: Some(name.to_string()),
    });
    item
}

fn run(
    service: &CleanupService,
    prepared: &PreparedCleanup,
    accept_medium: bool,
    cancel: Arc<AtomicBool>,
) -> CleanupOutcome {
    service
        .execute(
            prepared,
            "Zoom",
            accept_medium,
            false,
            cancel,
            ProgressSender::detached(),
        )
        .unwrap()
}

fn version(f: &Flow) -> Option<V> {
    f.registry
        .get(RegRoot::Hkcu, RegView::System64, ZOOM_KEY, "version")
}

#[test]
fn dry_run_reports_the_plan_and_changes_nothing() {
    let f = Flow::new();
    let dir = f.seed_zoom_data();
    f.seed_zoom_key();
    let items = [
        directory(&dir, f.display(&dir), Confidence::High),
        value(ZOOM_KEY, "version", Confidence::High),
    ];
    let service = f.service();
    let prepared = service.plan(&items, CleanupMode::DryRun, false);
    assert_eq!(prepared.plan.items.len(), 2);
    assert!(
        prepared.plan.items.iter().all(|i| i.allowed),
        "{:?}",
        prepared.plan.items
    );
    assert!(prepared.plan.items.iter().all(|i| i.has_backup));

    let outcome = run(&service, &prepared, false, cancel());
    let report = &outcome.report;
    assert_eq!(report.success_count(), 2);
    assert_eq!(report.failed_count() + report.skipped_count(), 0);
    assert!(
        report.results.iter().all(|r| r.simulated()),
        "every item is simulated"
    );
    assert_eq!(report.processed_bytes(), 0, "a dry run removes nothing");
    assert!(outcome.manifest.is_none());
    assert!(dir.join("data/settings.ini").exists());
    assert_eq!(version(&f), Some(V::String("5.17.11".into())));

    let history = f.history().cleanups(10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].mode, "dry_run");
    assert_eq!(history[0].succeeded, 2);
    let stored = f
        .platform
        .database
        .with(|conn| cleanup::items(conn, &report.session_id))
        .unwrap();
    assert_eq!(stored.len(), 2);
    assert!(
        f.quarantine().sessions().is_empty(),
        "a dry run never quarantines"
    );
    assert_eq!(f.quarantine().storage_usage(), (0, 0));
}

#[test]
fn quarantine_moves_files_backs_up_the_registry_and_records_history() {
    let f = Flow::new();
    let dir = f.seed_zoom_data();
    f.seed_zoom_key();
    let items = [
        directory(&dir, f.display(&dir), Confidence::High),
        value(ZOOM_KEY, "version", Confidence::High),
    ];
    let service = f.service();
    let prepared = service.plan(&items, CleanupMode::Quarantine, false);
    let outcome = run(&service, &prepared, false, cancel());
    let report = &outcome.report;

    assert_eq!(report.success_count(), 2, "{:?}", report.results);
    assert!(report.results.iter().all(|r| !r.simulated()));
    assert_eq!(report.backup_count(), 2, "every item names a backup");
    assert!(!dir.exists(), "the folder was moved out of the profile");
    assert_eq!(version(&f), None, "the value was removed");
    assert_eq!(
        f.registry
            .get(RegRoot::Hkcu, RegView::System64, ZOOM_KEY, "channel"),
        Some(V::String("stable".into())),
        "only the selected value is touched"
    );
    assert_eq!(
        report.processed_bytes(),
        13,
        "the size of the moved tree: measured, not estimated"
    );

    let manifest = outcome.manifest.as_ref().expect("a manifest was written");
    assert_eq!(manifest.app_name, "Zoom");
    assert_eq!(manifest.entries.len(), 2);
    let kinds: Vec<_> = manifest.entries.iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&QuarantineEntryKind::Directory));
    assert!(kinds.contains(&QuarantineEntryKind::RegistryValue));
    let backup = manifest
        .entries
        .iter()
        .find(|e| e.registry_backup.is_some())
        .and_then(|e| e.registry_backup.as_ref())
        .unwrap();
    assert_eq!(
        backup.values[0].data,
        V::String("5.17.11".into()),
        "the value is captured before removal"
    );

    let quarantine = f.quarantine();
    let sessions = quarantine.sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].app_name, "Zoom");
    assert_eq!(sessions[0].entry_count, 2);
    assert_eq!(sessions[0].restorable_count, 2);
    assert_eq!(
        quarantine.storage_usage(),
        (13, 2),
        "the two files occupy space in the quarantine"
    );
    let session_dir = quarantine.root().join("sessions").join(&report.session_id);
    assert!(session_dir.join("manifest.json").is_file());
    let registry_dir = session_dir.join("registry");
    let names: Vec<String> = std::fs::read_dir(&registry_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert!(names.iter().any(|n| n.ends_with(".json")), "{names:?}");
    assert!(
        names.iter().any(|n| n.ends_with(".reg")),
        "{names:?}: a regedit import file is written next to the JSON"
    );

    let history = f.history().cleanups(10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].mode, "quarantine");
    assert_eq!(history[0].succeeded, 2);
    assert_eq!(
        history[0].backups, 2,
        "file backups and registry backups are counted"
    );
    assert_eq!(history[0].bytes_processed, 13);

    let backups = f
        .platform
        .database
        .with(|conn| backups::recent(conn, 10))
        .unwrap();
    assert_eq!(
        backups.len(),
        1,
        "registry backups of cleanups appear in the history"
    );
    assert_eq!(backups[0].key_path, ZOOM_KEY);
    assert_eq!(backups[0].value_name.as_deref(), Some("version"));
    assert!(backups[0].restored_at.is_none());
    let reg_file = backups[0].reg_file.as_deref().unwrap();
    assert!(Path::new(reg_file).is_file(), "{reg_file}");
    // regedit imports UTF-16LE files with a byte order mark.
    let bytes = std::fs::read(reg_file).unwrap();
    assert_eq!(&bytes[..2], &[0xFF, 0xFE], "byte order mark");
    let (pairs, _remainder) = bytes[2..].as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    let text = String::from_utf16(&units).unwrap();
    assert!(
        text.starts_with("Windows Registry Editor Version 5.00"),
        "{text}"
    );
    assert!(
        text.contains(ZOOM_KEY) && text.contains("5.17.11"),
        "the value is in the import file: {text}"
    );

    let mirrored = f.platform.database.with(quarantine_repo::sessions).unwrap();
    assert_eq!(
        mirrored.len(),
        1,
        "the quarantine is mirrored into the database"
    );
    assert_eq!(mirrored[0].entry_count, 2);
    let stats = f.history().stats().unwrap();
    assert_eq!(stats.cleanup_count, 1);
    assert_eq!(stats.items_quarantined, 2);
    assert_eq!(stats.bytes_processed, 13);
}

#[test]
fn restore_puts_files_and_registry_back_and_never_overwrites() {
    let f = Flow::new();
    let dir = f.seed_zoom_data();
    f.seed_zoom_key();
    let items = [
        directory(&dir, f.display(&dir), Confidence::High),
        value(ZOOM_KEY, "version", Confidence::High),
    ];
    let service = f.service();
    let prepared = service.plan(&items, CleanupMode::Quarantine, false);
    let outcome = run(&service, &prepared, false, cancel());
    let quarantine = f.quarantine();
    let entries = quarantine.entries(&outcome.report.session_id).unwrap();
    let file = entries.iter().find(|e| e.is_filesystem()).unwrap();
    let reg = entries
        .iter()
        .find(|e| e.registry_backup.is_some())
        .unwrap();
    assert_eq!(file.status, QuarantineStatus::Quarantined);

    // Something re-created the folder meanwhile: restoring must not overwrite it.
    f.tree(ROAMING_TREE, &[("data/settings.ini", "newer file")]);
    let error = quarantine
        .restore(&file.id, cancel())
        .unwrap_err()
        .to_string();
    assert!(error.contains("exists again"), "{error}");
    assert_eq!(
        std::fs::read_to_string(dir.join("data/settings.ini")).unwrap(),
        "newer file",
        "the newer file is untouched"
    );
    let failed = quarantine.entries(&outcome.report.session_id).unwrap();
    let failed_file = failed.iter().find(|e| e.id == file.id).unwrap();
    assert_eq!(failed_file.status, QuarantineStatus::RestoreFailed);
    assert!(
        failed_file.is_restorable(),
        "a failed restore can be retried"
    );

    // The user removed the newer folder: the retry succeeds.
    std::fs::remove_dir_all(&dir).unwrap();
    let restored = quarantine.restore(&file.id, cancel()).unwrap();
    assert_eq!(restored.status, QuarantineStatus::Restored);
    assert!(restored.restored_at.is_some());
    assert_eq!(
        std::fs::read_to_string(dir.join("data/settings.ini")).unwrap(),
        "xxxxxxxxxx"
    );
    assert!(dir.join("zoom.exe").is_file());

    let restored = quarantine.restore(&reg.id, cancel()).unwrap();
    assert_eq!(restored.status, QuarantineStatus::Restored);
    assert_eq!(
        version(&f),
        Some(V::String("5.17.11".into())),
        "the value is back with its data"
    );
    assert_eq!(
        f.registry
            .get(RegRoot::Hkcu, RegView::System64, ZOOM_KEY, "channel"),
        Some(V::String("stable".into())),
        "the other value survived"
    );

    let sessions = quarantine.sessions();
    assert_eq!(
        sessions[0].restorable_count, 0,
        "nothing is left to restore"
    );
    assert_eq!(
        quarantine.storage_usage(),
        (0, 0),
        "the stored copy is gone"
    );
    let backups = f
        .platform
        .database
        .with(|conn| backups::recent(conn, 10))
        .unwrap();
    assert!(
        backups[0].restored_at.is_some(),
        "the restore is recorded for the backup"
    );
    // Restoring twice is refused.
    assert!(quarantine.restore(&file.id, cancel()).is_err());
}

#[test]
fn purge_deletes_the_stored_copy_and_keeps_the_record() {
    let f = Flow::new();
    let dir = f.seed_zoom_data();
    let items = [directory(&dir, f.display(&dir), Confidence::High)];
    let service = f.service();
    let prepared = service.plan(&items, CleanupMode::Quarantine, false);
    let outcome = run(&service, &prepared, false, cancel());
    let quarantine = f.quarantine();
    let entry = quarantine
        .entries(&outcome.report.session_id)
        .unwrap()
        .remove(0);

    quarantine.purge(&entry.id, cancel()).unwrap();
    assert_eq!(quarantine.storage_usage(), (0, 0));
    let purged = quarantine
        .entries(&outcome.report.session_id)
        .unwrap()
        .remove(0);
    assert_eq!(purged.status, QuarantineStatus::Purged);
    assert!(!purged.is_restorable());
    assert!(quarantine.restore(&entry.id, cancel()).is_err());
    assert_eq!(quarantine.sessions()[0].restorable_count, 0);
    assert!(!dir.exists(), "purging never puts anything back");

    // A cancelled call does nothing.
    let dir = f.seed_zoom_data();
    let prepared = service.plan(
        &[directory(&dir, f.display(&dir), Confidence::High)],
        CleanupMode::Quarantine,
        false,
    );
    let outcome = run(&service, &prepared, false, cancel());
    let entry = quarantine
        .entries(&outcome.report.session_id)
        .unwrap()
        .remove(0);
    let flag = Arc::new(AtomicBool::new(true));
    assert!(quarantine.purge(&entry.id, flag).is_err());
    let kept = quarantine
        .entries(&outcome.report.session_id)
        .unwrap()
        .remove(0);
    assert_eq!(kept.status, QuarantineStatus::Quarantined);
}

#[test]
fn permanent_deletion_requires_high_confidence_and_no_user_data() {
    let f = Flow::new();
    let high = f.seed_zoom_data();
    let medium_dir = high.join("cache");
    std::fs::create_dir_all(&medium_dir).unwrap();
    std::fs::write(medium_dir.join("blob.bin"), "medium").unwrap();
    let mut user_data = directory(&high, f.display(&high), Confidence::High);
    user_data.may_contain_user_data = true;
    f.seed_zoom_key();

    let items = [
        directory(
            &medium_dir,
            r"C:\Users\user\AppData\Roaming\Zoom\cache",
            Confidence::Medium,
        ),
        value(ZOOM_KEY, "version", Confidence::High),
        user_data,
    ];
    let service = f.service();
    let prepared = service.plan(&items, CleanupMode::PermanentDelete, true);
    let [medium, value, user] = [
        &prepared.plan.items[0],
        &prepared.plan.items[1],
        &prepared.plan.items[2],
    ];
    assert!(!medium.allowed);
    assert!(
        medium.reasons[0].contains("igh confidence"),
        "{:?}",
        medium.reasons
    );
    assert!(
        !user.allowed,
        "locations that may hold personal data are never deleted permanently"
    );
    assert!(
        value.allowed,
        "high-confidence registry values can be deleted permanently"
    );
    assert!(
        value.has_backup,
        "registry modifications are always backed up, even when deleting permanently"
    );

    let outcome = run(&service, &prepared, true, cancel());
    assert_eq!(outcome.report.success_count(), 1);
    assert_eq!(outcome.report.skipped_count(), 2);
    assert!(
        medium_dir.exists() && high.exists(),
        "refused items are untouched"
    );
    assert_eq!(version(&f), None);
    let history = f.history().cleanups(10).unwrap();
    assert_eq!(history[0].mode, "permanent_delete");
    assert_eq!(history[0].succeeded, 1);
    assert_eq!(history[0].failed, 0);
    let manifest = outcome
        .manifest
        .as_ref()
        .expect("the registry backup is kept in a session");
    assert_eq!(manifest.entries.len(), 1);
    assert_eq!(manifest.entries[0].kind, QuarantineEntryKind::RegistryValue);
    let backups = f
        .platform
        .database
        .with(|conn| backups::recent(conn, 10))
        .unwrap();
    assert_eq!(backups.len(), 1, "the registry backup is listed");
    assert!(Path::new(backups[0].reg_file.as_deref().unwrap()).is_file());
}

#[test]
fn medium_confidence_items_need_explicit_acceptance() {
    let f = Flow::new();
    let dir = f.seed_zoom_data();
    let items = [directory(&dir, f.display(&dir), Confidence::Medium)];
    let service = f.service();

    let prepared = service.plan(&items, CleanupMode::Quarantine, false);
    assert!(
        !prepared.plan.items[0].allowed,
        "{:?}",
        prepared.plan.items[0].reasons
    );

    let prepared = service.plan(&items, CleanupMode::Quarantine, true);
    assert!(
        prepared.plan.items[0].allowed,
        "medium is acceptable with quarantine enabled, once confirmed"
    );
    let error = service
        .execute(
            &prepared,
            "Zoom",
            false,
            false,
            cancel(),
            ProgressSender::detached(),
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("explicit confirmation"), "{error}");
    assert!(dir.exists(), "nothing ran without the confirmation");

    let outcome = run(&service, &prepared, true, cancel());
    assert_eq!(outcome.report.success_count(), 1);
    assert!(!dir.exists());

    // Without quarantine, medium-confidence items are not eligible at all.
    let strict = CleanupSettings {
        quarantine_enabled: false,
        ..CleanupSettings::default()
    };
    let dir = f.seed_zoom_data();
    let items = [directory(&dir, f.display(&dir), Confidence::Medium)];
    let strict_service = CleanupService::new(f.platform.clone(), strict);
    let prepared = strict_service.plan(&items, CleanupMode::Quarantine, true);
    assert!(
        !prepared.plan.items[0].allowed,
        "{:?}",
        prepared.plan.items[0].reasons
    );
    assert!(dir.exists());
}

#[test]
fn blocked_and_revalidated_items_are_skipped_and_left_untouched() {
    let f = Flow::new();
    let roaming = f.seed_zoom_data();
    // A file in the Windows directory: never a target, whatever the scanner claimed.
    let windows_file = f.tree("Windows/System32/drivers", &[("zoom.sys", "driver")]);
    let mut driver = ScanItem::new(ComponentKind::File, "zoom.sys", f.display(&windows_file));
    driver.confidence = Confidence::High;
    driver.evidence = vec![Evidence {
        signal: Signal::NameExact,
        detail: "test".into(),
    }];
    driver.native_path = Some(windows_file.clone());
    // An item whose target vanished between scan and cleanup.
    let gone_dir = f.dir.path().join("Users/user/AppData/Roaming/ZoomGone");
    let mut gone = directory(&gone_dir, f.display(&gone_dir), Confidence::High);
    gone.evidence = vec![Evidence {
        signal: Signal::NameExact,
        detail: "test".into(),
    }];

    let items = [
        driver,
        gone.clone(),
        directory(&roaming, f.display(&roaming), Confidence::High),
    ];
    let service = f.service();
    let prepared = service.plan(&items, CleanupMode::Quarantine, false);
    let [driver_item, gone_item, roaming_item] = [
        &prepared.plan.items[0],
        &prepared.plan.items[1],
        &prepared.plan.items[2],
    ];
    assert!(!driver_item.allowed);
    assert!(!driver_item.reasons.is_empty());
    assert!(
        gone_item.missing,
        "a vanished target is detected while planning"
    );
    assert!(roaming_item.allowed);

    let outcome = run(&service, &prepared, false, cancel());
    assert_eq!(outcome.report.success_count(), 1);
    assert_eq!(outcome.report.skipped_count(), 2);
    assert!(windows_file.exists());
    assert!(!roaming.exists(), "only the allowed item was moved");
    let skipped: Vec<_> = outcome
        .report
        .results
        .iter()
        .filter(|r| !r.success())
        .collect();
    assert!(matches!(skipped[0].outcome, ItemOutcome::Skipped { .. }));

    // An item that was allowed when planned but has been removed by another program
    // since is re-validated and skipped instead of failing.
    let dir = f.seed_zoom_data();
    let items = [directory(&dir, f.display(&dir), Confidence::High)];
    let prepared = service.plan(&items, CleanupMode::Quarantine, false);
    assert!(prepared.plan.items[0].allowed);
    std::fs::remove_dir_all(&dir).unwrap();
    let outcome = run(&service, &prepared, false, cancel());
    assert_eq!(outcome.report.success_count(), 0);
    assert_eq!(outcome.report.skipped_count(), 1);
    assert!(outcome.manifest.is_none());
}

#[test]
fn cancellation_stops_between_items() {
    let f = Flow::new();
    let dir = f.seed_zoom_data();
    f.seed_zoom_key();
    let items = [
        value(ZOOM_KEY, "version", Confidence::High),
        directory(&dir, f.display(&dir), Confidence::High),
    ];
    let service = f.service();
    let prepared = service.plan(&items, CleanupMode::Quarantine, false);
    let flag = Arc::new(AtomicBool::new(true));
    let outcome = service
        .execute(
            &prepared,
            "Zoom",
            false,
            false,
            flag,
            ProgressSender::detached(),
        )
        .unwrap();
    assert!(outcome.report.cancelled);
    assert_eq!(outcome.report.success_count(), 0);
    assert_eq!(
        outcome.report.skipped_count(),
        2,
        "everything after the cancellation is skipped"
    );
    assert!(outcome.manifest.is_none());
    assert!(dir.exists());
    assert!(version(&f).is_some());
    assert_eq!(
        outcome.report.status(),
        deep_uninstaller::models::history::OperationStatus::Cancelled
    );
    let history = f.history().cleanups(10).unwrap();
    assert_eq!(
        history.len(),
        1,
        "a cancelled run is still part of the history"
    );
    assert_eq!(history[0].succeeded, 0);
}
