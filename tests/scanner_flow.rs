//! End-to-end leftover scans through the scanner service against an in-memory registry
//! and a temporary file tree: what is found, how confident it is, what stays invisible,
//! persistence, suggested targets, services/tasks and cancellation.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use common::*;
use deep_uninstaller::models::application::{InstallType, InstalledApp};
use deep_uninstaller::models::history::{OperationStatus, UninstallMethod, UninstallRecord};
use deep_uninstaller::models::scan_result::{
    ComponentKind, Confidence, ScanItem, ScanReport, ScanTarget, Signal,
};
use deep_uninstaller::models::settings::ScannerSettings;
use deep_uninstaller::services::scanner_service::ScannerService;
use deep_uninstaller::services::task::ProgressSender;
use deep_uninstaller::windows::registry::{RegRoot, RegValueData as V, RegView};
use deep_uninstaller::windows::scheduled_tasks::TaskInfo;
use deep_uninstaller::windows::services::{ServiceInfo, ServiceStartType};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const ZOOM_DIR: &str = r"C:\Program Files\Zoom";
const PUBLISHER: &str = "Zoom Video Communications";

/// The traces of "Zoom" after its uninstaller ran, next to unrelated neighbours.
fn zoom_leftovers(fx: &Fixture) {
    let known = &fx.known;
    touch(&known.program_files.as_ref().unwrap().join("Zoom/Zoom.exe"));
    touch(&known.program_data.as_ref().unwrap().join("Zoom/system.ini"));
    touch(&known.user_profile.as_ref().unwrap().join(".zoom/zoom.cfg"));
    touch(
        &known
            .app_data_local
            .as_ref()
            .unwrap()
            .join("Zoom/cache/data.bin"),
    );
    touch(
        &known
            .app_data_roaming
            .as_ref()
            .unwrap()
            .join("Zoom/settings.ini"),
    );
    // Neighbours that merely share letters with the target.
    touch(
        &known
            .app_data_roaming
            .as_ref()
            .unwrap()
            .join("Zotero/profile.sqlite"),
    );
    touch(
        &known
            .program_files
            .as_ref()
            .unwrap()
            .join("Google/Chrome/chrome.exe"),
    );
    touch(&known.program_data.as_ref().unwrap().join("Zoomify/data.db"));

    fx.registry.seed(
        RegRoot::Hkcu,
        RegView::System64,
        r"SOFTWARE\Zoom",
        vec![
            ("version", V::String("5.17.11".into())),
            ("InstallDir", V::String(ZOOM_DIR.into())),
        ],
    );
    fx.registry
        .create(RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom\Meetings");
    fx.registry.set(
        RegRoot::Hkcu,
        RegView::System64,
        RUN,
        "Zoom",
        V::String(format!(r#""{ZOOM_DIR}\Zoom.exe" /silent"#)),
    );
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &format!(r"{UNINSTALL}\Zoom"),
        vec![
            ("DisplayName", V::String("Zoom".into())),
            ("Publisher", V::String(PUBLISHER.into())),
            (
                "UninstallString",
                V::String(format!(r#""{ZOOM_DIR}\uninstall.exe""#)),
            ),
        ],
    );
    fx.registry.set(
        RegRoot::Hkcu,
        RegView::System64,
        r"SOFTWARE\Zoomify",
        "version",
        V::String("1".into()),
    );
    fx.registry.set(
        RegRoot::Hkcu,
        RegView::System64,
        RUN,
        "Zotero",
        V::String(r#""C:\Program Files\Zotero\zotero.exe""#.into()),
    );
}

fn other_app(fx: &Fixture) -> InstalledApp {
    let mut app = InstalledApp::new(
        "Helper Tool",
        r"HKCU\Software\Helper",
        RegRoot::Hkcu,
        RegView::System64,
    );
    app.publisher = Some("Someone Else".into());
    app.install_location = Some(
        fx.known
            .program_files_x86
            .as_ref()
            .unwrap()
            .join("Helper Tool"),
    );
    app
}

fn scan_with(
    services: Vec<ServiceInfo>,
    tasks: Vec<TaskInfo>,
    settings: ScannerSettings,
    target: ScanTarget,
) -> (Fixture, ScanReport) {
    let fx = Fixture::new(services, tasks);
    zoom_leftovers(&fx);
    let scanner = ScannerService::new(fx.platform.clone(), settings);
    let report = scanner
        .scan(
            target,
            &[other_app(&fx)],
            cancel(),
            ProgressSender::detached(),
        )
        .unwrap();
    (fx, report)
}

fn zoom_target(install_location: Option<&str>) -> ScanTarget {
    ScanTarget::adhoc("Zoom", Some(PUBLISHER), install_location, Vec::new())
}

fn tail(item: &ScanItem) -> String {
    item.location.to_lowercase().replace('\\', "/")
}

fn find<'a>(items: &'a [ScanItem], kind: ComponentKind, suffix: &str) -> Option<&'a ScanItem> {
    let suffix = suffix.to_lowercase().replace('\\', "/");
    items
        .iter()
        .find(|i| i.kind == kind && (tail(i) == suffix || tail(i).ends_with(&format!("/{suffix}"))))
}

fn signal(item: &ScanItem, signal: Signal) -> bool {
    item.evidence.iter().any(|e| e.signal == signal)
}

#[test]
fn scan_finds_leftovers_with_confidence_and_leaves_neighbours_alone() {
    let (_fx, report) = scan_with(
        vec![],
        vec![],
        ScannerSettings::default(),
        zoom_target(Some(ZOOM_DIR)),
    );
    let found: Vec<_> = report.items.iter().map(|i| (i.kind, tail(i))).collect();
    assert_eq!(report.items.len(), 8, "{found:?}");
    assert!(!report.cancelled);
    assert!(report.errors.is_empty(), "{:?}", report.errors);

    let roaming = find(
        &report.items,
        ComponentKind::Directory,
        "appdata/roaming/zoom",
    )
    .unwrap();
    assert_eq!(roaming.confidence, Confidence::High);
    assert!(
        signal(roaming, Signal::NameExact) && signal(roaming, Signal::RegistryStructure),
        "{:?}",
        roaming.evidence
    );
    assert!(roaming.native_path.is_some() && !roaming.may_contain_user_data);
    for dir in [
        "program files/zoom",
        "programdata/zoom",
        "appdata/local/zoom",
        "users/user/.zoom",
    ] {
        let item = find(&report.items, ComponentKind::Directory, dir)
            .unwrap_or_else(|| panic!("missing {dir}"));
        assert_eq!(
            item.confidence,
            Confidence::High,
            "{dir}: {:?}",
            item.reasons
        );
    }

    let settings_key = find(
        &report.items,
        ComponentKind::RegistryKey,
        "hkcu/software/zoom",
    )
    .unwrap();
    assert_eq!(settings_key.confidence, Confidence::High);
    assert!(
        signal(settings_key, Signal::NameExact)
            && signal(settings_key, Signal::ExecutableReference),
        "{:?}",
        settings_key.reasons
    );
    assert_eq!(
        settings_key.registry.as_ref().unwrap().key_path,
        r"SOFTWARE\Zoom"
    );

    let run = find(
        &report.items,
        ComponentKind::StartupEntry,
        "currentversion/run/zoom",
    )
    .unwrap();
    assert_eq!(run.confidence, Confidence::High);
    assert!(
        signal(run, Signal::ExecutableReference),
        "{:?}",
        run.reasons
    );
    assert!(run
        .details
        .startup_command
        .as_deref()
        .unwrap()
        .contains("Zoom.exe"));

    let uninstall = find(&report.items, ComponentKind::RegistryKey, "uninstall/zoom").unwrap();
    assert_eq!(uninstall.confidence, Confidence::High);
    assert!(
        signal(uninstall, Signal::PublisherExact),
        "the registration names the publisher"
    );

    // Nothing is merely similar: neighbours, the other startup entry and the sub key
    // (folded into its parent) are absent.
    for absent in ["zotero", "google", "zoomify"] {
        assert!(
            !report.items.iter().any(|i| tail(i).contains(absent)),
            "{absent} must not be reported"
        );
    }
    assert_eq!(
        report.recommended().count(),
        8,
        "every finding has several signals and is High"
    );
    assert_eq!(report.stats.high, 8);
    assert_eq!(report.stats.medium + report.stats.low, 0);
    let bytes: u64 = report
        .items
        .iter()
        .filter(|i| i.kind.is_filesystem())
        .map(|i| i.size.unwrap_or(0))
        .sum();
    assert_eq!(
        bytes, 5,
        "sizes are measured (one byte per seeded file), not guessed"
    );
}

fn tree_snapshot(root: &Path) -> BTreeMap<String, u64> {
    fn walk(dir: &Path, root: &Path, out: &mut BTreeMap<String, u64>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, root, out);
            } else {
                out.insert(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .to_string(),
                    std::fs::metadata(&path).unwrap().len(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn scan_is_read_only_and_persisted() {
    let fx = Fixture::new(vec![], vec![]);
    zoom_leftovers(&fx);
    // The database lives below the fixture directory: ignore it when comparing trees.
    let data = fx.dir.path().join("data");
    let before_tree: BTreeMap<String, u64> = tree_snapshot(fx.dir.path())
        .into_iter()
        .filter(|(k, _)| !k.starts_with("data"))
        .collect();
    let dump = |root: RegRoot, view: RegView| -> Vec<(String, String, V)> {
        let mut all = Vec::new();
        for path in [r"SOFTWARE".to_string(), UNINSTALL.to_string()] {
            all.extend(fx.registry.dump(root, view, &path));
        }
        all
    };
    let roots = [
        (RegRoot::Hkcu, RegView::System64),
        (RegRoot::Hklm, RegView::System64),
    ];
    let before_registry: Vec<_> = roots
        .iter()
        .flat_map(|(root, view)| dump(*root, *view))
        .collect();

    let scanner = ScannerService::new(fx.platform.clone(), ScannerSettings::default());
    let report = scanner
        .scan(
            zoom_target(Some(ZOOM_DIR)),
            &[],
            cancel(),
            ProgressSender::detached(),
        )
        .unwrap();
    assert_eq!(report.items.len(), 8);

    let after_tree: BTreeMap<String, u64> = tree_snapshot(fx.dir.path())
        .into_iter()
        .filter(|(k, _)| !k.starts_with("data"))
        .collect();
    assert_eq!(after_tree, before_tree, "a scan never touches files");
    let after_registry: Vec<_> = roots
        .iter()
        .flat_map(|(root, view)| dump(*root, *view))
        .collect();
    assert_eq!(
        after_registry, before_registry,
        "a scan never touches the registry"
    );
    assert!(data.is_dir(), "only the report was written");

    let recent = scanner.recent(10).unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].target_name, "Zoom");
    assert_eq!(recent[0].target_kind, "adhoc");
    assert_eq!((recent[0].candidates, recent[0].high), (8, 8));
    assert!(recent[0].duration_ms < 60_000);
    let loaded = scanner.load_report(&report.id).unwrap().unwrap();
    assert_eq!(loaded.items.len(), report.items.len());
    assert_eq!(loaded.id, report.id);
    assert!(scanner.load_report("missing").unwrap().is_none());
    let identity = scanner.identity_preview(&zoom_target(None));
    // The knowledge base knows "Zoom": it contributes the executable names, never aliases.
    assert_eq!(identity.0, "zoom");
    assert_eq!(identity.1, ["zoom.exe"]);
    assert_eq!(identity.2, ["Zoom"]);
}

#[test]
fn services_tasks_and_startup_entries_are_attributed_by_what_they_run() {
    let services = vec![
        service(
            "ZoomUpdate",
            "Zoom Update Service",
            r"C:\Program Files\Zoom\zoomupdate.exe",
            ServiceStartType::Auto,
        ),
        service(
            "Spooler",
            "Print Spooler",
            r"C:\Windows\System32\spoolsv.exe",
            ServiceStartType::Auto,
        ),
        service(
            "Zoomish",
            "Unrelated helper",
            r"C:\Program Files\Other\helper.exe",
            ServiceStartType::Manual,
        ),
    ];
    let tasks = vec![
        task(r"\Zoom\Update", r"C:\Program Files\Zoom\update.exe", true),
        task(
            r"\Microsoft\Windows\AutoKit\AutoKit",
            r"C:\Windows\System32\autokit.exe",
            true,
        ),
        task(r"\Other\Cleanup", r"C:\Program Files\Other\clean.exe", true),
    ];
    let (_fx, report) = scan_with(
        services,
        tasks,
        ScannerSettings::default(),
        zoom_target(Some(ZOOM_DIR)),
    );

    let found = find(&report.items, ComponentKind::Service, "zoomupdate").unwrap();
    assert_eq!(found.confidence, Confidence::High, "{:?}", found.reasons);
    assert!(
        signal(found, Signal::ExecutableReference) || signal(found, Signal::ExecutableName),
        "{:?}",
        found.reasons
    );
    assert_eq!(found.details.service.as_ref().unwrap().name, "ZoomUpdate");
    let task_item = find(&report.items, ComponentKind::ScheduledTask, "zoom/update").unwrap();
    assert_eq!(
        task_item.confidence,
        Confidence::High,
        "{:?}",
        task_item.reasons
    );
    assert_eq!(
        task_item.details.task.as_ref().unwrap().path,
        r"\Zoom\Update"
    );
    assert_eq!(
        report
            .items
            .iter()
            .filter(|i| i.kind == ComponentKind::Service)
            .count(),
        1,
        "Windows services and other vendors are absent"
    );
    assert_eq!(
        report
            .items
            .iter()
            .filter(|i| i.kind == ComponentKind::ScheduledTask)
            .count(),
        1
    );

    // Disabling the component scans removes them from the report.
    let settings = ScannerSettings {
        scan_services: false,
        scan_scheduled_tasks: false,
        scan_startup: false,
        ..ScannerSettings::default()
    };
    let services = vec![service(
        "ZoomUpdate",
        "Zoom Update Service",
        r"C:\Program Files\Zoom\zoomupdate.exe",
        ServiceStartType::Auto,
    )];
    let tasks = vec![task(
        r"\Zoom\Update",
        r"C:\Program Files\Zoom\update.exe",
        true,
    )];
    let (_fx, report) = scan_with(services, tasks, settings, zoom_target(Some(ZOOM_DIR)));
    assert!(report.items.iter().all(|i| !matches!(
        i.kind,
        ComponentKind::Service | ComponentKind::ScheduledTask | ComponentKind::StartupEntry
    )));
    assert_eq!(report.items.len(), 7);
}

#[test]
fn a_bare_settings_key_is_only_medium_for_a_name_only_target() {
    // The user typed a name without installation directory or trace: the vendor key
    // named exactly like the product is a candidate, but nothing else confirms it.
    let (_fx, report) = scan_with(
        vec![],
        vec![],
        ScannerSettings::default(),
        zoom_target(None),
    );
    let settings_key = find(
        &report.items,
        ComponentKind::RegistryKey,
        "hkcu/software/zoom",
    )
    .unwrap();
    assert_eq!(
        settings_key.confidence,
        Confidence::Medium,
        "{:?}",
        settings_key.reasons
    );
    assert!(
        !report.recommended().any(|i| i.id == settings_key.id),
        "medium is never recommended"
    );
    // The uninstall registration still names the publisher: independent evidence.
    let uninstall = find(&report.items, ComponentKind::RegistryKey, "uninstall/zoom").unwrap();
    assert_eq!(uninstall.confidence, Confidence::High);
    assert!(report.stats.medium >= 1 && report.stats.low == 0);
}

#[test]
fn a_pre_cancelled_scan_stops_at_once_and_is_recorded() {
    let fx = Fixture::new(vec![], vec![]);
    zoom_leftovers(&fx);
    let scanner = ScannerService::new(fx.platform.clone(), ScannerSettings::default());
    let flag = Arc::new(AtomicBool::new(true));
    let started = Instant::now();
    let report = scanner
        .scan(
            zoom_target(Some(ZOOM_DIR)),
            &[],
            flag,
            ProgressSender::detached(),
        )
        .unwrap();
    assert!(report.cancelled);
    assert!(report.items.is_empty(), "{:?}", report.items);
    assert!(
        started.elapsed().as_millis() < 2_000,
        "cancellation is honoured between steps"
    );
    let recent = scanner.recent(10).unwrap();
    assert_eq!(
        recent.len(),
        1,
        "the interrupted run is kept for the history"
    );
}

#[test]
fn leftover_targets_follow_history_and_vanished_installations() {
    let fx = Fixture::new(vec![], vec![]);
    let mut app = InstalledApp::new(
        "Gone",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Gone",
        RegRoot::Hklm,
        RegView::System64,
    );
    app.publisher = Some("Gone Inc".into());
    app.install_location = Some(fx.known.program_files.as_ref().unwrap().join("Gone"));
    app.install_type = InstallType::Win32;
    let installed = InstalledApp::new(
        "Still Here",
        r"HKLM\...\Uninstall\Still Here",
        RegRoot::Hklm,
        RegView::System64,
    );
    let scanner = ScannerService::new(fx.platform.clone(), ScannerSettings::default());

    let record = |name: &str, entry_removed: bool, dir_removed: bool| UninstallRecord {
        id: 1,
        app_id: format!("HKLM\\{UNINSTALL}\\{name}"),
        app_name: name.into(),
        publisher: Some(PUBLISHER.into()),
        version: None,
        method: UninstallMethod::Exe,
        quiet: true,
        elevated: false,
        started_at: "2026-12-01T10:00:00Z".into(),
        finished_at: None,
        duration_ms: None,
        exit_code: Some(0),
        status: OperationStatus::Success,
        reboot_required: false,
        registry_entry_removed: entry_removed,
        install_dir_removed: dir_removed,
        verification: String::new(),
        error: None,
        app_trace: None,
        detected_leftovers: 0,
        removed_items: 0,
        quarantined_items: 0,
    };
    let history = vec![
        record("Zoom", true, true),
        record("Zoom", true, true),
        record("Zoom", true, true),
        record("Still Here", false, false),
    ];
    let targets = scanner.leftover_targets(&history, std::slice::from_ref(&installed));
    assert_eq!(
        targets.len(),
        2,
        "one target per application, whatever the number of attempts"
    );
    let zoom = &targets[0];
    assert_eq!(zoom.target.name, "Zoom");
    assert_eq!(
        zoom.reason,
        "uninstalled earlier; check for remaining traces"
    );
    assert!(!zoom.registry_entry_present && !zoom.install_dir_present);
    let still = &targets[1];
    assert_eq!(
        still.reason,
        "uninstaller ran but the application was still registered; an entry with the same name is still installed"
    );
    assert!(still.registry_entry_present);

    // An application whose installation directory vanished is suggested as well.
    let targets = scanner.leftover_targets(&[], &[app, installed]);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].target.name, "Gone");
    assert_eq!(
        targets[0].reason,
        "the installation directory no longer exists"
    );
    assert!(!targets[0].install_dir_present && targets[0].registry_entry_present);
}
