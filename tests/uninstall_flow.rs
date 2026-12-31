//! End-to-end uninstall flows through the uninstall service with a fake launcher that
//! plays the vendor's uninstaller: verification of what really happened, leftover scan,
//! history, refused launches, MSI/MSIX command lines and sequential bulk uninstall.

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use common::*;
use deep_uninstaller::core::bulk_uninstall::{BulkItem, BulkState};
use deep_uninstaller::core::uninstall::{CommandTrust, UninstallOptions, Verdict};
use deep_uninstaller::models::application::{AppWarning, InstallType, InstalledApp};
use deep_uninstaller::models::history::{OperationStatus, UninstallMethod};
use deep_uninstaller::models::scan_result::{ComponentKind, Confidence, ScanReport};
use deep_uninstaller::services::history_service::HistoryService;
use deep_uninstaller::services::task::ProgressSender;
use deep_uninstaller::services::uninstall_service::UninstallService;
use deep_uninstaller::utils::Error;
use deep_uninstaller::windows::processes::{LaunchSpec, ProcessLauncher};
use deep_uninstaller::windows::registry::{RegRoot, RegValueData as V, RegView, Registry};

const PACKAGE: &str = "Zoom.Zoom_5.17.11.0_x64__abc";

fn app_dir(fx: &Fixture, name: &str) -> PathBuf {
    fx.known.program_files.as_ref().unwrap().join(name)
}

fn key(name: &str) -> String {
    format!(r"{UNINSTALL}\{name}")
}

/// Registers `name` as a machine-wide Win32 application with files and an uninstaller.
fn registered_app(fx: &Fixture, name: &str) -> InstalledApp {
    let mut app = InstalledApp::new(
        name,
        format!(r"HKLM\{}", key(name)),
        RegRoot::Hklm,
        RegView::System64,
    );
    app.publisher = Some("Vendor".into());
    let dir = app_dir(fx, name);
    app.install_location = Some(dir.clone());
    let command = format!("\"{}\"", dir.join("uninstaller.exe").display());
    app.uninstall_string = Some(command.clone());
    app.install_type = InstallType::Win32;
    touch(&dir.join("app.exe"));
    touch(&dir.join("uninstaller.exe"));
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &key(name),
        vec![
            ("DisplayName", V::String(name.into())),
            ("Publisher", V::String("Vendor".into())),
            (
                "InstallLocation",
                V::String(dir.to_string_lossy().to_string()),
            ),
            ("UninstallString", V::String(command)),
        ],
    );
    app
}

/// Traces that survive an uninstall: a roaming folder and a settings key.
fn leftover_traces(fx: &Fixture, name: &str) {
    touch(
        &fx.known
            .app_data_roaming
            .as_ref()
            .unwrap()
            .join(name)
            .join("settings.ini"),
    );
    fx.registry.seed(
        RegRoot::Hkcu,
        RegView::System64,
        &format!(r"SOFTWARE\{name}"),
        // Real uninstaller traces point at the installation directory itself, so the
        // scanner can corroborate the key against the registered install location.
        vec![(
            "InstallDir",
            V::String(app_dir(fx, name).to_string_lossy().to_string()),
        )],
    );
}

fn find_directory(report: &ScanReport, name: &str) -> bool {
    report.items.iter().any(|i| {
        i.kind == ComponentKind::Directory
            && i.location
                .to_lowercase()
                .replace('\\', "/")
                .ends_with(&format!("/{name}").to_lowercase())
    })
}

type AppPaths = Vec<(String, PathBuf)>;

/// A launcher playing vendor uninstallers: those in `removes` behave (registration and
/// folder are removed), those in `keeps` run but remove nothing. `on_launch` is called
/// for every launch before the "uninstaller" acts.
fn vendor_launcher(
    fx: &Fixture,
    removes: &[&str],
    keeps: &[&str],
    on_launch: impl Fn() + Send + Sync + 'static,
) -> FakeLauncher {
    let paths =
        |names: &[&str]| -> AppPaths { names.iter().map(|n| (key(n), app_dir(fx, n))).collect() };
    let removes = paths(removes);
    let keeps = paths(keeps);
    let registry = fx.registry.clone();
    FakeLauncher::with(Arc::new(move |spec: &LaunchSpec| {
        on_launch();
        let program = spec.program.to_string_lossy().to_string();
        let inside = |dir: &PathBuf| program.starts_with(&*dir.to_string_lossy());
        if let Some((key, dir)) = removes.iter().find(|(_, dir)| inside(dir)) {
            registry.delete_key(RegRoot::Hklm, key, RegView::System64)?;
            std::fs::remove_dir_all(dir)?;
            return Ok(());
        }
        if keeps.iter().any(|(_, dir)| inside(dir)) {
            return Ok(());
        }
        Err(Error::validation(format!("unexpected program {program}")))
    }))
}

fn service_with(fx: &Fixture, launcher: Arc<dyn ProcessLauncher>) -> UninstallService {
    UninstallService {
        launcher,
        timeout: TIMEOUT,
        ..UninstallService::new(fx.platform.clone())
    }
}

fn run(
    service: &UninstallService,
    app: &InstalledApp,
    options: &UninstallOptions,
) -> deep_uninstaller::services::uninstall_service::UninstallOutcome {
    service
        .uninstall(app, options, cancel(), ProgressSender::detached())
        .unwrap()
}

#[test]
fn a_successful_uninstall_is_verified_by_the_system_state_and_scanned_for_leftovers() {
    let fx = Fixture::new(vec![], vec![]);
    let app = registered_app(&fx, "Zoom");
    leftover_traces(&fx, "Zoom");
    let launcher = Arc::new(vendor_launcher(&fx, &["Zoom"], &[], || {}));
    let service = service_with(&fx, launcher.clone());
    assert!(
        service.running_for(&app).is_empty(),
        "nothing runs from the folder in the test"
    );

    let plan = UninstallService::plan(&app, &UninstallOptions::default());
    assert!(plan.is_runnable(), "{:?}", plan.blocked_reason);
    assert_eq!(plan.method, UninstallMethod::Exe);
    assert!(plan.program.ends_with("uninstaller.exe"));
    assert!(
        plan.warnings.iter().any(|w| w.contains("administrator")),
        "machine-wide installation: a note about rights is expected"
    );

    let outcome = run(&service, &app, &UninstallOptions::default());
    assert_eq!(
        launcher.calls().len(),
        1,
        "the uninstaller was launched exactly once"
    );
    assert!(
        launcher.calls()[0].ends_with("uninstaller.exe"),
        "{}",
        launcher.calls()[0]
    );
    assert_eq!(outcome.record.status, OperationStatus::Success);
    assert_eq!(outcome.record.exit_code, Some(0));
    assert_eq!(outcome.record.method, UninstallMethod::Exe);
    assert_eq!(outcome.record.error, None);
    assert_eq!(outcome.verification.verdict, Verdict::Removed);
    assert_eq!(
        outcome.verification.summary,
        "the uninstall entry and the installation directory are gone"
    );
    assert!(outcome.record.registry_entry_removed && outcome.record.install_dir_removed);
    assert!(outcome.removed());
    assert!(outcome.record.finished_at.is_some() && outcome.record.duration_ms.is_some());
    assert!(
        outcome.record.app_trace.is_some(),
        "the application snapshot is kept for later scans"
    );
    assert!(!app_dir(&fx, "Zoom").exists());
    assert_eq!(
        outcome.log_file, None,
        "exe uninstallers produce no log unless the vendor does"
    );

    let leftovers = outcome
        .leftovers
        .as_ref()
        .expect("a leftover scan follows the uninstall");
    assert!(
        find_directory(leftovers, "Zoom"),
        "the roaming folder was found: {:?}",
        leftovers.items
    );
    let key_item = leftovers
        .items
        .iter()
        .find(|i| i.kind == ComponentKind::RegistryKey && i.location.ends_with(r"SOFTWARE\Zoom"))
        .expect("the settings key was found");
    // The key's InstallDir value points into the registered installation directory,
    // which corroborates the exact name match on every platform.
    assert_eq!(
        key_item.confidence,
        Confidence::High,
        "{:?}",
        key_item.reasons
    );
    assert!(
        leftovers
            .items
            .iter()
            .all(|i| !i.location.contains("uninstaller.exe")),
        "nothing references the folder that was removed"
    );

    let history = HistoryService::new(fx.platform.clone());
    let records = history.uninstalls(10).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].app_name, "Zoom");
    assert_eq!(records[0].status, OperationStatus::Success);
    assert_eq!(records[0].method, UninstallMethod::Exe);
    assert_eq!(
        records[0].detected_leftovers as usize,
        leftovers.items.len()
    );
    assert_eq!(records[0].verification, outcome.verification.summary);
    assert_eq!(records[0].app_trace, outcome.record.app_trace);
    let stats = history.stats().unwrap();
    assert_eq!(stats.uninstall_count, 1);
    assert!(stats.last_activity.is_some());
    let activities = history.activities(10).unwrap();
    assert!(
        activities.iter().any(|a| a.title.contains("Zoom")),
        "{activities:?}"
    );
    let scans = history.scans(10).unwrap();
    assert_eq!(scans.len(), 1, "the leftover scan is stored");
    assert_eq!(scans[0].target_name, "Zoom");
}

#[test]
fn an_uninstaller_that_fails_is_never_reported_as_success() {
    let fx = Fixture::new(vec![], vec![]);
    let app = registered_app(&fx, "Zoom");
    // A code a Unix shell can represent too (exit codes are 8 bits wide there).
    const FAILING_CODE: i32 = 3;
    let failing = Arc::new(FailingLauncher {
        code: FAILING_CODE,
        calls: Mutex::new(0),
    });
    let service = service_with(&fx, failing.clone());
    let outcome = run(&service, &app, &UninstallOptions::default());

    assert_eq!(*failing.calls.lock().unwrap(), 1);
    assert_eq!(outcome.record.status, OperationStatus::Failed);
    assert_eq!(outcome.record.exit_code, Some(FAILING_CODE));
    assert_eq!(outcome.verification.verdict, Verdict::StillPresent);
    assert_eq!(outcome.verification.registry_entry_present, Some(true));
    assert_eq!(outcome.verification.install_dir_present, Some(true));
    assert_eq!(
        outcome.verification.summary,
        "the uninstall entry is still registered"
    );
    assert!(!outcome.record.registry_entry_removed && !outcome.record.install_dir_removed);
    assert!(
        !outcome.removed(),
        "launching an uninstaller is not removing an application"
    );
    assert!(outcome.record.error.is_some(), "the exit code is explained");
    assert!(app_dir(&fx, "Zoom").exists());
    assert!(fx
        .registry
        .contains(RegRoot::Hklm, RegView::System64, &key("Zoom")));
    assert!(
        outcome.leftovers.is_some(),
        "a failed run is still scanned: partial removals leave traces"
    );

    // An uninstaller that "succeeds" (exit code 0) but leaves everything in place is a failure too.
    let app = registered_app(&fx, "Liar");
    let launcher = Arc::new(vendor_launcher(&fx, &[], &["Liar"], || {}));
    let service = service_with(&fx, launcher);
    let outcome = run(&service, &app, &UninstallOptions::default());
    assert_eq!(outcome.record.exit_code, Some(0));
    assert_eq!(
        outcome.record.status,
        OperationStatus::Failed,
        "exit code 0 alone proves nothing"
    );
    assert_eq!(outcome.verification.verdict, Verdict::StillPresent);
    assert!(app_dir(&fx, "Liar").exists());

    let records = HistoryService::new(fx.platform.clone())
        .uninstalls(10)
        .unwrap();
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|r| r.status == OperationStatus::Failed));
    assert_eq!(
        records
            .iter()
            .filter(|r| r.exit_code == Some(FAILING_CODE))
            .count(),
        1
    );
}

#[test]
fn unusable_commands_are_refused_before_anything_is_launched() {
    let fx = Fixture::new(vec![], vec![]);
    let launcher = Arc::new(FakeLauncher::new());
    let service = service_with(&fx, launcher.clone());
    let refused = |app: &InstalledApp, expected: &str| {
        let plan = UninstallService::plan(app, &UninstallOptions::default());
        assert!(!plan.is_runnable());
        let reason = plan.blocked_reason.as_deref().unwrap();
        assert!(reason.contains(expected), "{reason}");
        let error = service
            .uninstall(
                app,
                &UninstallOptions::default(),
                cancel(),
                ProgressSender::detached(),
            )
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{error}");
    };

    // A scripted uninstall command (rundll32) is unusual and needs an explicit confirmation;
    // here its library does not even exist, so no confirmation can make it run.
    let mut scripted = registered_app(&fx, "Scripted");
    scripted.uninstall_string =
        Some(r#"rundll32.exe "C:\Program Files\Scripted\lib.dll",Entry"#.into());
    refused(&scripted, "does not exist");
    let reviewed = UninstallOptions {
        allow_needs_review: true,
        ..UninstallOptions::default()
    };
    let plan = UninstallService::plan(&scripted, &reviewed);
    assert!(!plan.is_runnable(), "{:?}", plan.blocked_reason);
    assert!(matches!(
        plan.trust,
        CommandTrust::Untrusted | CommandTrust::NeedsReview
    ));

    // The installer flags the entry as not removable.
    let mut no_remove = registered_app(&fx, "NoRemove");
    no_remove.warnings.push(AppWarning::NoRemove);
    refused(&no_remove, "not removable");

    // The uninstaller file is missing.
    let missing = registered_app(&fx, "Missing");
    std::fs::remove_file(app_dir(&fx, "Missing").join("uninstaller.exe")).unwrap();
    refused(&missing, "does not exist");

    assert!(launcher.calls().is_empty(), "nothing was launched");
    assert!(
        HistoryService::new(fx.platform.clone())
            .uninstalls(10)
            .unwrap()
            .is_empty(),
        "refusals are not history"
    );
}

#[test]
fn msi_and_msix_products_are_removed_through_windows_with_rebuilt_commands() {
    let fx = Fixture::new(vec![], vec![]);
    let mut msi = InstalledApp::new(
        "Product",
        format!(r"HKLM\{UNINSTALL}\Product"),
        RegRoot::Hklm,
        RegView::System64,
    );
    msi.uninstall_string = Some(format!("MsiExec.exe /I{CODE}"));
    msi.msi_product_code = Some(CODE.into());
    msi.install_type = InstallType::Msi;
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &format!(r"{UNINSTALL}\Product"),
        vec![
            ("DisplayName", V::String("Product".into())),
            (
                "UninstallString",
                V::String(format!("MsiExec.exe /I{CODE}")),
            ),
            ("WindowsInstaller", V::Dword(1)),
        ],
    );

    let plan = UninstallService::plan(&msi, &UninstallOptions::default());
    assert!(plan.is_runnable(), "{:?}", plan.blocked_reason);
    assert_eq!(plan.method, UninstallMethod::Msi);
    assert!(plan.program.ends_with("msiexec.exe"), "{}", plan.program);
    assert_eq!(
        plan.args,
        vec!["/x", CODE, "/passive", "/norestart"],
        "the command is rebuilt from the product code, never copied"
    );
    assert!(
        !plan.needs_elevation,
        "a visible MSI uninstall asks Windows itself"
    );

    let quiet = UninstallOptions {
        quiet: true,
        ..UninstallOptions::default()
    };
    let plan = UninstallService::plan(&msi, &quiet);
    assert_eq!(plan.args, vec!["/x", CODE, "/quiet", "/norestart"]);
    assert!(
        plan.needs_elevation,
        "a quiet machine-wide MSI removal needs administrator rights"
    );
    let log_dir = fx.dir.path().join("logs");
    let plan = UninstallService::plan(
        &msi,
        &UninstallOptions {
            log_dir: Some(log_dir.clone()),
            ..quiet.clone()
        },
    );
    assert_eq!(plan.args.len(), 6);
    assert_eq!(plan.args[4], "/l*v");
    let log = plan.log_file.as_deref().unwrap();
    assert!(
        log.starts_with(&*log_dir.to_string_lossy()) && log.ends_with(".log"),
        "{log}"
    );

    let mut malformed = msi.clone();
    malformed.msi_product_code = Some("{NOT-A-CODE}".into());
    let plan = UninstallService::plan(&malformed, &UninstallOptions::default());
    assert!(
        !plan.is_runnable()
            && plan
                .blocked_reason
                .as_deref()
                .unwrap()
                .contains("malformed")
    );

    // The MSI launch goes to msiexec.exe with the rebuilt arguments.
    let launcher = Arc::new(FakeLauncher::new());
    let service = service_with(&fx, launcher.clone());
    let outcome = run(&service, &msi, &UninstallOptions::default());
    assert_eq!(outcome.record.method, UninstallMethod::Msi);
    let calls = launcher.calls();
    assert_eq!(calls.len(), 1);
    assert!(
        calls[0].contains("msiexec.exe")
            && calls[0].contains("/x")
            && calls[0].contains("/passive"),
        "{}",
        calls[0]
    );
    assert_eq!(
        outcome.record.status,
        OperationStatus::Failed,
        "the fake msiexec removed nothing: the entry is still registered"
    );
    assert_eq!(outcome.verification.verdict, Verdict::StillPresent);
    assert_eq!(
        outcome.verification.summary,
        "the uninstall entry is still registered"
    );

    // MSIX: delegated to the Remove-AppxPackage cmdlet with a validated package name.
    let mut msix = InstalledApp::new(
        "Packaged",
        format!("msix:{PACKAGE}"),
        RegRoot::Hklm,
        RegView::System64,
    );
    msix.package_full_name = Some(PACKAGE.into());
    msix.install_type = InstallType::Msix;
    let plan = UninstallService::plan(&msix, &UninstallOptions::default());
    assert!(plan.is_runnable(), "{:?}", plan.blocked_reason);
    assert_eq!(plan.method, UninstallMethod::Msix);
    assert!(plan.program.ends_with("powershell.exe"), "{}", plan.program);
    assert_eq!(
        plan.args,
        vec![
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Remove-AppxPackage -Package Zoom.Zoom_5.17.11.0_x64__abc -ErrorAction Stop"
        ]
    );
    assert!(plan.hide_window);
    let outcome = run(&service, &msix, &UninstallOptions::default());
    assert_eq!(outcome.record.method, UninstallMethod::Msix);
    assert_eq!(
        outcome.verification.verdict,
        Verdict::Unknown,
        "a package has neither registration nor folder here"
    );
    let calls = launcher.calls();
    assert_eq!(calls.len(), 2);
    assert!(
        calls[1].contains("powershell.exe")
            && calls[1].contains("Remove-AppxPackage -Package Zoom.Zoom"),
        "{}",
        calls[1]
    );

    let mut broken = msix.clone();
    broken.package_full_name = Some("Zoom.Zoom_5.17_x64__abc".into());
    let plan = UninstallService::plan(&broken, &UninstallOptions::default());
    assert!(!plan.is_runnable() && plan.blocked_reason.as_deref().unwrap().contains("package"));
}

#[test]
fn bulk_uninstall_runs_one_application_after_another_and_records_every_outcome() {
    let fx = Fixture::new(vec![], vec![]);
    let apps = ["Zoom", "Broken", "Tool"].map(|name| registered_app(&fx, name));
    for name in ["Zoom", "Broken", "Tool"] {
        leftover_traces(&fx, name);
    }
    let launcher = Arc::new(vendor_launcher(&fx, &["Zoom", "Tool"], &["Broken"], || {}));
    let service = service_with(&fx, launcher.clone());
    let mut items: Vec<BulkItem> = apps.clone().iter().cloned().map(BulkItem::new).collect();
    let seen = Mutex::new(Vec::<(String, BulkState)>::new());
    let results = service
        .bulk_observed(
            &mut items,
            &UninstallOptions::default(),
            cancel(),
            ProgressSender::detached(),
            &|item| {
                seen.lock()
                    .unwrap()
                    .push((item.app.name.clone(), item.state))
            },
        )
        .unwrap();

    let calls = launcher.calls();
    assert_eq!(
        calls.len(),
        3,
        "every application was attempted, one at a time: {calls:?}"
    );
    assert!(
        calls.iter().all(|c| c.ends_with("uninstaller.exe")),
        "{calls:?}"
    );
    assert_eq!(items[0].state, BulkState::Succeeded);
    assert_eq!(
        items[1].state,
        BulkState::Failed,
        "its uninstaller removed nothing"
    );
    assert_eq!(
        items[2].state,
        BulkState::Succeeded,
        "the queue goes on after a failure"
    );
    assert_eq!(
        items[1].verification.as_ref().unwrap().verdict,
        Verdict::StillPresent
    );
    assert!(items.iter().all(|i| i.started_at.is_some()));
    assert_eq!(results.len(), 3);
    assert!(
        results[0].1.is_some() && results[2].1.is_some(),
        "successful removals are scanned"
    );
    assert_eq!(results[1].0.status, OperationStatus::Failed);

    // The observer is notified when an application starts and when it ends.
    let seen = seen.into_inner().unwrap();
    assert_eq!(seen.len(), 6, "{seen:?}");
    for (name, state) in [
        ("Zoom", BulkState::Succeeded),
        ("Broken", BulkState::Failed),
        ("Tool", BulkState::Succeeded),
    ] {
        let positions: Vec<usize> = seen
            .iter()
            .enumerate()
            .filter(|(_, (n, _))| n == name)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(positions.len(), 2, "{name} started and ended");
        assert_eq!(seen[positions[0]].1, BulkState::Running);
        assert_eq!(seen[positions[1]].1, state);
    }
    assert_eq!(
        seen.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        vec!["Zoom", "Zoom", "Broken", "Broken", "Tool", "Tool"],
        "strictly sequential"
    );

    let records = HistoryService::new(fx.platform.clone())
        .uninstalls(10)
        .unwrap();
    assert_eq!(records.len(), 3, "every attempt is part of the history");
    let failed: Vec<_> = records
        .iter()
        .filter(|r| r.status == OperationStatus::Failed)
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].app_name, "Broken");
    assert!(
        records[0].detected_leftovers > 0,
        "the last application (Tool) was scanned"
    );
    assert!(!app_dir(&fx, "Zoom").exists() && !app_dir(&fx, "Tool").exists());
    assert!(app_dir(&fx, "Broken").exists());
    assert_eq!(
        HistoryService::new(fx.platform.clone())
            .scans(10)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn bulk_uninstall_stops_at_cancellation_and_skips_the_rest() {
    let fx = Fixture::new(vec![], vec![]);
    let apps = ["First", "Second", "Third"].map(|name| registered_app(&fx, name));
    let flag = Arc::new(AtomicBool::new(false));
    // The "uninstaller" of First asks for cancellation after it ran.
    let launcher = {
        let registry = fx.registry.clone();
        let flag = flag.clone();
        let dir = app_dir(&fx, "First");
        FakeLauncher::with(Arc::new(move |_spec: &LaunchSpec| {
            registry.delete_key(RegRoot::Hklm, &key("First"), RegView::System64)?;
            std::fs::remove_dir_all(&dir)?;
            flag.store(true, Ordering::Relaxed);
            Ok(())
        }))
    };
    let launcher = Arc::new(launcher);
    let service = service_with(&fx, launcher.clone());
    let mut items: Vec<BulkItem> = apps.iter().cloned().map(BulkItem::new).collect();
    let results = service
        .bulk(
            &mut items,
            &UninstallOptions::default(),
            flag.clone(),
            ProgressSender::detached(),
        )
        .unwrap();

    assert_eq!(
        launcher.calls().len(),
        1,
        "nothing was launched after the cancellation"
    );
    assert_eq!(items[0].state, BulkState::Succeeded);
    assert_eq!(items[1].state, BulkState::Cancelled);
    assert_eq!(items[2].state, BulkState::Cancelled);
    for name in ["Second", "Third"] {
        assert!(app_dir(&fx, name).exists());
        assert!(fx
            .registry
            .contains(RegRoot::Hklm, RegView::System64, &key(name)));
    }
    assert_eq!(results.len(), 3);
    let records = HistoryService::new(fx.platform.clone())
        .uninstalls(10)
        .unwrap();
    assert_eq!(
        records.len(),
        3,
        "skipped applications are recorded as cancelled"
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r.status == OperationStatus::Cancelled)
            .count(),
        2
    );
}

#[test]
fn a_cancelled_call_before_the_start_launches_nothing() {
    let fx = Fixture::new(vec![], vec![]);
    let app = registered_app(&fx, "Zoom");
    let launcher = Arc::new(FakeLauncher::new());
    let service = service_with(&fx, launcher.clone());
    let error = service
        .uninstall(
            &app,
            &UninstallOptions::default(),
            Arc::new(AtomicBool::new(true)),
            ProgressSender::detached(),
        )
        .unwrap_err();
    assert!(matches!(error, Error::Cancelled), "{error}");
    assert!(launcher.calls().is_empty());
    assert!(HistoryService::new(fx.platform.clone())
        .uninstalls(10)
        .unwrap()
        .is_empty());
}
