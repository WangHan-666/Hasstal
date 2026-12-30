//! Detection of installed applications through the public service layer, backed by an
//! in-memory registry: every hive and view, duplicate merging, hidden entries, warnings
//! and broken registrations.

mod common;

use common::*;
use deep_uninstaller::models::application::{AppWarning, InstallType};
use deep_uninstaller::services::app_service::{search, AppService};
use deep_uninstaller::windows::registry::{RegRoot, RegValueData as V, RegView};

fn helper_tool(fx: &Fixture) {
    let dir = fx
        .known
        .program_files_x86
        .as_ref()
        .unwrap()
        .join("Helper Tool");
    let uninstaller = dir.join("un.exe");
    touch(&uninstaller);
    fx.registry.seed(
        RegRoot::Hkcu,
        RegView::System64,
        &format!(r"{UNINSTALL}\Helper Tool"),
        vec![
            ("DisplayName", V::String("Helper Tool".into())),
            (
                "UninstallString",
                V::String(uninstaller.to_string_lossy().to_string()),
            ),
            (
                "InstallLocation",
                V::String(dir.to_string_lossy().to_string()),
            ),
        ],
    );
}

#[test]
fn entries_from_every_hive_and_view_are_detected_and_duplicates_merged() {
    let fx = Fixture::new(vec![], vec![]);
    let zoom = seed_zoom(&fx);
    // A less complete duplicate of Zoom (same name, version and command) in the 32-bit view of HKLM.
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System32,
        &format!(r"{UNINSTALL}\Zoom"),
        vec![
            ("DisplayName", V::String("Zoom".into())),
            ("DisplayVersion", V::String("5.17.11".into())),
            (
                "UninstallString",
                V::String(zoom.uninstall_string.clone().unwrap()),
            ),
        ],
    );
    // Same name but another version: a separate installation, kept apart.
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System32,
        &format!(r"{UNINSTALL}\ZoomPrevious"),
        vec![
            ("DisplayName", V::String("Zoom".into())),
            ("DisplayVersion", V::String("4.0.0".into())),
            ("UninstallString", V::String(r#""C:\old\un.exe""#.into())),
        ],
    );
    helper_tool(&fx);
    fx.registry.seed(
        RegRoot::Hkcu,
        RegView::System32,
        &format!(r"{UNINSTALL}\Small Tool"),
        vec![("DisplayName", V::String("Small Tool".into()))],
    );
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &format!(r"{UNINSTALL}\Hidden Helper"),
        vec![
            ("DisplayName", V::String("Hidden Helper".into())),
            ("SystemComponent", V::Dword(1)),
        ],
    );

    let service = AppService::new(fx.platform.clone());
    let result = service.detect(false);
    let names: Vec<String> = result.apps.iter().map(|a| a.name.clone()).collect();
    for expected in ["Zoom", "Helper Tool", "Small Tool"] {
        assert!(
            names.contains(&expected.to_string()),
            "missing {expected} in {names:?}"
        );
    }
    assert!(
        !names.contains(&"Hidden Helper".to_string()),
        "system components stay hidden"
    );
    let zooms: Vec<_> = result.apps.iter().filter(|a| a.name == "Zoom").collect();
    assert_eq!(zooms.len(), 2, "only identical registrations are merged");
    let current = zooms
        .iter()
        .find(|a| a.version.as_deref() == Some("5.17.11"))
        .unwrap();
    assert_eq!(current.hive, RegRoot::Hklm);
    assert_eq!(current.view, RegView::System64);
    assert!(current.publisher.is_some(), "the complete entry survives");
    assert_eq!(result.stats.duplicates_merged, 1, "{:?}", result.stats);
    assert_eq!(result.stats.hidden, 1, "{:?}", result.stats);
    assert!(result.stats.errors.is_empty(), "{:?}", result.stats.errors);

    let helper = result
        .apps
        .iter()
        .find(|a| a.name == "Helper Tool")
        .unwrap();
    assert_eq!(helper.hive, RegRoot::Hkcu);
    assert_eq!(helper.view, RegView::System64);
    assert!(
        !helper.has_warning(AppWarning::UninstallerMissing),
        "the uninstaller exists"
    );

    let small = result.apps.iter().find(|a| a.name == "Small Tool").unwrap();
    assert_eq!(small.view, RegView::System32);
    assert!(small.has_warning(AppWarning::NoUninstaller));
    assert!(!small.is_uninstallable());

    let shown = service.detect(true);
    assert!(
        shown.apps.iter().any(|a| a.name == "Hidden Helper"),
        "hidden entries appear on request"
    );

    // `detect` is read-only; `refresh` additionally replaces the snapshot the scanner
    // uses to know the other installed applications.
    let stored = |hidden| {
        fx.platform
            .database
            .with(|conn| deep_uninstaller::database::repository::apps::list(conn, hidden))
            .unwrap()
            .len()
    };
    assert_eq!(stored(false), 0, "detection alone writes nothing");
    let refreshed = service.refresh(false).unwrap();
    assert_eq!(refreshed.apps.len(), result.apps.len());
    assert_eq!(stored(false), result.apps.len());
    assert_eq!(
        stored(true),
        result.apps.len(),
        "hidden entries are not part of the snapshot"
    );
    assert!(service.snapshot_time().unwrap().is_some());
    let snapshot = service.snapshot(false).unwrap();
    assert_eq!(snapshot.len(), result.apps.len());
}

#[test]
fn warnings_and_types_follow_the_registered_entry() {
    let fx = Fixture::new(vec![], vec![]);
    let key = |leaf: &str| format!(r"{UNINSTALL}\{leaf}");
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &key("Product"),
        vec![
            ("DisplayName", V::String("Product".into())),
            (
                "UninstallString",
                V::String(format!("MsiExec.exe /X{CODE}")),
            ),
            ("WindowsInstaller", V::Dword(1)),
        ],
    );
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &key("Old"),
        vec![
            ("DisplayName", V::String("Old App".into())),
            (
                "UninstallString",
                V::String(r#""C:\missing\un.exe""#.to_string()),
            ),
            ("InstallLocation", V::String(r"C:\missing".to_string())),
        ],
    );
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &key("Redist"),
        vec![
            (
                "DisplayName",
                V::String("Microsoft Visual C++ 2015-2022 Redistributable (x64)".into()),
            ),
            (
                "UninstallString",
                V::String(format!("MsiExec.exe /X{CODE}")),
            ),
            ("WindowsInstaller", V::Dword(1)),
        ],
    );
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &key("Script"),
        vec![
            ("DisplayName", V::String("Scripted".into())),
            (
                "UninstallString",
                V::String(r#"rundll32.exe "C:\missing\lib.dll",Entry"#.to_string()),
            ),
        ],
    );
    let apps = AppService::new(fx.platform.clone()).detect(false).apps;
    let find = |name: &str| {
        apps.iter()
            .find(|a| a.name == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    };

    let product = find("Product");
    assert_eq!(product.install_type, InstallType::Msi);
    assert_eq!(product.msi_product_code.as_deref(), Some(CODE));
    assert!(product.is_uninstallable());

    // A missing uninstaller file is a warning, not a blocking one: the launch is
    // refused by the plan, which never trusts a path that does not exist.
    let old = find("Old App");
    assert!(old.has_warning(AppWarning::UninstallerMissing));
    assert!(old.has_warning(AppWarning::InstallDirMissing));
    let plan = deep_uninstaller::core::uninstall::plan_uninstall(
        old,
        &deep_uninstaller::core::uninstall::UninstallOptions::default(),
    );
    assert!(!plan.is_runnable());
    assert!(
        plan.blocked_reason
            .as_deref()
            .unwrap()
            .contains("does not exist"),
        "{}",
        plan.blocked_reason.unwrap()
    );

    let redist = find("Microsoft Visual C++ 2015-2022 Redistributable (x64)");
    assert!(
        redist.has_warning(AppWarning::SharedRuntime),
        "runtimes are flagged"
    );

    // Scripted uninstall commands are detected like any other entry; whether they may run
    // is decided by the uninstall plan (see `uninstall_flow.rs`), not by detection.
    assert_eq!(
        find("Scripted").uninstall_string.as_deref(),
        Some(r#"rundll32.exe "C:\missing\lib.dll",Entry"#)
    );

    // Search is case-insensitive over names and publishers.
    assert_eq!(search(&apps, "redistributable").len(), 1);
    assert_eq!(search(&apps, "OLD").len(), 1);
    assert!(search(&apps, "nothing here").is_empty());
}

#[test]
fn broken_registrations_are_listed_as_orphans_only_when_targets_are_gone() {
    let fx = Fixture::new(vec![], vec![]);
    seed_zoom(&fx);
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &format!(r"{UNINSTALL}\Ghost"),
        vec![
            ("DisplayName", V::String("Ghost".into())),
            (
                "UninstallString",
                V::String(r#""C:\gone\un.exe""#.to_string()),
            ),
            ("InstallLocation", V::String(r"C:\gone".to_string())),
        ],
    );
    let orphans = AppService::new(fx.platform.clone()).orphan_entries();
    assert_eq!(orphans.len(), 1, "{:?}", orphans);
    assert_eq!(orphans[0].display_name, "Ghost");
    assert!(
        orphans[0].reason.contains("no longer exist"),
        "{}",
        orphans[0].reason
    );
    assert!(!orphans[0].is_msi);
    // Entries with a WindowsInstaller flag are never offered as orphans.
    fx.registry.seed(
        RegRoot::Hklm,
        RegView::System64,
        &format!(r"{UNINSTALL}\GhostMsi"),
        vec![
            ("DisplayName", V::String("Ghost Msi".into())),
            (
                "UninstallString",
                V::String(format!("MsiExec.exe /X{CODE}")),
            ),
            ("WindowsInstaller", V::Dword(1)),
        ],
    );
    let orphans = AppService::new(fx.platform.clone()).orphan_entries();
    assert_eq!(
        orphans.len(),
        1,
        "MSI products belong to the Windows Installer database"
    );
}
