//! Safety policy through its public API: protected locations, confidence gates, registry
//! rules, path validation and component protection. The policy only evaluates; the one
//! test that needs files builds a temporary tree.

use deep_uninstaller::core::safety::SafetyPolicy;
use deep_uninstaller::models::scan_result::{
    ComponentKind, Confidence, Evidence, ScanItem, Signal,
};
use deep_uninstaller::models::settings::CleanupSettings;
use deep_uninstaller::utils::validator;
use deep_uninstaller::windows::filesystem::KnownPaths;
use deep_uninstaller::windows::registry::{RegRoot, RegView};
use deep_uninstaller::windows::scheduled_tasks::TaskInfo;
use deep_uninstaller::windows::services::{ServiceInfo, ServiceStartType, ServiceState};
use deep_uninstaller::windows::startup::StartupEntry;

const GUID: &str = "{01234567-89AB-CDEF-0123-456789ABCDEF}";
const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

fn fs_item(kind: ComponentKind, location: &str, confidence: Confidence) -> ScanItem {
    let mut item = ScanItem::new(
        kind,
        deep_uninstaller::utils::winpath::file_name(location),
        location,
    );
    item.confidence = confidence;
    item.evidence = vec![Evidence {
        signal: Signal::NameExact,
        detail: "test".into(),
    }];
    item.size = Some(6);
    item
}

fn reg_item(
    kind: ComponentKind,
    location: &str,
    confidence: Confidence,
    signal: Signal,
) -> ScanItem {
    let mut item = ScanItem::new(kind, "Zoom", location);
    item.confidence = confidence;
    item.evidence = vec![Evidence {
        signal,
        detail: "test".into(),
    }];
    item
}

fn service(name: &str, binary: &str, start_type: ServiceStartType) -> ServiceInfo {
    ServiceInfo {
        name: name.into(),
        display_name: name.into(),
        raw_binary_path: Some(binary.into()),
        binary_path: Some(binary.into()),
        arguments: None,
        state: ServiceState::Running,
        start_type,
        account: None,
    }
}

fn task(path: &str, executable: &str) -> TaskInfo {
    TaskInfo {
        name: "Task".into(),
        path: path.into(),
        enabled: true,
        state: "Ready".into(),
        executable: Some(executable.into()),
        arguments: None,
        working_directory: None,
        author: None,
        description: None,
    }
}

#[test]
fn windows_system_and_shared_locations_are_never_removed() {
    let policy = SafetyPolicy::new(
        &KnownPaths::windows_layout(),
        false,
        &CleanupSettings::default(),
    );
    let refused = |kind: ComponentKind, location: &str| {
        let check = policy.check_filesystem(&fs_item(kind, location, Confidence::High));
        assert!(!check.allowed, "{location} must never be removed");
        assert!(!check.reasons.is_empty(), "{location} needs a reason");
    };
    refused(
        ComponentKind::File,
        r"C:\Windows\System32\drivers\etc\hosts",
    );
    refused(ComponentKind::Directory, r"C:\Windows");
    refused(ComponentKind::Directory, r"C:\Windows\Temp\Zoom");
    refused(ComponentKind::Directory, r"C:\");
    refused(ComponentKind::Directory, r"C:\Program Files");
    refused(ComponentKind::Directory, r"C:\Program Files (x86)");
    refused(ComponentKind::Directory, r"C:\ProgramData");
    refused(ComponentKind::Directory, r"C:\Users\user");
    refused(
        ComponentKind::Directory,
        r"C:\Program Files\Common Files\Zoom",
    );
    refused(ComponentKind::Directory, r"C:\Program Files\dotnet");
    refused(
        ComponentKind::Directory,
        r"C:\ProgramData\Microsoft\Windows\ZoomCache",
    );
    refused(ComponentKind::File, r"C:\Program Files\Zoom\pagefile.sys");
    refused(ComponentKind::File, r"C:\Users\user\NTUSER.DAT");

    for allowed in [
        r"C:\Program Files\Zoom",
        r"C:\Program Files\Zoom\bin",
        r"C:\Users\user\AppData\Roaming\Zoom",
        r"C:\ProgramData\Zoom",
    ] {
        let check = policy.check_filesystem(&fs_item(
            ComponentKind::Directory,
            allowed,
            Confidence::High,
        ));
        assert!(check.allowed, "{allowed}: {:?}", check.reasons);
    }
}

#[test]
fn confidence_gates_and_elevation_flags() {
    let roaming = r"C:\Users\user\AppData\Roaming\Zoom";
    let policy = SafetyPolicy::new(
        &KnownPaths::windows_layout(),
        false,
        &CleanupSettings::default(),
    );
    assert!(
        !policy
            .check_filesystem(&fs_item(ComponentKind::Directory, roaming, Confidence::Low))
            .allowed
    );
    assert!(
        policy
            .check_filesystem(&fs_item(
                ComponentKind::Directory,
                roaming,
                Confidence::Medium
            ))
            .allowed,
        "medium is accepted with quarantine enabled"
    );
    let check = policy.check_filesystem(&fs_item(
        ComponentKind::Directory,
        roaming,
        Confidence::High,
    ));
    assert!(
        check.allowed && !check.requires_admin,
        "per-user locations need no administrator"
    );

    let strict = CleanupSettings {
        quarantine_enabled: false,
        ..CleanupSettings::default()
    };
    let policy = SafetyPolicy::new(&KnownPaths::windows_layout(), false, &strict);
    assert!(
        !policy
            .check_filesystem(&fs_item(
                ComponentKind::Directory,
                roaming,
                Confidence::Medium
            ))
            .allowed,
        "without quarantine medium is refused"
    );

    // A shared item (several installed applications match) is refused whatever the confidence.
    let mut shared = fs_item(ComponentKind::Directory, roaming, Confidence::High);
    shared.ambiguous = true;
    let policy = SafetyPolicy::new(
        &KnownPaths::windows_layout(),
        false,
        &CleanupSettings::default(),
    );
    assert!(!policy.check_filesystem(&shared).allowed);

    // Outside the standard locations only structurally proven items pass.
    assert!(
        policy
            .check_filesystem(&fs_item(
                ComponentKind::Directory,
                r"C:\Tools\Zoom",
                Confidence::High
            ))
            .allowed
    );
    assert!(
        !policy
            .check_filesystem(&fs_item(
                ComponentKind::Directory,
                r"C:\Tools\Zoom",
                Confidence::Medium
            ))
            .allowed
    );

    // Personal folders hold user data: medium is not enough.
    assert!(
        !policy
            .check_filesystem(&fs_item(
                ComponentKind::Directory,
                r"C:\Users\user\Documents\Zoom",
                Confidence::Medium
            ))
            .allowed
    );
    assert!(
        policy
            .check_filesystem(&fs_item(
                ComponentKind::Directory,
                r"C:\Users\user\Documents\Zoom",
                Confidence::High
            ))
            .allowed
    );

    // Machine-wide locations are allowed but flagged as needing administrator rights.
    let program = r"C:\Program Files\Zoom\cache";
    let check = SafetyPolicy::new(
        &KnownPaths::windows_layout(),
        false,
        &CleanupSettings::default(),
    )
    .check_filesystem(&fs_item(
        ComponentKind::Directory,
        program,
        Confidence::High,
    ));
    assert!(check.allowed && check.requires_admin);
    let check = SafetyPolicy::new(
        &KnownPaths::windows_layout(),
        true,
        &CleanupSettings::default(),
    )
    .check_filesystem(&fs_item(
        ComponentKind::Directory,
        program,
        Confidence::High,
    ));
    assert!(check.allowed && !check.requires_admin);
}

#[test]
fn registry_rules_refuse_system_keys_and_unproven_registrations() {
    use validator::{validate_registry_path, validate_registry_value_removal};
    assert!(validate_registry_path(RegRoot::Hkcu, r"SOFTWARE\Zoom").is_ok());
    assert!(
        validate_registry_path(RegRoot::Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion")
            .is_err(),
        "Microsoft keys are never deleted"
    );
    assert!(
        validate_registry_path(RegRoot::Hklm, r"SYSTEM\CurrentControlSet\Services\Zoom").is_err(),
        "SYSTEM keys are never deleted"
    );
    assert!(
        validate_registry_path(RegRoot::Hklm, "SYSTEM").is_err(),
        "top-level keys are never deleted"
    );
    assert!(
        validate_registry_path(RegRoot::Hkcr, r"Software\Classes\Zoom").is_err(),
        "HKCR is a merged view"
    );
    assert!(
        validate_registry_path(RegRoot::Hkcu, r"SOFTWARE\\Zoom").is_err(),
        "empty components are refused"
    );
    assert!(
        validate_registry_path(RegRoot::Hkcu, r"SOFTWARE\Zo*om").is_err(),
        "wildcards are refused"
    );
    // Documented slots stay reachable: an uninstall entry and a validated COM class.
    assert!(validate_registry_path(RegRoot::Hklm, &format!(r"{UNINSTALL}\Zoom")).is_ok());
    assert!(
        validate_registry_path(RegRoot::Hkcu, &format!(r"SOFTWARE\Classes\CLSID\{GUID}")).is_ok()
    );
    assert!(
        validate_registry_path(
            RegRoot::Hkcu,
            &format!(r"SOFTWARE\Classes\CLSID\{GUID}\InprocServer32")
        )
        .is_err(),
        "only the class key itself"
    );
    assert!(
        validate_registry_path(RegRoot::Hkcu, r"SOFTWARE\Classes\Interface\Zoom").is_err(),
        "interface keys are refused"
    );

    let run = r"Software\Microsoft\Windows\CurrentVersion\Run";
    assert!(
        validate_registry_value_removal(RegRoot::Hkcu, run, "Zoom").is_ok(),
        "a startup value in the Run key can be removed"
    );
    assert!(validate_registry_value_removal(RegRoot::Hkcu, r"Software\Zoom", "version").is_ok());
    assert!(validate_registry_value_removal(RegRoot::Hkcr, run, "Zoom").is_err());
    assert!(validate_registry_value_removal(RegRoot::Hkcu, run, "Zo*om").is_err());
    assert!(
        validate_registry_value_removal(RegRoot::Hkcu, "Software\\Zoom\u{1}Key", "value").is_err(),
        "control characters are refused"
    );

    let policy = SafetyPolicy::new(
        &KnownPaths::windows_layout(),
        false,
        &CleanupSettings::default(),
    );
    let plain = reg_item(
        ComponentKind::RegistryKey,
        r"HKCU\SOFTWARE\Zoom",
        Confidence::High,
        Signal::NameExact,
    );
    let check =
        policy.check_registry_key(RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom", &plain);
    assert!(check.allowed && !check.requires_admin);
    let machine = reg_item(
        ComponentKind::RegistryKey,
        r"HKLM\SOFTWARE\Zoom",
        Confidence::High,
        Signal::NameExact,
    );
    let check =
        policy.check_registry_key(RegRoot::Hklm, RegView::System64, r"SOFTWARE\Zoom", &machine);
    assert!(
        check.allowed && check.requires_admin,
        "machine keys need administrator rights"
    );
    let system = reg_item(
        ComponentKind::RegistryKey,
        r"HKLM\SOFTWARE\Microsoft\Zoom",
        Confidence::High,
        Signal::NameExact,
    );
    assert!(
        !policy
            .check_registry_key(
                RegRoot::Hklm,
                RegView::System64,
                r"SOFTWARE\Microsoft\Zoom",
                &system
            )
            .allowed
    );

    // A COM registration is refused without proof of ownership and accepted with it.
    let location = format!(r"HKCU\SOFTWARE\Classes\CLSID\{GUID}");
    let unproven = reg_item(
        ComponentKind::RegistryKey,
        &location,
        Confidence::High,
        Signal::NameExact,
    );
    let check = policy.check_registry_key(
        RegRoot::Hkcu,
        RegView::System64,
        &format!(r"SOFTWARE\Classes\CLSID\{GUID}"),
        &unproven,
    );
    assert!(
        !check.allowed,
        "name alone is not ownership: {:?}",
        check.reasons
    );
    let proven = reg_item(
        ComponentKind::RegistryKey,
        &location,
        Confidence::High,
        Signal::ExecutableReference,
    );
    let check = policy.check_registry_key(
        RegRoot::Hkcu,
        RegView::System64,
        &format!(r"SOFTWARE\Classes\CLSID\{GUID}"),
        &proven,
    );
    assert!(check.allowed, "{:?}", check.reasons);

    let value = reg_item(
        ComponentKind::RegistryValue,
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Zoom",
        Confidence::Medium,
        Signal::ExecutableReference,
    );
    let check = policy.check_registry_value(RegRoot::Hkcu, RegView::System64, run, "Zoom", &value);
    assert!(check.allowed, "{:?}", check.reasons);
    let low = reg_item(
        ComponentKind::RegistryValue,
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Zoom",
        Confidence::Low,
        Signal::NameExact,
    );
    assert!(
        !policy
            .check_registry_value(RegRoot::Hkcu, RegView::System64, run, "Zoom", &low)
            .allowed
    );
}

#[test]
fn paths_with_traversal_wildcards_or_roots_are_rejected() {
    assert!(validator::validate_filesystem_path(r"C:\Program Files\Zoom").is_ok());
    assert!(
        validator::validate_filesystem_path(r"C:\Program Files\Zoom\..\Windows\System32").is_err(),
        "parent references are refused"
    );
    assert!(
        validator::validate_filesystem_path(r"relative\Zoom").is_err(),
        "relative paths are refused"
    );
    assert!(
        validator::validate_filesystem_path(r"C:\*.tmp").is_err(),
        "wildcards are refused"
    );
    assert!(
        validator::validate_filesystem_path(r"C:\").is_err(),
        "a drive root is never a target"
    );
    assert!(validator::validate_filesystem_path("").is_err());
    assert!(
        validator::validate_filesystem_path(" C:\\Zoom").is_err(),
        "leading whitespace is refused"
    );
    assert!(
        validator::validate_filesystem_path(&format!(r"C:\{}{}", "a".repeat(40_000), "b")).is_err(),
        "overlong paths are refused"
    );
    assert!(
        validate_filesystem_path(&format!(r"C:\{}{}", "a".repeat(3000), "b")).is_ok(),
        "long paths below the Windows limit are accepted"
    );
    use deep_uninstaller::utils::validator::validate_filesystem_path;
    assert!(
        validator::validate_filesystem_path(r"C:\Zoom?").is_err(),
        "invalid characters are refused"
    );
    use deep_uninstaller::utils::winpath;
    assert!(winpath::has_traversal(r"C:\Zoom\..\..\Windows"));
    assert!(
        winpath::has_traversal(r"C:\Zoom\..\hidden"),
        "a parent reference inside a path is detected"
    );
    assert!(!winpath::has_traversal(r"C:\Zoom\data"));
    assert!(
        validator::validate_filesystem_path(r"C:\Zoom\..\hidden").is_err(),
        "traversal is refused by validation"
    );
    assert!(
        !winpath::is_absolute(r"\Zoom"),
        "root-relative paths are not absolute"
    );
    assert!(winpath::is_absolute(r"C:\Zoom"));
    assert!(winpath::is_within(
        "c:/program files/zoom/bin",
        "c:/program files/zoom"
    ));
    assert!(
        !winpath::is_within("c:/program files/zoomish", "c:/program files/zoom"),
        "a similar prefix is not containment"
    );
}

#[test]
fn core_services_boot_drivers_and_windows_tasks_are_protected() {
    let policy = SafetyPolicy::new(
        &KnownPaths::windows_layout(),
        true,
        &CleanupSettings::default(),
    );
    let mut item = ScanItem::new(
        ComponentKind::Service,
        "winmgmt",
        r"HKLM\SYSTEM\CurrentControlSet\Services\winmgmt",
    );
    item.confidence = Confidence::High;
    item.details.service = Some(service(
        "winmgmt",
        r"C:\Windows\System32\svchost.exe",
        ServiceStartType::Auto,
    ));
    let check = policy.check_component(&item);
    assert!(
        !check.allowed && check.reasons.iter().any(|r| r.contains("Core")),
        "{:?}",
        check.reasons
    );

    let mut driver = ScanItem::new(ComponentKind::Service, "ZoomDriver", "ZoomDriver");
    driver.confidence = Confidence::High;
    driver.details.service = Some(service(
        "ZoomDriver",
        r"C:\Program Files\Zoom\driver.sys",
        ServiceStartType::Boot,
    ));
    assert!(
        !policy.check_component(&driver).allowed,
        "boot drivers are never modified"
    );

    let mut windows = ScanItem::new(ComponentKind::Service, "ZoomSvc", "ZoomSvc");
    windows.confidence = Confidence::High;
    windows.details.service = Some(service(
        "ZoomSvc",
        r"C:\Windows\System32\zoomsvc.exe",
        ServiceStartType::Manual,
    ));
    assert!(
        !policy.check_component(&windows).allowed,
        "services running from Windows are never modified"
    );

    let mut own = ScanItem::new(ComponentKind::Service, "ZoomSvc", "ZoomSvc");
    own.confidence = Confidence::High;
    own.details.service = Some(service(
        "ZoomSvc",
        r"C:\Program Files\Zoom\zoomsvc.exe",
        ServiceStartType::Manual,
    ));
    assert!(
        policy.check_component(&own).allowed,
        "{:?}",
        policy.check_component(&own).reasons
    );

    let mut maintenance = ScanItem::new(
        ComponentKind::ScheduledTask,
        "Zoom Update",
        r"\Microsoft\Windows\Zoom Update",
    );
    maintenance.confidence = Confidence::High;
    maintenance.details.task = Some(task(
        r"\Microsoft\Windows\Zoom Update",
        r"C:\Program Files\Zoom\update.exe",
    ));
    assert!(
        !policy.check_component(&maintenance).allowed,
        "Windows maintenance folders are never modified"
    );

    let mut from_windows = ScanItem::new(ComponentKind::ScheduledTask, "Zoom Task", r"\Zoom\Task");
    from_windows.confidence = Confidence::High;
    from_windows.details.task = Some(task(r"\Zoom\Task", r"C:\Windows\System32\cmd.exe"));
    assert!(
        !policy.check_component(&from_windows).allowed,
        "tasks running Windows programs are refused"
    );

    let mut own_task = ScanItem::new(ComponentKind::ScheduledTask, "Zoom Task", r"\Zoom\Task");
    own_task.confidence = Confidence::High;
    own_task.details.task = Some(task(r"\Zoom\Task", r"C:\Program Files\Zoom\task.exe"));
    assert!(
        policy.check_component(&own_task).allowed,
        "{:?}",
        policy.check_component(&own_task).reasons
    );

    let mut startup = ScanItem::new(
        ComponentKind::StartupEntry,
        "Zoom",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Zoom",
    );
    startup.confidence = Confidence::High;
    startup.details.startup_command = Some(r#""C:\Windows\System32\Zoom.exe" --start"#.into());
    assert!(
        !policy.check_component(&startup).allowed,
        "startup entries from the Windows directory are refused"
    );

    let entry = StartupEntry {
        source: deep_uninstaller::windows::startup::StartupSource::Run,
        name: "Zoom".into(),
        command: Some(r#""C:\Program Files\Zoom\Zoom.exe""#.into()),
        exe_path: Some(r"C:\Program Files\Zoom\Zoom.exe".into()),
        arguments: None,
        registry: None,
        file_path: None,
        location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
    };
    assert!(deep_uninstaller::core::safety::is_toggleable_startup(
        &entry
    ));
    let system_entry = StartupEntry {
        exe_path: Some(r"C:\Windows\System32\OneDrive.exe".into()),
        ..entry
    };
    assert!(!deep_uninstaller::core::safety::is_toggleable_startup(
        &system_entry
    ));
}

#[cfg(unix)]
#[test]
fn links_inside_a_tree_are_detected_before_any_removal() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("Outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "x").unwrap();
    let tree = dir.path().join("Roaming/Zoom");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("settings.ini"), "x").unwrap();
    std::os::unix::fs::symlink(&outside, tree.join("link")).unwrap();
    let policy = SafetyPolicy::for_locations(KnownPaths::windows_layout(), false);
    let mut item = fs_item(
        ComponentKind::Directory,
        r"C:\Users\user\AppData\Roaming\Zoom",
        Confidence::High,
    );
    item.native_path = Some(tree.clone());
    let check = policy.inspect_filesystem(&item, &tree);
    assert!(
        check.contains_links,
        "the tree contains a link: {:?}",
        check.reasons
    );
    std::fs::remove_file(tree.join("link")).unwrap();
    let check = policy.inspect_filesystem(&item, &tree);
    assert!(
        !check.contains_links && check.allowed,
        "{:?}",
        check.reasons
    );
    assert!(
        outside.join("keep.txt").exists(),
        "nothing outside the tree is touched by a check"
    );
}
