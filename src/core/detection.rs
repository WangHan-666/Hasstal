//! Detection of installed applications.
//!
//! Sources (read-only, no administrator rights required):
//!
//! * `HKLM` and `HKCU` `Software\Microsoft\Windows\CurrentVersion\Uninstall`, read in both the
//!   64-bit and the 32-bit (`WOW6432Node`) registry view;
//! * MSIX/AppX packages from the package repositories (where the current user can read them).
//!
//! Entries are parsed defensively: every value is optional, malformed values are ignored and
//! the entry is still listed. Duplicates (the same product registered in several views) are
//! merged, Windows updates/hotfixes and `SystemComponent` entries are flagged as hidden and
//! shared runtimes are marked so the UI can warn before removal.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::models::application::{
    normalize_name, AppWarning, Architecture, InstallType, InstalledApp,
};
use crate::utils::format::normalize_install_date;
use crate::utils::validator::is_valid_product_code;
use crate::utils::winpath;
use crate::utils::Result;
use crate::windows::appx::{detect_appx_packages, is_framework_name};
use crate::windows::registry::{RegRoot, RegValue, RegView, Registry, UNINSTALL_PATH};

/// File-system probe used to detect missing uninstallers and directories.
pub type FileProbe = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Options for a detection run.
#[derive(Clone)]
pub struct DetectionOptions {
    /// Include `SystemComponent`, update and hotfix entries.
    pub include_hidden: bool,
    /// Include MSIX/AppX packages.
    pub include_appx: bool,
    /// Probe for the existence of files (uninstallers, install directories). `None` skips the
    /// corresponding warnings, which keeps detection cheap when only a list is needed.
    pub file_exists: Option<FileProbe>,
}

impl Default for DetectionOptions {
    fn default() -> Self {
        DetectionOptions {
            include_hidden: false,
            include_appx: true,
            file_exists: None,
        }
    }
}

impl DetectionOptions {
    pub fn with_file_probe(probe: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        DetectionOptions {
            file_exists: Some(Arc::new(probe)),
            ..Self::default()
        }
    }
}

/// Statistics of a detection run.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DetectionStats {
    /// Entries read from the registry before merging.
    pub entries_read: usize,
    pub duplicates_merged: usize,
    pub hidden: usize,
    pub appx_packages: usize,
    pub errors: Vec<String>,
}

/// Result of a detection run.
#[derive(Debug, Clone, Default)]
pub struct DetectionResult {
    pub apps: Vec<InstalledApp>,
    pub stats: DetectionStats,
}

/// Name fragments that denote runtimes other applications depend on.
const SHARED_RUNTIME_TOKENS: &[&str] = &[
    "redistributable",
    "visual c++",
    "runtime",
    ".net",
    "dotnet",
    "directx",
    "framework",
    "windows sdk",
    "driver",
    "visual j#",
    "visual j++",
    "core runtime",
];

/// Detect installed applications. Never fails: unreadable sources are reported in `stats.errors`.
pub fn detect_installed_apps(
    registry: &dyn Registry,
    options: &DetectionOptions,
) -> DetectionResult {
    let mut result = DetectionResult::default();
    let probe: Option<&dyn Fn(&str) -> bool> = options
        .file_exists
        .as_ref()
        .map(|arc| arc.as_ref() as &dyn Fn(&str) -> bool);
    let mut apps: Vec<InstalledApp> = Vec::new();
    for root in [RegRoot::Hklm, RegRoot::Hkcu] {
        for view in [RegView::System64, RegView::System32] {
            let key = match registry.open_key_optional(root, UNINSTALL_PATH, view) {
                Ok(Some(key)) => key,
                Ok(None) => continue,
                Err(error) => {
                    result.stats.errors.push(format!(
                        "{} ({view:?}): {error}",
                        root.full_path(UNINSTALL_PATH)
                    ));
                    continue;
                }
            };
            let subkeys = match key.subkeys() {
                Ok(subkeys) => subkeys,
                Err(error) => {
                    result.stats.errors.push(format!(
                        "{} ({view:?}): cannot enumerate: {error}",
                        root.full_path(UNINSTALL_PATH)
                    ));
                    continue;
                }
            };
            for leaf in subkeys {
                result.stats.entries_read += 1;
                match parse_uninstall_entry(registry, root, view, &leaf) {
                    Ok(Some(app)) => apps.push(app),
                    Ok(None) => {}
                    Err(error) => result.stats.errors.push(format!(
                        "{}\\{leaf}: {error}",
                        root.full_path(UNINSTALL_PATH)
                    )),
                }
            }
        }
    }
    let (merged, duplicates) = merge_duplicates(apps);
    result.stats.duplicates_merged = duplicates;
    result.apps = merged;
    if options.include_appx {
        let packages =
            detect_appx_packages(registry, |path| probe.is_some_and(|check| check(path)));
        result.stats.appx_packages = packages.len();
        result.apps.extend(packages);
    }
    for app in &mut result.apps {
        annotate(app, probe);
        if app.is_hidden_entry() {
            result.stats.hidden += 1;
        }
    }
    if !options.include_hidden {
        result.apps.retain(|app| !app.is_hidden_entry());
    }
    sort_apps(&mut result.apps);
    result
}

/// Sort by name (case-insensitive), then version, then id so the order is stable.
pub fn sort_apps(apps: &mut [InstalledApp]) {
    apps.sort_by(|a, b| {
        let name = normalize_name(&a.name)
            .cmp(&normalize_name(&b.name))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        name.then_with(|| b.version.cmp(&a.version))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Parse a single `Uninstall` sub key into an application record.
pub fn parse_uninstall_entry(
    registry: &dyn Registry,
    root: RegRoot,
    view: RegView,
    leaf: &str,
) -> Result<Option<InstalledApp>> {
    let values =
        match registry.open_key_optional(root, &format!(r"{UNINSTALL_PATH}\{leaf}"), view)? {
            Some(key) => key.values()?,
            None => return Ok(None),
        };
    let text = |name: &str| value_string(&values, name);
    let dword = |name: &str| {
        values
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(name))
            .and_then(|v| v.data.as_u64())
    };
    let mut name = text("DisplayName").filter(|s| !s.trim().is_empty());
    if name.is_none() {
        // Entries without a display name are not shown unless they are MSI products with a
        // product code, which the shell also hides; we follow the shell and skip them.
        return Ok(None);
    }
    let name = name.take().unwrap_or_default();
    let registry_key = if view == RegView::System32 {
        root.full_path(&format!(
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{leaf}"
        ))
    } else {
        root.full_path(&format!(r"{UNINSTALL_PATH}\{leaf}"))
    };
    let mut app = InstalledApp::new(name, registry_key, root, view);
    app.publisher = text("Publisher").filter(|p| !p.trim().is_empty());
    app.version = text("DisplayVersion")
        .or_else(|| {
            let major = text("MajorVersion")?;
            let minor = text("MinorVersion").unwrap_or_default();
            Some(if minor.is_empty() {
                major
            } else {
                format!("{major}.{minor}")
            })
        })
        .filter(|v| !v.trim().is_empty());
    app.install_date = text("InstallDate").and_then(|d| normalize_install_date(&d));
    app.install_location = text("InstallLocation").and_then(|l| {
        let trimmed = l.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(crate::utils::expand_env(trimmed).0))
        }
    });
    app.estimated_size = dword("EstimatedSize")
        .map(|kb| kb.saturating_mul(1024))
        .filter(|bytes| *bytes > 0);
    app.display_icon = text("DisplayIcon").filter(|i| !i.trim().is_empty());
    app.uninstall_string = text("UninstallString").filter(|s| !s.trim().is_empty());
    app.quiet_uninstall_string = text("QuietUninstallString").filter(|s| !s.trim().is_empty());
    app.install_source = text("InstallSource").filter(|s| !s.trim().is_empty());
    app.parent_display_name = text("ParentDisplayName").filter(|s| !s.trim().is_empty());
    app.release_type = text("ReleaseType").filter(|s| !s.trim().is_empty());
    app.no_modify = dword("NoModify").is_some_and(|v| v != 0);
    app.no_repair = dword("NoRepair").is_some_and(|v| v != 0);
    app.system_component = dword("SystemComponent").is_some_and(|v| v != 0);
    let windows_installer = dword("WindowsInstaller").is_some_and(|v| v != 0);
    if dword("NoRemove").is_some_and(|v| v != 0) {
        app.warnings.push(AppWarning::NoRemove);
    }
    if windows_installer {
        app.install_type = InstallType::Msi;
        app.msi_product_code = if is_valid_product_code(leaf) {
            Some(leaf.to_string())
        } else {
            app.uninstall_string
                .as_deref()
                .and_then(crate::core::uninstall::extract_product_code)
        };
    } else if app.uninstall_string.is_some() || app.quiet_uninstall_string.is_some() {
        app.install_type = InstallType::Win32;
    }
    if app.msi_product_code.is_none() {
        if let Some(code) = app
            .uninstall_string
            .as_deref()
            .and_then(crate::core::uninstall::extract_product_code)
        {
            if is_valid_product_code(&code) {
                app.msi_product_code = Some(code);
                if app.install_type == InstallType::Unknown {
                    app.install_type = InstallType::Msi;
                }
            }
        }
    }
    app.architecture = detect_architecture(&app);
    Ok(Some(app))
}

fn detect_architecture(app: &InstalledApp) -> Architecture {
    if let Some(package) = &app.package_full_name {
        let arch = package
            .split('_')
            .nth(2)
            .unwrap_or_default()
            .to_ascii_lowercase();
        return match arch.as_str() {
            "x64" | "amd64" => Architecture::X64,
            "x86" => Architecture::X86,
            "arm64" | "arm" => Architecture::Neutral,
            _ => Architecture::Unknown,
        };
    }
    let paths: Vec<String> = app
        .install_location_string()
        .into_iter()
        .chain(app.display_icon.clone())
        .chain(app.uninstall_string.clone())
        .collect();
    for path in paths {
        let lower = winpath::normalize(&path).to_lowercase();
        if lower.contains("program files (x86)")
            || lower.contains("/wow6432node/")
            || lower.contains("(x86)")
            || lower.contains("_x86_")
        {
            return Architecture::X86;
        }
        if lower.contains("program files") || lower.contains("/programdata/") {
            return Architecture::X64;
        }
    }
    if app.view == RegView::System32 {
        return Architecture::X86;
    }
    Architecture::Unknown
}

fn value_string(values: &[RegValue], name: &str) -> Option<String> {
    values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case(name))
        .and_then(|v| v.data.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Merge entries that describe the same product (same name, version and uninstall command)
/// across hives/views. The 64-bit HKLM entry wins; per-user entries win over machine entries
/// when the user has a private copy.
fn merge_duplicates(apps: Vec<InstalledApp>) -> (Vec<InstalledApp>, usize) {
    let mut seen: HashMap<(String, String, String), usize> = HashMap::new();
    let mut kept: Vec<InstalledApp> = Vec::new();
    let mut duplicates = 0;
    for app in apps {
        let uninstall_key = app
            .uninstall_string
            .as_deref()
            .or(app.msi_product_code.as_deref())
            .or(app.quiet_uninstall_string.as_deref())
            .unwrap_or_default()
            .to_lowercase();
        let key = (
            normalize_name(&app.name),
            app.version.clone().unwrap_or_default().to_lowercase(),
            uninstall_key,
        );
        if let Some(&index) = seen.get(&key) {
            duplicates += 1;
            if better_duplicate(&app, &kept[index]) {
                kept[index] = app;
            }
            continue;
        }
        seen.insert(key, kept.len());
        kept.push(app);
    }
    (kept, duplicates)
}

fn better_duplicate(candidate: &InstalledApp, existing: &InstalledApp) -> bool {
    fn rank(app: &InstalledApp) -> u32 {
        let hive = match app.hive {
            RegRoot::Hkcu => 2,
            RegRoot::Hklm => 1,
            RegRoot::Hkcr => 0,
        };
        let view = match app.view {
            RegView::System64 => 2,
            RegView::System32 => 1,
        };
        let complete = [
            app.install_location.is_some(),
            app.uninstall_string.is_some(),
            app.publisher.is_some(),
        ]
        .into_iter()
        .filter(|b| *b)
        .count() as u32;
        (complete * 10) + (hive * 2) + view
    }
    rank(candidate) > rank(existing)
}

/// Post-processing that needs the full list (warnings, shared runtime flags).
fn annotate(app: &mut InstalledApp, file_exists: Option<&dyn Fn(&str) -> bool>) {
    if is_shared_runtime(app) {
        app.warnings.push(AppWarning::SharedRuntime);
    }
    if app.has_warning(AppWarning::NoRemove) || app.system_component {
        return;
    }
    if !app.has_uninstaller() {
        app.warnings.push(AppWarning::NoUninstaller);
    } else if let Some(probe) = file_exists {
        let (program, _) = crate::core::uninstall::split_command_line_with(
            app.uninstall_string
                .as_deref()
                .or(app.quiet_uninstall_string.as_deref())
                .unwrap_or_default(),
            probe,
        );
        if let Some(program) = program {
            if program::is_file_reference(&program) && !probe(&program) {
                app.warnings.push(AppWarning::UninstallerMissing);
            }
        }
    }
    if let (Some(probe), Some(location)) = (file_exists, app.install_location_string()) {
        if !probe(&location) {
            app.warnings.push(AppWarning::InstallDirMissing);
        }
    }
}

/// Runtimes that other applications may depend on (never recommended for removal).
pub fn is_shared_runtime(app: &InstalledApp) -> bool {
    let lower = app.name.to_lowercase();
    SHARED_RUNTIME_TOKENS
        .iter()
        .any(|token| lower.contains(token))
        || app
            .package_full_name
            .as_deref()
            .is_some_and(is_framework_name)
        || app.release_type.as_deref().is_some_and(|t| {
            t.eq_ignore_ascii_case("Security Update") || t.eq_ignore_ascii_case("Update")
        })
}

mod program {
    /// Whether the program is an explicit file reference (drive or UNC) rather than a
    /// bare command name that may live anywhere on `PATH`.
    pub fn is_file_reference(program: &str) -> bool {
        super::winpath::is_absolute(program)
            && !program.to_lowercase().ends_with(r"\rundll32.exe")
            && !program.to_lowercase().ends_with("msiexec.exe")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::mock::MemoryRegistry;
    use crate::windows::registry::RegValueData as V;

    fn registry() -> MemoryRegistry {
        let reg = MemoryRegistry::new();
        reg.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            vec![
                ("DisplayName", V::String("Zoom".into())),
                ("DisplayVersion", V::String("5.17.5".into())),
                (
                    "Publisher",
                    V::String("Zoom Video Communications, Inc.".into()),
                ),
                (
                    "InstallLocation",
                    V::String(r"C:\Program Files\Zoom".into()),
                ),
                (
                    "UninstallString",
                    V::String(r#""C:\Program Files\Zoom\uninstaller.exe""#.into()),
                ),
                ("EstimatedSize", V::Dword(1024)),
                ("InstallDate", V::String("20240115".into())),
            ],
        );
        reg.seed(
            RegRoot::Hklm,
            RegView::System32,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            vec![
                ("DisplayName", V::String("Zoom".into())),
                ("DisplayVersion", V::String("5.17.5".into())),
                (
                    "Publisher",
                    V::String("Zoom Video Communications, Inc.".into()),
                ),
                (
                    "UninstallString",
                    V::String(r#""C:\Program Files\Zoom\uninstaller.exe""#.into()),
                ),
            ],
        );
        reg.seed(RegRoot::Hklm, RegView::System64, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{01234567-89AB-CDEF-0123-456789ABCDEF}", vec![
            ("DisplayName", V::String("Example MSI".into())),
            ("WindowsInstaller", V::Dword(1)),
            ("UninstallString", V::String(r"MsiExec.exe /I{01234567-89AB-CDEF-0123-456789ABCDEF}".into())),
        ]);
        reg.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Old32",
            vec![
                ("DisplayName", V::String("Old 32-bit".into())),
                (
                    "UninstallString",
                    V::String(r"C:\Program Files (x86)\Old\un.exe".into()),
                ),
                ("DisplayVersion", V::String("2.0".into())),
            ],
        );
        reg.seed(RegRoot::Hklm, RegView::System32, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VCRedist", vec![
            ("DisplayName", V::String("Microsoft Visual C++ 2015-2022 Redistributable (x64)".into())),
            ("UninstallString", V::String(r"C:\Windows\System32\msiexec.exe /x {01234567-89AB-CDEF-0123-456789ABCDEF}".into())),
            ("WindowsInstaller", V::Dword(1)),
            ("SystemComponent", V::Dword(1)),
        ]);
        reg.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\UserApp",
            vec![
                ("DisplayName", V::String("User App".into())),
                (
                    "UninstallString",
                    V::String(r"C:\Users\user\AppData\Local\Programs\UserApp\unins000.exe".into()),
                ),
            ],
        );
        reg.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Hidden",
            vec![
                ("DisplayName", V::String("Hidden Tool".into())),
                (
                    "UninstallString",
                    V::String(r"C:\Tools\Hidden\un.exe".into()),
                ),
                ("SystemComponent", V::Dword(1)),
            ],
        );
        reg.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NoName",
            vec![(
                "UninstallString",
                V::String(r"C:\Tools\NoName\un.exe".into()),
            )],
        );
        reg.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Update",
            vec![
                (
                    "DisplayName",
                    V::String("Security Update for Windows".into()),
                ),
                ("ReleaseType", V::String("Security Update".into())),
            ],
        );
        reg.create(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        );
        reg
    }

    #[test]
    fn detects_entries_in_all_views_and_merges_duplicates() {
        let reg = registry();
        let result = detect_installed_apps(&reg, &DetectionOptions::default());
        assert!(result.stats.errors.is_empty(), "{:?}", result.stats.errors);
        let names: Vec<&str> = result.apps.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["Example MSI", "Old 32-bit", "User App", "Zoom"],
            "{names:?}"
        );
        assert_eq!(
            result.stats.duplicates_merged, 1,
            "the 32-bit copy of Zoom is merged"
        );
        assert_eq!(
            result.stats.hidden, 3,
            "system components and update entries are counted as hidden"
        );
        let zoom = result.apps.iter().find(|a| a.name == "Zoom").unwrap();
        assert_eq!(zoom.version.as_deref(), Some("5.17.5"));
        assert_eq!(zoom.estimated_size, Some(1024 * 1024));
        assert_eq!(zoom.install_date.as_deref(), Some("2024-01-15"));
        assert_eq!(
            zoom.install_location.as_deref().and_then(|p| p.to_str()),
            Some(r"C:\Program Files\Zoom")
        );
        assert_eq!(zoom.architecture, Architecture::X64);
        assert_eq!(
            zoom.registry_key,
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom"
        );
        assert!(
            !zoom.has_warning(AppWarning::UninstallerMissing),
            "no probe configured"
        );
        let msi = result
            .apps
            .iter()
            .find(|a| a.name == "Example MSI")
            .unwrap();
        assert_eq!(msi.install_type, InstallType::Msi);
        assert_eq!(
            msi.msi_product_code.as_deref(),
            Some("{01234567-89AB-CDEF-0123-456789ABCDEF}")
        );
        let old = result.apps.iter().find(|a| a.name == "Old 32-bit").unwrap();
        assert_eq!(old.architecture, Architecture::X86);
        assert_eq!(
            old.registry_key, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Old32",
            "seeded in the 64-bit view despite the x86 path"
        );
        let user = result.apps.iter().find(|a| a.name == "User App").unwrap();
        assert_eq!(user.hive, RegRoot::Hkcu);
    }

    #[test]
    fn hidden_entries_and_warnings_with_probe() {
        let reg = registry();
        let options = DetectionOptions {
            include_hidden: true,
            include_appx: false,
            file_exists: Some(Arc::new(|path| {
                path.ends_with("Zoom") || path.ends_with("uninstaller.exe")
            })),
        };
        let result = detect_installed_apps(&reg, &options);
        assert!(
            result
                .apps
                .iter()
                .any(|a| a.name == "Hidden Tool" && a.system_component),
            "hidden entries included on request"
        );
        assert!(result
            .apps
            .iter()
            .any(|a| a.name == "Security Update for Windows"));
        let redist = result
            .apps
            .iter()
            .find(|a| a.name.starts_with("Microsoft Visual C++"))
            .unwrap();
        assert!(
            redist.has_warning(AppWarning::SharedRuntime),
            "redistributables are marked"
        );
        assert!(redist.is_hidden_entry());
        let old = result.apps.iter().find(|a| a.name == "Old 32-bit").unwrap();
        assert!(
            old.has_warning(AppWarning::UninstallerMissing),
            "missing uninstaller detected by probe"
        );
        let user = result.apps.iter().find(|a| a.name == "User App").unwrap();
        assert!(!user.has_warning(AppWarning::InstallDirMissing));
        let update = result
            .apps
            .iter()
            .find(|a| a.name == "Security Update for Windows")
            .unwrap();
        assert!(update.has_warning(AppWarning::NoUninstaller));
        assert!(!update.is_uninstallable());
    }

    #[test]
    fn version_from_major_minor_and_invalid_dates() {
        let reg = MemoryRegistry::new();
        reg.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\App",
            vec![
                ("DisplayName", V::String("App".into())),
                ("MajorVersion", V::String("3".into())),
                ("MinorVersion", V::String("14".into())),
                ("InstallDate", V::String("garbage".into())),
            ],
        );
        reg.create(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        );
        let result = detect_installed_apps(
            &reg,
            &DetectionOptions {
                include_appx: false,
                ..DetectionOptions::default()
            },
        );
        let app = &result.apps[0];
        assert_eq!(app.version.as_deref(), Some("3.14"));
        assert_eq!(app.install_date, None::<String>);
        assert_eq!(app.install_type, InstallType::Unknown);
    }
}
