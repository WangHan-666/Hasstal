//! Installed application model.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::utils::winpath;
use crate::windows::registry::{RegRoot, RegView};

/// How the application was installed / must be removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum InstallType {
    /// Windows Installer package (product code available, removed with `msiexec /x`).
    Msi,
    /// Classic executable uninstaller (NSIS, Inno Setup, InstallShield, ...).
    Win32,
    /// MSIX / AppX package.
    Msix,
    #[default]
    Unknown,
}

impl InstallType {
    pub const fn label(self) -> &'static str {
        match self {
            InstallType::Msi => "MSI",
            InstallType::Win32 => "Win32",
            InstallType::Msix => "MSIX",
            InstallType::Unknown => "Unknown",
        }
    }
}

/// Target architecture of the installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Architecture {
    #[default]
    Unknown,
    X86,
    X64,
    Neutral,
}

impl Architecture {
    pub const fn label(self) -> &'static str {
        match self {
            Architecture::Unknown => "Unknown",
            Architecture::X86 => "x86",
            Architecture::X64 => "x64",
            Architecture::Neutral => "Neutral",
        }
    }
}

/// Problems detected while reading an uninstall entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppWarning {
    /// The uninstall command references a file that no longer exists.
    UninstallerMissing,
    /// The uninstall command uses a script host and is not executed automatically.
    UninstallCommandUntrusted,
    /// The uninstall command could not be parsed into a safe program/argument pair.
    InvalidUninstallCommand,
    /// The command is usable but unusual; the user must confirm it explicitly.
    UninstallCommandNeedsReview,
    /// The application has no uninstall command at all.
    NoUninstaller,
    /// `InstallLocation` points to a directory that no longer exists.
    InstallDirMissing,
    /// Another entry with the same name/publisher/version exists.
    DuplicateEntry,
    /// A runtime that other applications may depend on.
    SharedRuntime,
    /// Uninstalling is known to require a reboot.
    NoRemove,
}

impl AppWarning {
    pub const fn label(self) -> &'static str {
        match self {
            AppWarning::UninstallerMissing => "Uninstaller file is missing",
            AppWarning::UninstallCommandUntrusted => {
                "Uninstall command uses a script host and is not run automatically"
            }
            AppWarning::InvalidUninstallCommand => "Uninstall command could not be parsed safely",
            AppWarning::UninstallCommandNeedsReview => {
                "Uninstall command is unusual and needs explicit confirmation"
            }
            AppWarning::NoUninstaller => "No uninstaller is registered",
            AppWarning::InstallDirMissing => "Install directory no longer exists",
            AppWarning::DuplicateEntry => "Duplicate entry",
            AppWarning::SharedRuntime => "Shared runtime - other applications may depend on it",
            AppWarning::NoRemove => "NoRemove flag is set (the entry cannot be uninstalled)",
        }
    }

    pub const fn is_blocking(self) -> bool {
        matches!(
            self,
            AppWarning::UninstallCommandUntrusted
                | AppWarning::InvalidUninstallCommand
                | AppWarning::NoUninstaller
                | AppWarning::NoRemove
        )
    }
}

/// One installed application as detected from the system.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstalledApp {
    /// Stable identifier derived from the registry key (or package name).
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    /// `YYYY-MM-DD`
    pub install_date: Option<String>,
    pub install_location: Option<PathBuf>,
    /// Estimated size in bytes (from `EstimatedSize` in KB, when present).
    pub estimated_size: Option<u64>,
    /// Raw `DisplayIcon` value (`C:\path\app.exe,0`).
    pub display_icon: Option<String>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    /// MSI product code (`{GUID}`) when installed through Windows Installer.
    pub msi_product_code: Option<String>,
    /// MSIX package full name, when installed as a package.
    pub package_full_name: Option<String>,
    pub architecture: Architecture,
    pub install_type: InstallType,
    pub hive: RegRoot,
    pub view: RegView,
    /// Full registry key of the uninstall entry (or package identity for MSIX).
    pub registry_key: String,
    /// `SystemComponent=1`: updates, hotfixes and hidden entries.
    pub system_component: bool,
    pub install_source: Option<String>,
    pub parent_display_name: Option<String>,
    pub release_type: Option<String>,
    pub no_modify: bool,
    pub no_repair: bool,
    pub warnings: Vec<AppWarning>,
}

impl InstalledApp {
    /// Deterministic 64-bit FNV-1a identifier (hex) for a registry key or package name.
    pub fn stable_id(key: &str) -> String {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in winpath::key(key).bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{hash:016x}")
    }

    pub fn new(
        name: impl Into<String>,
        registry_key: impl Into<String>,
        hive: RegRoot,
        view: RegView,
    ) -> Self {
        let registry_key = registry_key.into();
        InstalledApp {
            id: Self::stable_id(&registry_key),
            name: name.into(),
            publisher: None,
            version: None,
            install_date: None,
            install_location: None,
            estimated_size: None,
            display_icon: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            msi_product_code: None,
            package_full_name: None,
            architecture: Architecture::Unknown,
            install_type: InstallType::Unknown,
            hive,
            view,
            registry_key,
            system_component: false,
            install_source: None,
            parent_display_name: None,
            release_type: None,
            no_modify: false,
            no_repair: false,
            warnings: Vec::new(),
        }
    }

    /// Whether some removal method is known.
    pub fn is_uninstallable(&self) -> bool {
        !self.warnings.iter().any(|w| w.is_blocking()) && !self.system_component
    }

    /// Whether the app has a way to be removed at all.
    pub fn has_uninstaller(&self) -> bool {
        self.uninstall_string.is_some()
            || self.quiet_uninstall_string.is_some()
            || self.msi_product_code.is_some()
            || self.package_full_name.is_some()
    }

    pub fn has_warning(&self, warning: AppWarning) -> bool {
        self.warnings.contains(&warning)
    }

    pub fn publisher_or<'a>(&'a self, fallback: &'a str) -> &'a str {
        self.publisher
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .unwrap_or(fallback)
    }

    pub fn version_or<'a>(&'a self, fallback: &'a str) -> &'a str {
        self.version
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or(fallback)
    }

    /// `(root, view, relative key path)` of the uninstall entry for registry access.
    /// `None` for packages (MSIX) or entries without a registry key. The stored key path
    /// of 32-bit HKLM entries contains `WOW6432Node`; it is stripped and served through
    /// the 32-bit view.
    pub fn registry_coordinates(&self) -> Option<(RegRoot, RegView, String)> {
        if self.package_full_name.is_some() || self.registry_key.is_empty() {
            return None;
        }
        let (root, rest, view) = match RegRoot::split(&self.registry_key) {
            Some((root, rest)) => (root, rest, None),
            // Keys without a hive prefix are resolved relative to the entry's hive.
            None => (self.hive, self.registry_key.as_str(), Some(self.view)),
        };
        let view = view.unwrap_or(RegView::System64);
        const WOW_PREFIX: &str = "Software\\Wow6432Node\\";
        let (path, view) = if root == RegRoot::Hklm {
            match rest
                .get(..WOW_PREFIX.len())
                .filter(|head| head.eq_ignore_ascii_case(WOW_PREFIX))
            {
                Some(_) => (rest[WOW_PREFIX.len()..].to_string(), RegView::System32),
                None => (rest.to_string(), view),
            }
        } else {
            (rest.to_string(), view)
        };
        Some((root, view, path))
    }

    /// Native path of the install location as a string for comparisons.
    pub fn install_location_string(&self) -> Option<String> {
        self.install_location
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
    }

    /// `DisplayIcon` split into file path and icon index.
    pub fn icon_reference(&self) -> Option<(String, i32)> {
        self.display_icon
            .as_ref()
            .and_then(|reference| parse_icon_reference(reference))
    }

    /// Normalized name used for matching (lower-case, punctuation collapsed).
    pub fn normalized_name(&self) -> String {
        normalize_name(&self.name)
    }

    /// Uninstall entries flagged as system components/updates are hidden from the list by default.
    pub fn is_hidden_entry(&self) -> bool {
        self.system_component
            || self.parent_display_name.is_some()
            || self.release_type.as_deref().is_some_and(|t| {
                t.eq_ignore_ascii_case("Security Update")
                    || t.eq_ignore_ascii_case("Update")
                    || t.eq_ignore_ascii_case("Hotfix")
            })
    }
}

/// Parse a `DisplayIcon` value into `(path, index)`. MSIX resource references (`@{...}`) yield `None`.
pub fn parse_icon_reference(reference: &str) -> Option<(String, i32)> {
    let reference = reference.trim();
    if reference.is_empty() || reference.starts_with('@') {
        return None;
    }
    let (path, index) = match reference.rfind(',') {
        Some(position) => match reference[position + 1..].trim().parse::<i32>() {
            Ok(index) if !reference[..position].trim().is_empty() => {
                (reference[..position].trim(), index)
            }
            _ => (reference, 0),
        },
        None => (reference, 0),
    };
    if path.is_empty() {
        return None;
    }
    Some((expand_env_path(path), index))
}

fn expand_env_path(path: &str) -> String {
    let (expanded, _) = crate::utils::expand_env(path);
    expanded
}

/// Lower-case the text, strip version suffixes and collapse punctuation to single spaces.
pub fn normalize_name(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut previous_space = true;
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            out.extend(ch.to_lowercase());
            previous_space = false;
        } else if ch == '&' || ch == '+' {
            out.push(ch);
            previous_space = false;
        } else if !previous_space {
            out.push(' ');
            previous_space = true;
        }
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_references() {
        assert_eq!(
            parse_icon_reference(r"C:\Program Files\App\app.exe,0"),
            Some((r"C:\Program Files\App\app.exe".to_string(), 0))
        );
        assert_eq!(
            parse_icon_reference(r"C:\Icons\app.ico, -12 "),
            Some((r"C:\Icons\app.ico".to_string(), -12))
        );
        assert_eq!(
            parse_icon_reference(r"C:\Icons\app.ico"),
            Some((r"C:\Icons\app.ico".to_string(), 0))
        );
        assert_eq!(parse_icon_reference("@{ms-resource:Logo}"), None);
        assert_eq!(parse_icon_reference("   "), None);
    }

    #[test]
    fn name_normalization_and_ids() {
        assert_eq!(normalize_name("7-Zip 23.01 (x64)"), "7 zip 23 01 x64");
        assert_eq!(normalize_name("Notepad++"), "notepad++");
        assert_eq!(
            normalize_name("  Microsoft  Visual C++ 2015-2019 Redistributable (x64) "),
            "microsoft visual c++ 2015 2019 redistributable x64"
        );
        assert_eq!(
            InstalledApp::stable_id("HKLM\\SOFTWARE\\X"),
            InstalledApp::stable_id("hklm\\software\\x"),
            "ids are case-insensitive"
        );
        assert_ne!(InstalledApp::stable_id("a"), InstalledApp::stable_id("b"));
        assert_eq!(InstalledApp::stable_id("a").len(), 16);
    }

    #[test]
    fn flags_and_hidden_entries() {
        let mut app = InstalledApp::new(
            "Zoom",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            RegRoot::Hklm,
            RegView::System64,
        );
        assert!(!app.has_uninstaller());
        app.uninstall_string = Some(r"C:\Program Files\Zoom\uninstall.exe".into());
        assert!(app.has_uninstaller() && app.is_uninstallable());
        app.warnings.push(AppWarning::UninstallCommandUntrusted);
        assert!(!app.is_uninstallable());
        assert!(app.has_warning(AppWarning::UninstallCommandUntrusted));
        app.warnings.clear();
        app.parent_display_name = Some("Update".into());
        assert!(app.is_hidden_entry());
        assert_eq!(app.publisher_or("n/a"), "n/a");
        assert_eq!(InstallType::Msi.label(), "MSI");
        assert_eq!(Architecture::X64.label(), "x64");
    }

    #[test]
    fn registry_coordinates_strip_wow6432node() {
        let mut app = InstalledApp::new(
            "X",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X",
            RegRoot::Hklm,
            RegView::System64,
        );
        assert_eq!(
            app.registry_coordinates(),
            Some((
                RegRoot::Hklm,
                RegView::System64,
                String::from(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X")
            ))
        );
        app.registry_key =
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\X".into();
        app.view = RegView::System32;
        assert_eq!(
            app.registry_coordinates(),
            Some((
                RegRoot::Hklm,
                RegView::System32,
                String::from(r"Microsoft\Windows\CurrentVersion\Uninstall\X")
            ))
        );
        let user = InstalledApp::new(
            "Y",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Y",
            RegRoot::Hkcu,
            RegView::System64,
        );
        assert_eq!(
            user.registry_coordinates(),
            Some((
                RegRoot::Hkcu,
                RegView::System64,
                String::from(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Y")
            ))
        );
        app.package_full_name = Some("Pkg_1.0.0.0_x64__8wekyb3d8bbwe".into());
        assert_eq!(app.registry_coordinates(), None);
    }
}
