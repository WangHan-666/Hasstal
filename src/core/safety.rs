//! Safety policy: decides whether a cleanup action may be executed.
//!
//! Every selected scan item is re-validated right before it is planned and again right
//! before it is executed. The policy is deliberately conservative:
//!
//! * only High-confidence, unambiguous items are cleaned without extra review; Medium
//!   items require the user to select them explicitly; Low items are never touched;
//! * Windows directories, drive roots, shared runtime folders, `Common Files`,
//!   `WindowsApps`, the installer cache and similar locations are protected;
//! * reparse points (symlinks, junctions) are never followed or moved;
//! * paths are validated (absolute, no traversal, no wildcards) and must be inside an
//!   authorized application location or proven to belong to the application;
//! * registry modifications must pass the validator (slots below `Software`, or
//!   designated application slots inside system trees);
//! * operations that need administrator rights are flagged instead of silently retried.

use std::path::Path;

use crate::models::scan_result::{ComponentKind, Confidence, ScanItem, Signal};
use crate::models::settings::CleanupSettings;
use crate::utils::validator;
use crate::utils::winpath;
use crate::windows::filesystem::{self, EntryKind, KnownPaths};
use crate::windows::registry::{RegRoot, RegView};
use crate::windows::services::ServiceStartType;

/// Component names (lower-case) that denote shared runtimes or system caches.
const PROTECTED_NAMES: &[&str] = &[
    "common files",
    "windowsapps",
    "modifiablewindowsapps",
    "reference assemblies",
    "package cache",
    "software distribution",
    "softwaredistribution",
    "winsxs",
    "assembly",
    "microsoft.net",
    "installer",
    "config.msi",
    "$recycle.bin",
    "system volume information",
    "recovery",
    "driverstore",
    "driver cache",
    "syswow64",
    "system32",
    "systemapps",
    "windows kits",
    "windows defender",
    "microsoft visual studio",
    "microsoft visual c++",
    "dotnet",
    "windowspowershell",
    "msbuild",
    "internet explorer",
    "iis",
    "msocache",
    "prefetch",
    "catroot",
    "catroot2",
    "fontcache",
    "serviceprofiles",
    "protection",
    "repository",
    "windows nt",
    "currentversion",
    "cryptography",
    "schedule",
    "eventlog",
    "wbem",
];

/// Tokens that mark a folder as a shared runtime (never removed by this application).
const SHARED_RUNTIME_TOKENS: &[&str] = &[
    "redistributable",
    "vcredist",
    "dotnet",
    "netfx",
    "directx",
    "windows desktop runtime",
    "runtime library",
    "shared runtime",
];

/// System files that are never touched wherever they appear.
const SYSTEM_FILES: &[&str] = &[
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "ntuser.dat",
    "ntuser.dat.log",
    "ntuser.dat.log1",
    "ntuser.dat.log2",
    "usrclass.dat",
    "usrclass.dat.log",
    "desktop.ini",
    "thumbs.db",
    "bootmgr",
    "bootnxt",
    "bootsect.bak",
    "ntldr",
    "boot.ini",
    "system.dat",
    "user.dat",
    "sa.log",
    "edb.log",
    "registry.rgba",
    "iconcache.db",
];

/// Personal folders below the user profile that hold documents rather than application data.
const PERSONAL_FOLDERS: &[&str] = &[
    "documents",
    "downloads",
    "pictures",
    "music",
    "videos",
    "desktop",
    "onedrive",
    "dropbox",
    "googledrive",
    "icloud~",
    "favorites",
    "links",
    "saved games",
    "searches",
    "contacts",
    "3d objects",
    "recordings",
    "camera roll",
];

/// Service start types that denote kernel/boot drivers (never modified).
const BOOT_START_TYPES: [ServiceStartType; 2] = [ServiceStartType::Boot, ServiceStartType::System];

/// Core Windows services that are never touched.
const CORE_SERVICES: &[&str] = &[
    "winmgmt",
    "dhcp",
    "dnscache",
    "eventlog",
    "lanmanserver",
    "lanmanworkstation",
    "rpcss",
    "schedule",
    "spooler",
    "themes",
    "wuauserv",
    "trustedinstaller",
    "msiserver",
    "cryptsvc",
    "gpsvc",
    "samss",
    "netlogon",
    "nsi",
    "dcomlaunch",
    "plugplay",
    "power",
    "profsvc",
    "rpclocator",
    "lmhosts",
    "netman",
    "nlasvc",
    "w32time",
    "wsearch",
    "iphlpsvc",
];

/// Windows maintenance task folders (never modified).
const WINDOWS_TASK_FOLDERS: &[&str] = &[
    r"\Microsoft\Windows\",
    r"\Microsoft\Office\",
    r"\Microsoft\WindowsNT\",
];

/// Result of a safety evaluation.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SafetyCheck {
    pub allowed: bool,
    pub reasons: Vec<String>,
    pub requires_admin: bool,
    /// The tree contains reparse points: it can only be moved on the same volume.
    pub contains_links: bool,
    pub warning: Option<String>,
}

impl SafetyCheck {
    pub fn allowed() -> SafetyCheck {
        SafetyCheck {
            allowed: true,
            reasons: Vec::new(),
            requires_admin: false,
            contains_links: false,
            warning: None,
        }
    }

    pub fn blocked(reason: impl Into<String>) -> SafetyCheck {
        let mut check = SafetyCheck::allowed();
        check.reasons.push(reason.into());
        check.allowed = false;
        check
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> SafetyCheck {
        let reason = reason.into();
        if !reason.is_empty() && !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
        self.allowed = false;
        self
    }

    pub fn summary(&self) -> String {
        if self.allowed {
            match &self.warning {
                Some(warning) => format!("Allowed with warning: {warning}"),
                None => "Allowed".to_string(),
            }
        } else {
            self.reasons.join("; ")
        }
    }
}

/// The policy state: known locations, elevation and cleanup settings.
#[derive(Debug, Clone)]
pub struct SafetyPolicy {
    pub known: KnownPaths,
    pub elevated: bool,
    /// Medium-confidence items are accepted only when the user selected them deliberately.
    pub accept_medium: bool,
    /// Ceiling for `accept_medium`: false when the settings rule Medium-confidence items
    /// out (no quarantine). The caller's confirmation can never override it.
    pub medium_allowed: bool,
    /// Windows directory key (`c:/windows`), always protected.
    pub windows_key: String,
    /// All drive roots (`c:/` ... `z:/`), never touched.
    pub drive_roots: Vec<String>,
}

impl SafetyPolicy {
    /// Build the policy from the current known paths and elevation state. `accept_medium`
    /// is derived from the settings: medium items are only accepted when quarantining is
    /// enabled and confirmations are on (the normalizer forces the latter).
    pub fn new(known: &KnownPaths, elevated: bool, settings: &CleanupSettings) -> Self {
        let mut policy = Self::for_locations(known.clone(), elevated);
        policy.medium_allowed = settings.require_confirmation && settings.quarantine_enabled;
        policy.accept_medium = policy.medium_allowed;
        policy
    }

    /// A policy for tests and dry runs that only knows the given locations.
    pub fn for_locations(known: KnownPaths, elevated: bool) -> Self {
        let windows_key = known
            .windows_dir
            .as_ref()
            .map(|p| winpath::key(&p.to_string_lossy()))
            .unwrap_or_else(|| "c:/windows".to_string());
        SafetyPolicy {
            known,
            elevated,
            accept_medium: false,
            medium_allowed: true,
            windows_key,
            drive_roots: drive_roots(),
        }
    }

    /// Keys of all authorized application locations (the roots themselves excluded).
    pub fn authorized_roots(&self) -> Vec<String> {
        let mut roots: Vec<String> = self
            .known
            .application_roots()
            .into_iter()
            .chain(self.known.shortcut_roots())
            .map(|(path, _)| winpath::key(&path.to_string_lossy()))
            .collect();
        if let Some(temp) = &self.known.temp_dir {
            roots.push(winpath::key(&temp.to_string_lossy()));
        }
        roots.sort();
        roots.dedup();
        roots
    }

    /// Whether `path_key` lies inside one of the authorized locations (not being the root itself).
    pub fn is_authorized_location(&self, path_key: &str) -> bool {
        self.authorized_roots()
            .iter()
            .any(|root| winpath::is_within(path_key, root) && *root != path_key)
    }

    fn program_files_keys(&self) -> Vec<String> {
        [&self.known.program_files, &self.known.program_files_x86]
            .into_iter()
            .flatten()
            .map(|p| winpath::key(&p.to_string_lossy()))
            .collect()
    }

    fn shortcut_root_keys(&self) -> Vec<String> {
        self.known
            .shortcut_roots()
            .into_iter()
            .map(|(p, _)| winpath::key(&p.to_string_lossy()))
            .collect()
    }

    /// Personal folders below the user profile (documents, downloads, ...).
    fn is_personal_folder(&self, path_key: &str) -> bool {
        let Some(profile) = &self.known.user_profile else {
            return false;
        };
        let profile_key = winpath::key(&profile.to_string_lossy());
        let Some(first) = winpath::relative_to(path_key, &profile_key) else {
            return false;
        };
        match first.split_once('/') {
            Some((component, _)) => PERSONAL_FOLDERS.contains(&component),
            None => false,
        }
    }

    /// Whether the path is inside the Windows directory or another protected system location.
    pub fn is_protected_path(&self, path_key: &str) -> Option<String> {
        if self.drive_roots.iter().any(|root| *root == path_key) || winpath::is_root(path_key) {
            return Some("drive roots are never modified".to_string());
        }
        if winpath::is_within(path_key, &self.windows_key) {
            return Some("Windows system directory".to_string());
        }
        if self
            .known
            .application_roots()
            .into_iter()
            .chain(self.known.shortcut_roots())
            .any(|(root, _)| winpath::key(&root.to_string_lossy()) == path_key)
        {
            return Some("a standard application root itself cannot be removed".to_string());
        }
        if self
            .known
            .user_profile
            .as_ref()
            .is_some_and(|profile| winpath::key(&profile.to_string_lossy()) == path_key)
        {
            return Some("the user profile itself cannot be removed".to_string());
        }
        let components = components_of(path_key);
        for component in &components {
            if PROTECTED_NAMES.contains(&component.as_str()) {
                return Some(format!("protected system location (\"{component}\")"));
            }
        }
        for component in &components {
            if SHARED_RUNTIME_TOKENS
                .iter()
                .any(|token| component.contains(token))
            {
                return Some(format!("shared runtime location (\"{component}\")"));
            }
        }
        // `Microsoft` as a directory component outside Program Files denotes system data
        // (e.g. ProgramData\Microsoft, AppData\Local\Microsoft) except for the shortcut roots.
        if components.iter().any(|c| c == "microsoft")
            && !self
                .program_files_keys()
                .iter()
                .any(|root| winpath::is_within(path_key, root))
            && !self
                .shortcut_root_keys()
                .iter()
                .any(|root| winpath::is_within(path_key, root))
        {
            return Some("Microsoft system data location".to_string());
        }
        None
    }

    /// Policy check of a file-system item based on its display location (no disk access).
    pub fn check_filesystem(&self, item: &ScanItem) -> SafetyCheck {
        let mut check = self.confidence_gate(item);
        if let Err(reason) = validator::validate_filesystem_path(&item.location) {
            return check.with_reason(format!("Invalid path: {reason}"));
        }
        let key = winpath::key(&item.location);
        if let Some(reason) = self.is_protected_path(&key) {
            return check.with_reason(reason);
        }
        let components = components_of(&key);
        let Some(name) = components.last() else {
            return check.with_reason("The path has no components".to_string());
        };
        if item.kind == ComponentKind::File && SYSTEM_FILES.contains(&name.as_str()) {
            return check.with_reason(format!("\"{name}\" is a Windows system file"));
        }
        if !self.is_authorized_location(&key) && item.confidence != Confidence::High {
            check = check.with_reason("Outside standard application locations: only structurally proven items can be removed".to_string());
        }
        if self.is_personal_folder(&key) && item.confidence != Confidence::High {
            check = check.with_reason(
                "Personal folder: only structurally proven items can be removed".to_string(),
            );
        }
        check.requires_admin = self.in_protected_area(&key) && !self.elevated;
        check
    }

    /// On-disk checks of a file-system item: existence, reparse points and links inside a tree.
    pub fn inspect_filesystem(&self, item: &ScanItem, native_path: &Path) -> SafetyCheck {
        let mut check = self.check_filesystem(item);
        if !check.allowed {
            return check;
        }
        if let Some(display) =
            winpath::is_absolute(&item.location).then(|| winpath::key(&item.location))
        {
            let native_key = winpath::key(&native_path.to_string_lossy());
            if display != native_key && cfg!(windows) {
                return check
                    .with_reason("The path on disk does not match the validated path".to_string());
            }
        }
        match filesystem::entry_kind(native_path) {
            Ok(EntryKind::Link) => {
                check.with_reason("Reparse points (links, junctions) are never moved".to_string())
            }
            Ok(EntryKind::Directory) => match filesystem::find_link_within(native_path) {
                Ok(Some(_)) => {
                    check.contains_links = true;
                    check
                }
                Ok(None) => check,
                Err(error) => check.with_reason(format!("Cannot inspect the item: {error}")),
            },
            Ok(EntryKind::File) => check,
            Err(error) => check.with_reason(format!("The item is not accessible: {error}")),
        }
    }

    fn in_protected_area(&self, key: &str) -> bool {
        self.program_files_keys()
            .iter()
            .any(|root| winpath::is_within(key, root))
            || self
                .known
                .program_data
                .as_ref()
                .map(|p| winpath::key(&p.to_string_lossy()))
                .is_some_and(|root| winpath::is_within(key, &root))
            || self
                .known
                .common_start_menu_programs
                .as_ref()
                .map(|p| winpath::key(&p.to_string_lossy()))
                .is_some_and(|root| winpath::is_within(key, &root))
    }

    /// Evaluate the deletion of a registry key.
    pub fn check_registry_key(
        &self,
        root: RegRoot,
        view: RegView,
        key_path: &str,
        item: &ScanItem,
    ) -> SafetyCheck {
        let mut check = self.confidence_gate(item);
        if let Err(reason) = validator::validate_registry_path(root, key_path) {
            check = check.with_reason(format!("Registry location refused: {reason}"));
        }
        if self.is_shared_com_registration(key_path, item) {
            check = check.with_reason(
                "Shared COM registration without reliable ownership evidence".to_string(),
            );
        }
        if !check.reasons.is_empty() {
            check.allowed = false;
            return check;
        }
        check.requires_admin = root == RegRoot::Hklm && !self.elevated;
        let _ = view;
        check
    }

    /// Evaluate the deletion of a registry value.
    pub fn check_registry_value(
        &self,
        root: RegRoot,
        _view: RegView,
        key_path: &str,
        name: &str,
        item: &ScanItem,
    ) -> SafetyCheck {
        let mut check = self.confidence_gate(item);
        if let Err(reason) = validator::validate_registry_value_removal(root, key_path, name) {
            check = check.with_reason(format!("Registry location refused: {reason}"));
        }
        if item.kind == ComponentKind::StartupEntry {
            if let Some(command) = &item.details.startup_command {
                if let Some(reason) = self.startup_command_risk(command) {
                    check = check.with_reason(reason);
                }
            }
        }
        if !check.reasons.is_empty() {
            check.allowed = false;
            return check;
        }
        check.requires_admin = root == RegRoot::Hklm && !self.elevated;
        check
    }

    /// Startup commands that run a program from the Windows directory or a shared
    /// Windows location are never touched: they belong to the system, not to an
    /// application, whatever the confidence is.
    fn startup_command_risk(&self, command: &str) -> Option<String> {
        let (Some(program), _) = crate::windows::services::split_service_command(command) else {
            return None;
        };
        let key = winpath::key(&program);
        if winpath::is_within(&key, &self.windows_key) {
            return Some("Startup entry runs from the Windows directory".to_string());
        }
        if self.is_protected_path(&key).is_some() {
            return Some("Startup entry runs from a shared Windows location".to_string());
        }
        None
    }

    /// COM registrations are only removed when the server path proves ownership.
    fn is_shared_com_registration(&self, key_path: &str, item: &ScanItem) -> bool {
        let lower = winpath::normalize(key_path).to_lowercase();
        let is_com = lower.contains("classes/clsid/") || lower.contains("classes/interface/");
        is_com
            && !item.evidence.iter().any(|e| {
                matches!(
                    e.signal,
                    Signal::ExecutableReference
                        | Signal::InsideInstallLocation
                        | Signal::ProductCode
                        | Signal::InstallLocation
                )
            })
    }

    /// Evaluate a service, task or startup entry.
    pub fn check_component(&self, item: &ScanItem) -> SafetyCheck {
        let mut check = self.confidence_gate(item);
        if let Some(service) = &item.details.service {
            if BOOT_START_TYPES.contains(&service.start_type) {
                check = check
                    .with_reason("Boot and kernel driver services are never modified".to_string());
            }
            if CORE_SERVICES
                .iter()
                .any(|name| service.name.eq_ignore_ascii_case(name))
            {
                check = check.with_reason("Core Windows service".to_string());
            }
            if let Some(path) = &service.binary_path {
                let key = winpath::key(path);
                if winpath::is_within(&key, &self.windows_key)
                    || self.is_protected_path(&key).is_some()
                {
                    check = check
                        .with_reason("Service runs from a Windows or shared location".to_string());
                }
            }
            if service.binary_path.is_none() {
                check = check.with_reason("Service executable could not be resolved".to_string());
            }
        }
        if let Some(task) = &item.details.task {
            if is_windows_task_folder(&task.path) {
                check =
                    check.with_reason("Windows maintenance tasks are never modified".to_string());
            }
            if let Some(executable) = &task.executable {
                if winpath::is_within(&winpath::key(executable), &self.windows_key) {
                    check = check.with_reason("Task runs from the Windows directory".to_string());
                }
            }
        }
        if let Some(command) = &item.details.startup_command {
            if let Some(reason) = self.startup_command_risk(command) {
                check = check.with_reason(reason);
            }
        }
        if item.kind == ComponentKind::StartupEntry
            && item.details.startup_command.is_none()
            && item.details.task.is_none()
        {
            check = check.with_reason("Startup command is unknown".to_string());
        }
        if !check.reasons.is_empty() {
            check.allowed = false;
            return check;
        }
        check.requires_admin = !self.elevated
            && matches!(
                item.kind,
                ComponentKind::Service | ComponentKind::ScheduledTask
            );
        check
    }

    fn confidence_gate(&self, item: &ScanItem) -> SafetyCheck {
        let mut check = SafetyCheck::allowed();
        match item.confidence {
            Confidence::High => {}
            Confidence::Medium if self.accept_medium && !item.ambiguous => {}
            Confidence::Medium => {
                check = check.with_reason(
                    "Medium confidence: requires explicit review and selection".to_string(),
                )
            }
            Confidence::Low => {
                check =
                    check.with_reason("Low confidence: ownership is not established".to_string())
            }
        }
        if item.ambiguous {
            check = check
                .with_reason("Another installed application also matches this item".to_string());
        }
        if item.may_contain_user_data {
            check.warning = Some("This location may contain personal settings or data".to_string());
        }
        check
    }
}

/// Whether a startup entry may be toggled: it must reference a known executable outside the
/// Windows directory (or be a Startup-folder item).
pub fn is_toggleable_startup(entry: &crate::windows::startup::StartupEntry) -> bool {
    match &entry.exe_path {
        Some(exe) => !winpath::normalize(exe).to_lowercase().contains("/windows/"),
        None => entry.file_path.is_some(),
    }
}

fn components_of(path_key: &str) -> Vec<String> {
    path_key
        .split('/')
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect()
}

fn drive_roots() -> Vec<String> {
    (b'a'..=b'z')
        .map(|letter| format!("{}:/", letter as char))
        .collect()
}

/// Whether a scheduled task lives inside one of the Windows maintenance folders. Task
/// paths are case-insensitive on Windows, so `\MICROSOFT\WINDOWS\...` is the same
/// protected folder as `\Microsoft\Windows\...`; the comparison keeps a separator after
/// the folder name so that `\Microsoft\WindowsNT\x` is not taken for `\Microsoft\Windows`.
fn is_windows_task_folder(path: &str) -> bool {
    let path = winpath::key(path);
    let path = path.trim_end_matches('/');
    WINDOWS_TASK_FOLDERS
        .iter()
        .any(|folder| path.starts_with(&format!("{}/", winpath::key(folder).trim_end_matches('/'))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::scan_result::Evidence;
    use crate::models::scan_result::RegistryRef;
    use crate::windows::scheduled_tasks::TaskInfo;
    use crate::windows::services::{ServiceInfo, ServiceState};

    fn policy() -> SafetyPolicy {
        SafetyPolicy::for_locations(KnownPaths::windows_layout(), false)
    }

    fn item(kind: ComponentKind, path: impl Into<String>, confidence: Confidence) -> ScanItem {
        let path = path.into();
        let name = winpath::file_name(&path).to_string();
        let mut item = ScanItem::new(kind, name, path);
        item.confidence = confidence;
        item.evidence = vec![Evidence {
            signal: Signal::NameExact,
            detail: "test".into(),
        }];
        item
    }

    #[test]
    fn high_confidence_item_in_program_files_is_allowed_but_needs_admin() {
        let policy = policy();
        let zoom = item(
            ComponentKind::Directory,
            r"C:\Program Files\Zoom",
            Confidence::High,
        );
        let check = policy.check_filesystem(&zoom);
        assert!(check.allowed, "{:?}", check.reasons);
        assert!(check.requires_admin, "Program Files needs elevation");
        let elevated = SafetyPolicy::for_locations(policy.known.clone(), true);
        assert!(!elevated.check_filesystem(&zoom).requires_admin);
        let appdata = item(
            ComponentKind::Directory,
            r"C:\Users\user\AppData\Roaming\Zoom",
            Confidence::High,
        );
        let check = policy.check_filesystem(&appdata);
        assert!(check.allowed, "{:?}", check.reasons);
        assert!(
            !check.requires_admin,
            "per-user locations do not need elevation"
        );
    }

    #[test]
    fn medium_and_low_confidence_need_review_or_are_blocked() {
        let mut policy = policy();
        let medium = item(
            ComponentKind::Directory,
            r"C:\Program Files\Zoomish",
            Confidence::Medium,
        );
        assert!(
            !policy.check_filesystem(&medium).allowed,
            "medium requires explicit selection"
        );
        policy.accept_medium = true;
        assert!(policy.check_filesystem(&medium).allowed);
        let low = item(
            ComponentKind::Directory,
            r"C:\Program Files\Zoomish",
            Confidence::Low,
        );
        assert!(!policy.check_filesystem(&low).allowed);
        let mut ambiguous = medium.clone();
        ambiguous.ambiguous = true;
        assert!(
            !policy.check_filesystem(&ambiguous).allowed,
            "ambiguous items never pass"
        );
    }

    #[test]
    fn protected_locations_are_blocked() {
        let policy = policy();
        let windows = item(
            ComponentKind::Directory,
            r"C:\Windows\Temp\Leftover",
            Confidence::High,
        );
        let check = policy.check_filesystem(&windows);
        assert!(!check.allowed && check.reasons[0].contains("Windows system"));
        let common = item(
            ComponentKind::Directory,
            r"C:\Program Files\Common Files\Zoom",
            Confidence::High,
        );
        let check = policy.check_filesystem(&common);
        assert!(
            !check.allowed && check.reasons[0].contains("protected"),
            "{:?}",
            check.reasons
        );
        let runtime = item(
            ComponentKind::Directory,
            r"C:\Program Files\Microsoft Visual C++ 2015 Redistributable\x64",
            Confidence::High,
        );
        let check = policy.check_filesystem(&runtime);
        assert!(
            check.reasons.iter().any(|r| r.contains("shared runtime")),
            "{:?}",
            check.reasons
        );
        let root_itself = item(
            ComponentKind::Directory,
            r"C:\Program Files",
            Confidence::High,
        );
        assert!(!policy.check_filesystem(&root_itself).allowed);
        let ms_data = item(
            ComponentKind::Directory,
            r"C:\ProgramData\Microsoft\Windows\Zoom",
            Confidence::High,
        );
        assert!(
            !policy.check_filesystem(&ms_data).allowed,
            "Microsoft system data"
        );
        assert!(
            !policy
                .check_filesystem(&item(
                    ComponentKind::Directory,
                    r"C:\Users\user",
                    Confidence::High
                ))
                .allowed
        );
        assert!(policy.is_protected_path("c:/").is_some());
        assert!(policy
            .is_protected_path("c:/windows/system32/drivers")
            .is_some());
        assert!(policy
            .is_protected_path("c:/program files (x86)/common files")
            .is_some());
        assert!(policy
            .is_protected_path("c:/program files/dotnet")
            .is_some());
        assert!(policy
            .is_protected_path("c:/users/alice/documents")
            .is_none());
        assert!(
            policy
                .is_protected_path("c:/program files/microsoft office")
                .is_none(),
            "apps named Microsoft X in Program Files are not system data"
        );
        assert!(
            policy
                .is_protected_path(
                    "c:/users/user/appdata/roaming/microsoft/windows/start menu/programs/zoom"
                )
                .is_none(),
            "shortcut roots are exempt"
        );
    }

    #[test]
    fn system_files_are_blocked_by_name() {
        let policy = policy();
        let system_file = item(
            ComponentKind::File,
            r"C:\ProgramData\App\pagefile.sys",
            Confidence::High,
        );
        let check = policy.check_filesystem(&system_file);
        assert!(
            check.reasons.iter().any(|r| r.contains("system file")),
            "{:?}",
            check.reasons
        );
        let directory = item(
            ComponentKind::Directory,
            r"C:\ProgramData\App\pagefile.sys",
            Confidence::High,
        );
        assert!(
            policy.check_filesystem(&directory).allowed,
            "a folder with that name is not a system file"
        );
    }

    #[test]
    fn links_are_never_moved() {
        // The layout keeps the display path and the path on disk in agreement on every
        // platform (see `crate::test_support`).
        let layout = crate::test_support::Layout::new();
        let policy = SafetyPolicy::for_locations(layout.known.clone(), false);
        let target = layout.path("ProgramData/Real");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep.txt"), "x").unwrap();
        std::fs::create_dir_all(layout.path("Program Files")).unwrap();
        let link = layout.path("Program Files/ZoomLink");
        if crate::utils::create_symlink(&target, &link).is_err() {
            eprintln!("links are not permitted on this machine; link checks skipped");
            return;
        }
        let check = policy.inspect_filesystem(
            &item(
                ComponentKind::Directory,
                layout.display(&link),
                Confidence::High,
            ),
            &link,
        );
        assert!(
            !check.allowed && check.reasons.iter().any(|r| r.contains("Reparse")),
            "{:?}",
            check.reasons
        );
        let with_link = layout.path("Program Files/ZoomDir");
        std::fs::create_dir_all(&with_link).unwrap();
        if crate::utils::create_symlink(&target, &with_link.join("link")).is_err() {
            eprintln!("links are not permitted on this machine; tree link checks skipped");
            return;
        }
        let check = policy.inspect_filesystem(
            &item(
                ComponentKind::Directory,
                layout.display(&with_link),
                Confidence::High,
            ),
            &with_link,
        );
        assert!(
            check.allowed && check.contains_links,
            "trees with links are flagged for same-volume moves only: {check:?}"
        );
        let missing = layout.path("Program Files/Gone");
        let check = policy.inspect_filesystem(
            &item(
                ComponentKind::Directory,
                layout.display(&missing),
                Confidence::High,
            ),
            &missing,
        );
        assert!(!check.allowed);
    }

    #[test]
    fn paths_outside_authorized_locations_need_structural_proof() {
        let policy = policy();
        let medium = item(
            ComponentKind::Directory,
            r"D:\Apps\Zoom",
            Confidence::Medium,
        );
        let check = policy.check_filesystem(&medium);
        assert!(
            !check.allowed && check.reasons.iter().any(|r| r.contains("Outside standard")),
            "{:?}",
            check.reasons
        );
        let high = item(ComponentKind::Directory, r"D:\Apps\Zoom", Confidence::High);
        assert!(
            policy.check_filesystem(&high).allowed,
            "installations on custom drives are allowed with proof"
        );
        let docs = item(
            ComponentKind::Directory,
            r"C:\Users\user\Documents\Zoom",
            Confidence::Medium,
        );
        assert!(
            policy
                .check_filesystem(&docs)
                .reasons
                .iter()
                .any(|r| r.contains("Personal")),
            "documents need proof"
        );
        let traversal = item(
            ComponentKind::Directory,
            r"C:\Program Files\App\..\Windows",
            Confidence::High,
        );
        let check = policy.check_filesystem(&traversal);
        assert!(!check.allowed && check.reasons.iter().any(|r| r.contains("Invalid path")));
        let relative = item(ComponentKind::Directory, r"App\Zoom", Confidence::High);
        assert!(!policy.check_filesystem(&relative).allowed);
        assert!(policy.is_authorized_location("c:/users/user/appdata/local/zoom"));
        assert!(policy.is_authorized_location("c:/users/user/.zoom"));
        assert!(!policy.is_authorized_location("d:/apps/zoom"));
    }

    #[test]
    fn registry_rules() {
        let policy = policy();
        let mut item = ScanItem::new(ComponentKind::RegistryKey, "Zoom", r"HKCU\Software\Zoom");
        item.confidence = Confidence::High;
        let check =
            policy.check_registry_key(RegRoot::Hkcu, RegView::System64, r"Software\Zoom", &item);
        assert!(check.allowed && !check.requires_admin);
        let check =
            policy.check_registry_key(RegRoot::Hklm, RegView::System64, r"SOFTWARE\Zoom", &item);
        assert!(
            check.allowed && check.requires_admin,
            "HKLM writes need elevation"
        );
        let check = policy.check_registry_key(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            &item,
        );
        assert!(!check.allowed);
        let mut com = ScanItem::new(
            ComponentKind::RegistryKey,
            "{01234567-89AB-CDEF-0123-456789ABCDEF}",
            r"HKLM\SOFTWARE\Classes\CLSID\{01234567-89AB-CDEF-0123-456789ABCDEF}",
        );
        com.confidence = Confidence::High;
        com.evidence = vec![Evidence {
            signal: Signal::ExecutableReference,
            detail: "inside install dir".into(),
        }];
        let check = policy.check_registry_key(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Classes\CLSID\{01234567-89AB-CDEF-0123-456789ABCDEF}",
            &com,
        );
        assert!(check.allowed, "{check:?}");
        com.evidence = vec![Evidence {
            signal: Signal::NameExact,
            detail: "name".into(),
        }];
        assert!(
            !policy
                .check_registry_key(
                    RegRoot::Hklm,
                    RegView::System64,
                    r"SOFTWARE\Classes\CLSID\{01234567-89AB-CDEF-0123-456789ABCDEF}",
                    &com
                )
                .allowed,
            "shared COM refused without proof"
        );
        let mut value = ScanItem::new(
            ComponentKind::RegistryValue,
            "Zoom",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Zoom",
        );
        value.registry = Some(RegistryRef::new(
            RegRoot::Hkcu,
            RegView::System64,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ));
        value.confidence = Confidence::High;
        assert!(
            policy
                .check_registry_value(
                    RegRoot::Hkcu,
                    RegView::System64,
                    r"Software\Microsoft\Windows\CurrentVersion\Run",
                    "Zoom",
                    &value
                )
                .allowed
        );
        assert!(
            !policy
                .check_registry_value(
                    RegRoot::Hkcu,
                    RegView::System64,
                    r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
                    "x",
                    &value
                )
                .allowed
        );
        assert_eq!(
            value.registry.unwrap().full_path(),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        );
    }

    #[test]
    fn component_rules() {
        let policy = policy();
        let mut service = ScanItem::new(ComponentKind::Service, "zoomsvc", "zoomsvc");
        service.confidence = Confidence::High;
        service.details.service = Some(ServiceInfo {
            name: "zoomsvc".into(),
            display_name: "Zoom Service".into(),
            raw_binary_path: None,
            binary_path: Some(r"C:\Program Files\Zoom\zoomsvc.exe".into()),
            arguments: None,
            state: ServiceState::Running,
            start_type: ServiceStartType::Auto,
            account: None,
        });
        let check = policy.check_component(&service);
        assert!(
            check.allowed && check.requires_admin,
            "services need elevation"
        );
        service.details.service.as_mut().unwrap().start_type = ServiceStartType::Boot;
        assert!(!policy.check_component(&service).allowed);
        service.details.service.as_mut().unwrap().start_type = ServiceStartType::Auto;
        service.details.service.as_mut().unwrap().binary_path =
            Some(r"C:\Windows\System32\zoomsvc.exe".into());
        assert!(
            !policy.check_component(&service).allowed,
            "services running from Windows are protected"
        );
        let mut task = ScanItem::new(
            ComponentKind::ScheduledTask,
            "Zoom Update",
            r"\Zoom\Zoom Update",
        );
        task.confidence = Confidence::High;
        task.details.task = Some(TaskInfo {
            name: "Zoom Update".into(),
            path: r"\Zoom\Zoom Update".into(),
            enabled: true,
            state: "Ready".into(),
            executable: Some(r"C:\Program Files\Zoom\zoom.exe".into()),
            arguments: None,
            working_directory: None,
            author: None,
            description: None,
        });
        assert!(policy.check_component(&task).allowed);
        task.details.task.as_mut().unwrap().path = r"\Microsoft\Windows\Zoom".to_string();
        assert!(
            !policy.check_component(&task).allowed,
            "Windows tasks are protected"
        );
        for odd_case in [
            r"\MICROSOFT\WINDOWS\AutoFoo",
            r"\microsoft\officE\Office ClickToRun",
            r"\Microsoft\WindowsNT\Verification",
        ] {
            task.details.task.as_mut().unwrap().path = odd_case.to_string();
            assert!(
                !policy.check_component(&task).allowed,
                "protected whatever the casing: {odd_case}"
            );
        }
        task.details.task.as_mut().unwrap().path = r"\Microsoft\WindowsTools\Zoom".to_string();
        assert!(
            policy.check_component(&task).allowed,
            "a sibling folder whose name merely starts with the protected name is not protected"
        );
    }
}
