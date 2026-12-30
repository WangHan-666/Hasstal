//! Windows components (services, scheduled tasks, startup entries): collection,
//! ownership association and safe state changes.
//!
//! Components are only *disabled* or *enabled* here; removal goes through the cleanup
//! engine, which backs up the configuration first and applies the safety policy.
//! Windows components (services running from the Windows directory, `\Microsoft\Windows\`
//! tasks) are flagged and never touched.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::core::matching::{self, Identity};
use crate::core::scanner::MIN_SCORE;
use crate::models::application::InstalledApp;
use crate::models::scan_result::{ComponentKind, Confidence, ScanItem};
use crate::utils::winpath;
use crate::utils::Result;
use crate::windows::filesystem::KnownPaths;
use crate::windows::registry::{RegRoot, RegValueData, RegView, Registry};
use crate::windows::scheduled_tasks::{TaskController, TaskInfo};
use crate::windows::services::{ServiceController, ServiceInfo, ServiceStartType};
use crate::windows::startup::{
    collect_registry_startups, collect_startup_folder_entries, StartupEntry, StartupSource,
};

/// A component together with its most likely owner.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ComponentEntry {
    pub item: ScanItem,
    /// Name of the installed application that owns the component, when identified.
    pub owner: Option<String>,
    /// Ownership is not established beyond doubt (several or weak matches).
    pub ambiguous: bool,
    /// Belongs to Windows itself; never modified.
    pub windows_component: bool,
    /// Whether the component is currently active (`None` when the state is unknown).
    pub enabled: Option<bool>,
}

impl ComponentEntry {
    /// The component's state after a toggle (services and tasks can be enabled or disabled).
    pub fn toggled_enabled(&self) -> bool {
        !self.enabled.unwrap_or(true)
    }
}

/// All components found on the machine.
#[derive(Debug, Clone, Default)]
pub struct ComponentCatalog {
    pub services: Vec<ServiceInfo>,
    pub tasks: Vec<TaskInfo>,
    pub startups: Vec<StartupEntry>,
}

impl ComponentCatalog {
    pub fn len(&self) -> usize {
        self.services.len() + self.tasks.len() + self.startups.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Collect services, tasks and startup entries. Unreadable sources are skipped and
/// reported through the tracing log.
pub fn collect(
    services: &dyn ServiceController,
    tasks: &dyn TaskController,
    registry: &dyn Registry,
    known: &KnownPaths,
) -> ComponentCatalog {
    ComponentCatalog {
        services: services.list().unwrap_or_default(),
        tasks: tasks.list().unwrap_or_default(),
        startups: collect_registry_startups(registry)
            .into_iter()
            .chain(collect_startup_folder_entries(known))
            .collect(),
    }
}

/// Best owner for a component: the application with the highest score, flagged when
/// several applications match equally well.
fn best_owner(
    identities: &[(String, Identity)],
    score: impl Fn(&Identity) -> matching::Match,
) -> Option<(String, u32, bool)> {
    let mut owner: Option<(String, u32, bool)> = None;
    for (name, identity) in identities {
        let m = score(identity);
        if m.score < MIN_SCORE {
            continue;
        }
        owner = Some(match owner {
            Some((_, best, _)) if m.score < best => owner?,
            Some((_, best, _)) => (name.clone(), best, true),
            None => (name.clone(), m.score, false),
        });
    }
    owner
}

fn best_match(
    identities: &[(String, Identity)],
    score: impl Fn(&Identity) -> matching::Match,
) -> matching::Match {
    let mut best = matching::Match::default();
    for (_, identity) in identities {
        let m = score(identity);
        if m.score > best.score {
            best = m;
        }
    }
    best
}

fn with_match(mut item: ScanItem, m: matching::Match) -> ScanItem {
    item.evidence = m.evidence;
    item.score = m.score;
    item.confidence = if m.score >= MIN_SCORE {
        m.confidence
    } else {
        Confidence::Low
    };
    item.reasons = item.evidence.iter().map(|e| e.detail.clone()).collect();
    item
}

/// Associate every component with the best-matching installed application.
pub fn associate(
    catalog: &ComponentCatalog,
    apps: &[InstalledApp],
    known: &KnownPaths,
) -> Vec<ComponentEntry> {
    let identities: Vec<(String, Identity)> = apps
        .iter()
        .filter(|a| !a.is_hidden_entry())
        .map(|a| (a.name.clone(), Identity::from_app(a)))
        .collect();
    let windows_key = known
        .windows_dir
        .as_ref()
        .map(|w| winpath::key(&w.to_string_lossy()));
    let from_windows = |exe: &str| {
        windows_key
            .as_deref()
            .is_some_and(|w| winpath::is_within(&winpath::key(exe), w))
    };
    let mut out = Vec::with_capacity(catalog.len());
    for service in &catalog.services {
        let owner = best_owner(&identities, |i| {
            matching::score_component(
                i,
                service.binary_path.as_deref(),
                Some(&service.display_name),
            )
        });
        let item = with_match(
            ScanItem::new(
                ComponentKind::Service,
                &service.name,
                format!(
                    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}",
                    service.name
                ),
            ),
            best_match(&identities, |i| {
                matching::score_component(
                    i,
                    service.binary_path.as_deref(),
                    Some(&service.display_name),
                )
            }),
        );
        let mut item = item;
        item.details.service = Some(service.clone());
        let core = CORE_SERVICES.contains(&service.name.to_lowercase().as_str());
        out.push(ComponentEntry {
            item,
            owner: owner.as_ref().map(|(n, _, _)| n.clone()),
            ambiguous: owner.is_some_and(|(_, _, t)| t),
            windows_component: core || service.binary_path.as_deref().is_some_and(from_windows),
            enabled: Some(service.start_type != ServiceStartType::Disabled),
        });
    }
    for task in &catalog.tasks {
        let owner = best_owner(&identities, |i| {
            matching::score_component(i, task.executable.as_deref(), Some(&task.name))
        });
        let mut item = with_match(
            ScanItem::new(
                ComponentKind::ScheduledTask,
                &task.name,
                format!("Task {}", task.path),
            ),
            best_match(&identities, |i| {
                matching::score_component(i, task.executable.as_deref(), Some(&task.name))
            }),
        );
        item.details.task = Some(task.clone());
        out.push(ComponentEntry {
            item,
            owner: owner.as_ref().map(|(n, _, _)| n.clone()),
            ambiguous: owner.is_some_and(|(_, _, t)| t),
            windows_component: task.path.starts_with("\\Microsoft\\Windows\\"),
            enabled: Some(task.enabled),
        });
    }
    for startup in &catalog.startups {
        let owner = best_owner(&identities, |i| {
            matching::score_component(i, startup.exe_path.as_deref(), Some(&startup.name))
        });
        let location = match (&startup.registry, &startup.file_path) {
            (Some(_), _) => format!("{}\\{}", startup.location, startup.name),
            (None, Some(path)) => path.to_string_lossy().to_string(),
            _ => startup.location.clone(),
        };
        let mut item = with_match(
            ScanItem::new(ComponentKind::StartupEntry, &startup.name, &location),
            best_match(&identities, |i| {
                matching::score_component(i, startup.exe_path.as_deref(), Some(&startup.name))
            }),
        );
        item.registry = startup.registry.clone();
        item.native_path = startup.file_path.clone();
        item.details.startup_command = startup.command.clone();
        out.push(ComponentEntry {
            item,
            owner: owner.as_ref().map(|(n, _, _)| n.clone()),
            ambiguous: owner.is_some_and(|(_, _, t)| t),
            windows_component: startup.exe_path.as_deref().is_some_and(from_windows),
            enabled: None,
        });
    }
    out
}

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
];

impl ComponentEntry {
    /// Components can only be changed when ownership is established and they are not
    /// Windows components.
    pub fn is_modifiable(&self) -> bool {
        !self.windows_component
            && self.owner.is_some()
            && !self.ambiguous
            && self.item.confidence >= Confidence::Medium
    }

    pub fn refusal(&self) -> Option<String> {
        if self.windows_component {
            Some("Windows components are never modified".to_string())
        } else if self.owner.is_none() {
            Some("No installed application claims this component".to_string())
        } else if self.ambiguous {
            Some("Several applications match this component".to_string())
        } else {
            None
        }
    }
}

// ------------------------------------------------------------------ state changes

/// Disable (`Disabled`) or re-enable (`Manual`, never auto-start) a service.
pub fn set_service_enabled(
    services: &dyn ServiceController,
    name: &str,
    enabled: bool,
) -> Result<()> {
    services.set_start_type(
        name,
        if enabled {
            ServiceStartType::Manual
        } else {
            ServiceStartType::Disabled
        },
    )
}

pub fn set_task_enabled(tasks: &dyn TaskController, path: &str, enabled: bool) -> Result<()> {
    tasks.set_enabled(path, enabled)
}

/// Where the approval flag of a startup entry lives.
pub fn startup_approval_key(entry: &StartupEntry) -> Option<(RegRoot, RegView, String)> {
    const CV: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
    match (entry.source, &entry.registry) {
        (StartupSource::StartupFolder, _) => Some((
            RegRoot::Hkcu,
            RegView::System64,
            format!(r"{CV}\StartupFolder"),
        )),
        (_, Some(reference)) => {
            let key = match (reference.root, reference.view) {
                (_, RegView::System32) => format!(r"{CV}\Run32"),
                _ => format!(r"{CV}\Run"),
            };
            Some((reference.root, RegView::System64, key))
        }
        _ => None,
    }
}

/// Whether a startup entry is currently enabled according to Windows' `StartupApproved`
/// flag. `None` when the entry has no approval key; an entry without a flag starts normally.
pub fn startup_enabled(
    registry: &dyn crate::windows::registry::Registry,
    entry: &StartupEntry,
) -> Option<bool> {
    let (root, view, key) = startup_approval_key(entry)?;
    let key = registry.open_key_optional(root, &key, view).ok()??;
    match key.value(&entry.name).ok()? {
        Some(crate::windows::registry::RegValueData::Binary(data)) => {
            Some(data.first().is_none_or(|flag| *flag != 0x03))
        }
        _ => Some(true),
    }
}

/// Enable or disable a startup entry through Windows' own `StartupApproved` mechanism.
/// `enabled == false` keeps the entry but prevents it from starting (reversible).
pub fn set_startup_enabled(
    registry: &dyn Registry,
    entry: &StartupEntry,
    enabled: bool,
) -> Result<()> {
    let Some((root, view, key)) = startup_approval_key(entry) else {
        return Err(crate::utils::Error::Unsupported(
            "this startup entry cannot be toggled".into(),
        ));
    };
    if !crate::core::safety::is_toggleable_startup(entry) {
        return Err(crate::utils::Error::Validation(
            "this startup entry is not eligible for changes".into(),
        ));
    }
    let handle = registry.create_key(root, &key, view)?;
    // 12-byte REG_BINARY: 0x02 = enabled, 0x03 = disabled, followed by the FILETIME of the change.
    let mut data = vec![if enabled { 0x02 } else { 0x03 }, 0, 0, 0];
    data.extend_from_slice(&0u64.to_le_bytes());
    handle.set_value(Some(&entry.name), &RegValueData::Binary(data))
}

/// Whether `cancel` was requested (helper for callers that toggle in loops).
pub fn cancelled(cancel: &AtomicBool) -> bool {
    cancel.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::application::InstallType;
    use crate::windows::mock::{MemoryRegistry, MemoryServiceController, MemoryTaskController};
    use crate::windows::registry::RegValueData as V;
    use crate::windows::services::ServiceState;

    fn zoom() -> InstalledApp {
        let mut app = InstalledApp::new(
            "Zoom",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            RegRoot::Hklm,
            RegView::System64,
        );
        app.install_location = Some(std::path::PathBuf::from(r"C:\Program Files\Zoom"));
        app.uninstall_string = Some(r#""C:\Program Files\Zoom\uninstaller.exe""#.into());
        app.install_type = InstallType::Win32;
        app
    }

    fn catalog() -> ComponentCatalog {
        ComponentCatalog {
            services: vec![
                ServiceInfo {
                    name: "zoomsvc".into(),
                    display_name: "Zoom Service".into(),
                    raw_binary_path: None,
                    binary_path: Some(r"C:\Program Files\Zoom\zoomsvc.exe".into()),
                    arguments: None,
                    state: ServiceState::Running,
                    start_type: ServiceStartType::Auto,
                    account: None,
                },
                ServiceInfo {
                    name: "spooler".into(),
                    display_name: "Print Spooler".into(),
                    raw_binary_path: None,
                    binary_path: Some(r"C:\Windows\System32\spoolsv.exe".into()),
                    arguments: None,
                    state: ServiceState::Running,
                    start_type: ServiceStartType::Auto,
                    account: None,
                },
            ],
            tasks: vec![
                TaskInfo {
                    name: "Zoom Updater".into(),
                    path: r"\Zoom\Zoom Updater".into(),
                    enabled: true,
                    state: "Ready".into(),
                    executable: Some(r"C:\Program Files\Zoom\zoom.exe".into()),
                    arguments: None,
                    working_directory: None,
                    author: None,
                    description: None,
                },
                TaskInfo {
                    name: "Appraiser".into(),
                    path: r"\Microsoft\Windows\Application Experience\Appraiser".into(),
                    enabled: true,
                    state: "Ready".into(),
                    executable: Some(r"C:\Windows\System32\x.exe".into()),
                    arguments: None,
                    working_directory: None,
                    author: None,
                    description: None,
                },
            ],
            startups: vec![StartupEntry {
                source: StartupSource::Run,
                name: "Zoom".into(),
                command: Some(r#""C:\Program Files\Zoom\Zoom.exe""#.into()),
                exe_path: Some(r"C:\Program Files\Zoom\Zoom.exe".into()),
                arguments: None,
                registry: Some(crate::models::scan_result::RegistryRef::new(
                    RegRoot::Hkcu,
                    RegView::System64,
                    r"Software\Microsoft\Windows\CurrentVersion\Run",
                )),
                file_path: None,
                location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            }],
        }
    }

    #[test]
    fn association_identifies_owners_and_windows_components() {
        let known = KnownPaths::windows_layout();
        let entries = associate(&catalog(), &[zoom()], &known);
        let service = entries
            .iter()
            .find(|e| e.item.kind == ComponentKind::Service && e.item.name == "zoomsvc")
            .unwrap();
        assert_eq!(service.owner.as_deref(), Some("Zoom"));
        assert!(service.is_modifiable());
        let spooler = entries
            .iter()
            .find(|e| e.item.kind == ComponentKind::Service && e.item.name == "spooler")
            .unwrap();
        assert!(spooler.windows_component && !spooler.is_modifiable());
        assert!(spooler.refusal().unwrap().contains("Windows components"));
        let task = entries
            .iter()
            .find(|e| e.item.kind == ComponentKind::ScheduledTask && e.item.name == "Zoom Updater")
            .unwrap();
        assert_eq!(task.owner.as_deref(), Some("Zoom"));
        let appraiser = entries
            .iter()
            .find(|e| e.item.kind == ComponentKind::ScheduledTask && e.item.name == "Appraiser")
            .unwrap();
        assert!(appraiser.windows_component);
        let startup = entries
            .iter()
            .find(|e| e.item.kind == ComponentKind::StartupEntry)
            .unwrap();
        assert_eq!(startup.owner.as_deref(), Some("Zoom"));
        assert_eq!(
            startup.item.location,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Zoom"
        );
        assert_eq!(entries.len(), 5);
        let unknown = associate(&catalog(), &[], &known);
        assert!(unknown
            .iter()
            .all(|e| e.owner.is_none() && e.item.confidence == Confidence::Low));
        assert!(unknown[0]
            .refusal()
            .unwrap()
            .contains("No installed application"));
    }

    #[test]
    fn toggles() {
        let services = MemoryServiceController::with(vec![ServiceInfo {
            name: "zoomsvc".into(),
            display_name: "Zoom".into(),
            raw_binary_path: None,
            binary_path: Some(r"C:\Program Files\Zoom\zoomsvc.exe".into()),
            arguments: None,
            state: ServiceState::Stopped,
            start_type: ServiceStartType::Auto,
            account: None,
        }]);
        let tasks = MemoryTaskController::with(vec![TaskInfo {
            name: "Zoom Updater".into(),
            path: r"\Zoom\Zoom Updater".into(),
            enabled: true,
            state: "Ready".into(),
            executable: None,
            arguments: None,
            working_directory: None,
            author: None,
            description: None,
        }]);
        set_service_enabled(&services, "zoomsvc", false).unwrap();
        assert_eq!(
            services.list().unwrap()[0].start_type,
            ServiceStartType::Disabled
        );
        set_service_enabled(&services, "zoomsvc", true).unwrap();
        assert_eq!(
            services.list().unwrap()[0].start_type,
            ServiceStartType::Manual,
            "re-enabling never auto-starts"
        );
        assert!(set_service_enabled(&services, "missing", false).is_err());
        set_task_enabled(&tasks, r"\Zoom\Zoom Updater", false).unwrap();
        assert!(!tasks.list().unwrap()[0].enabled);
        let registry = MemoryRegistry::new();
        let entry = catalog().startups.remove(0);
        set_startup_enabled(&registry, &entry, false).unwrap();
        let value = registry.get(
            RegRoot::Hkcu,
            RegView::System64,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "Zoom",
        );
        assert_eq!(
            value,
            Some(V::Binary(vec![3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        );
        set_startup_enabled(&registry, &entry, true).unwrap();
        assert_eq!(
            registry.get(
                RegRoot::Hkcu,
                RegView::System64,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                "Zoom"
            ),
            Some(V::Binary(vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        );
        assert!(!cancelled(&AtomicBool::new(false)));
    }

    #[test]
    fn collect_merges_sources() {
        let registry = MemoryRegistry::new();
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            vec![(
                "Zoom",
                V::String(r#""C:\Program Files\Zoom\Zoom.exe""#.into()),
            )],
        );
        let services = MemoryServiceController::with(vec![ServiceInfo {
            name: "zoomsvc".into(),
            display_name: "Zoom".into(),
            raw_binary_path: None,
            binary_path: None,
            arguments: None,
            state: ServiceState::Stopped,
            start_type: ServiceStartType::Manual,
            account: None,
        }]);
        // An isolated tree: no Start Menu folder of the test machine leaks into the catalog.
        let dir = tempfile::tempdir().unwrap();
        let catalog = collect(
            &services,
            &MemoryTaskController::empty(),
            &registry,
            &KnownPaths::layout_under(dir.path()),
        );
        assert_eq!(catalog.len(), 2);
        assert!(catalog.startups[0].registry.is_some());
        assert!(ComponentCatalog::default().is_empty());
    }
}
