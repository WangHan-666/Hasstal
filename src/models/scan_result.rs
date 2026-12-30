//! Leftover scan models: confidence levels, evidence, scan items and reports.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::models::application::InstalledApp;
use crate::windows::registry::{RegRoot, RegValue, RegView};
use crate::windows::scheduled_tasks::TaskInfo;
use crate::windows::services::ServiceInfo;

/// Kind of component found by the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    File,
    Directory,
    RegistryKey,
    RegistryValue,
    Service,
    ScheduledTask,
    StartupEntry,
}

impl ComponentKind {
    pub const fn label(self) -> &'static str {
        match self {
            ComponentKind::File => "File",
            ComponentKind::Directory => "Folder",
            ComponentKind::RegistryKey => "Registry key",
            ComponentKind::RegistryValue => "Registry value",
            ComponentKind::Service => "Service",
            ComponentKind::ScheduledTask => "Scheduled task",
            ComponentKind::StartupEntry => "Startup entry",
        }
    }

    /// Whether the component lives on the file system.
    pub const fn is_filesystem(self) -> bool {
        matches!(self, ComponentKind::File | ComponentKind::Directory)
    }

    /// Whether the component lives in the registry.
    pub const fn is_registry(self) -> bool {
        matches!(
            self,
            ComponentKind::RegistryKey | ComponentKind::RegistryValue
        )
    }
}

/// How certain the scanner is that a component belongs to the target application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Confidence {
    /// Weak association or ambiguous ownership.
    Low,
    /// Several signals match but ownership is not completely certain.
    Medium,
    /// Strong evidence that the component belongs to the application.
    High,
}

impl Confidence {
    pub const fn label(self) -> &'static str {
        match self {
            Confidence::High => "High",
            Confidence::Medium => "Medium",
            Confidence::Low => "Low",
        }
    }

    /// Only high-confidence components are eligible for recommended cleanup.
    pub const fn is_recommended(self) -> bool {
        matches!(self, Confidence::High)
    }

    /// Convenience for UI filters.
    pub const ALL: [Confidence; 3] = [Confidence::High, Confidence::Medium, Confidence::Low];
}

/// The identification signal that contributed to a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    /// The path is the recorded installation directory.
    InstallLocation,
    /// The path is located inside the installation directory.
    InsideInstallLocation,
    /// The MSI product code appears in the path/key.
    ProductCode,
    /// An executable of the application lives here / is referenced.
    ExecutableName,
    /// A name component equals the application name.
    NameExact,
    /// All significant words of the application name appear in the name.
    NameWords,
    /// One significant word of the name appears as a whole word.
    NameWord,
    /// A partial, substring-level match of the name.
    NameSubstring,
    /// The publisher/vendor name matches exactly.
    PublisherExact,
    /// A word of the publisher name appears.
    PublisherWord,
    /// The location is a documented, application-specific location.
    KnownLocation,
    /// A known identifier (product codename, ad-hoc keyword) appears in the name.
    KnownIdentifier,
    /// Registry key structure `Vendor\Product` matches both signals.
    RegistryStructure,
    /// Contents of the directory reference the application.
    ContentCorroboration,
    /// A shortcut or icon of the application points here.
    ShortcutTarget,
    /// The component runs the application's executable.
    ExecutableReference,
}

impl Signal {
    pub const fn label(self) -> &'static str {
        match self {
            Signal::InstallLocation => "Installation directory",
            Signal::InsideInstallLocation => "Inside the installation directory",
            Signal::ProductCode => "MSI product code",
            Signal::ExecutableName => "Application executable",
            Signal::NameExact => "Name matches exactly",
            Signal::NameWords => "All name words match",
            Signal::NameWord => "Name word matches",
            Signal::NameSubstring => "Partial name match",
            Signal::PublisherExact => "Publisher matches",
            Signal::PublisherWord => "Publisher word matches",
            Signal::KnownLocation => "Known application-specific location",
            Signal::KnownIdentifier => "Known identifier matches",
            Signal::RegistryStructure => "Registry structure matches publisher and product",
            Signal::ContentCorroboration => "Contents reference the application",
            Signal::ShortcutTarget => "Shortcut/icon points here",
            Signal::ExecutableReference => "Component runs the application's executable",
        }
    }
}

/// One piece of evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub signal: Signal,
    pub detail: String,
}

/// Registry coordinates of an item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryRef {
    pub root: RegRoot,
    pub view: RegView,
    pub key_path: String,
    /// Set for value-level findings.
    pub value_name: Option<String>,
}

impl RegistryRef {
    pub fn new(root: RegRoot, view: RegView, key_path: impl Into<String>) -> Self {
        RegistryRef {
            root,
            view,
            key_path: key_path.into(),
            value_name: None,
        }
    }

    pub fn full_path(&self) -> String {
        self.root.full_path(&self.key_path)
    }
}

/// Kind-specific details for the review UI.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ItemDetails {
    pub service: Option<ServiceInfo>,
    pub task: Option<TaskInfo>,
    pub startup_command: Option<String>,
    pub registry_values: Vec<RegValue>,
    pub subkey_count: u32,
    pub last_write: Option<u64>,
    pub is_link: bool,
    pub file_count: Option<u64>,
    pub dir_count: Option<u64>,
}

/// A single leftover candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanItem {
    pub id: String,
    pub kind: ComponentKind,
    pub name: String,
    /// Display location (full path or registry path).
    pub location: String,
    /// Native path for file-system items.
    pub native_path: Option<PathBuf>,
    pub registry: Option<RegistryRef>,
    pub size: Option<u64>,
    pub evidence: Vec<Evidence>,
    pub score: u32,
    pub confidence: Confidence,
    /// Human-readable detection reasons.
    pub reasons: Vec<String>,
    /// Another installed application also matches this component.
    pub ambiguous: bool,
    /// Name of the competing application when known.
    pub owner_hint: Option<String>,
    /// The location may hold user documents/settings.
    pub may_contain_user_data: bool,
    pub details: ItemDetails,
}

impl ScanItem {
    pub fn new(kind: ComponentKind, name: impl Into<String>, location: impl Into<String>) -> Self {
        let location = location.into();
        ScanItem {
            id: InstalledApp::stable_id(&format!("{kind:?}:{location}")),
            kind,
            name: name.into(),
            location,
            native_path: None,
            registry: None,
            size: None,
            evidence: Vec::new(),
            score: 0,
            confidence: Confidence::Low,
            reasons: Vec::new(),
            ambiguous: false,
            owner_hint: None,
            may_contain_user_data: false,
            details: ItemDetails::default(),
        }
    }

    pub fn evidence_labels(&self) -> Vec<&'static str> {
        self.evidence.iter().map(|e| e.signal.label()).collect()
    }
}

/// What the scanner is looking for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TargetKind {
    /// A still-installed application (deep uninstall flow).
    App(Box<InstalledApp>),
    /// Ad-hoc description for an application that is already gone.
    AdHoc {
        name: String,
        publisher: Option<String>,
        install_location: Option<String>,
        keywords: Vec<String>,
    },
}

impl TargetKind {
    pub fn name(&self) -> &str {
        match self {
            TargetKind::App(app) => &app.name,
            TargetKind::AdHoc { name, .. } => name,
        }
    }

    pub fn publisher(&self) -> Option<&str> {
        match self {
            TargetKind::App(app) => app.publisher.as_deref(),
            TargetKind::AdHoc { publisher, .. } => publisher.as_deref(),
        }
    }
}

/// Description of the scan target stored with reports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanTarget {
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub install_location: Option<String>,
    pub kind: TargetKind,
}

impl ScanTarget {
    pub fn from_app(app: &InstalledApp) -> Self {
        ScanTarget {
            name: app.name.clone(),
            publisher: app.publisher.clone(),
            version: app.version.clone(),
            install_location: app.install_location_string(),
            kind: TargetKind::App(Box::new(app.clone())),
        }
    }

    pub fn adhoc(
        name: &str,
        publisher: Option<&str>,
        install_location: Option<&str>,
        keywords: Vec<String>,
    ) -> Self {
        ScanTarget {
            name: name.trim().to_string(),
            publisher: publisher
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty()),
            version: None,
            install_location: install_location
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty()),
            kind: TargetKind::AdHoc {
                name: name.trim().to_string(),
                publisher: publisher
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty()),
                install_location: install_location
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty()),
                keywords,
            },
        }
    }

    pub fn install_location(&self) -> Option<String> {
        match &self.kind {
            TargetKind::App(app) => app.install_location_string(),
            TargetKind::AdHoc {
                install_location, ..
            } => install_location.clone(),
        }
    }
}

/// Aggregate numbers of a scan.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScanStats {
    pub roots_scanned: usize,
    pub entries_examined: usize,
    pub candidates: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub matched_bytes: u64,
    pub skipped_links: usize,
    pub time_budget_exceeded: bool,
}

/// The complete result of one leftover scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: String,
    pub target: ScanTarget,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub cancelled: bool,
    pub items: Vec<ScanItem>,
    pub stats: ScanStats,
    /// Roots or keys that could not be examined (access denied, ...).
    pub errors: Vec<String>,
}

impl ScanReport {
    pub fn empty(target: ScanTarget) -> Self {
        ScanReport {
            id: uuid::Uuid::new_v4().to_string(),
            target,
            started_at: crate::utils::format::now_iso(),
            finished_at: String::new(),
            duration_ms: 0,
            cancelled: false,
            items: Vec::new(),
            stats: ScanStats::default(),
            errors: Vec::new(),
        }
    }

    pub fn count(&self, confidence: Confidence) -> usize {
        self.items
            .iter()
            .filter(|item| item.confidence == confidence)
            .count()
    }

    pub fn count_kind(&self, kind: ComponentKind) -> usize {
        self.items.iter().filter(|item| item.kind == kind).count()
    }

    pub fn total_bytes(&self) -> u64 {
        self.items.iter().filter_map(|item| item.size).sum()
    }

    pub fn recommended(&self) -> impl Iterator<Item = &ScanItem> {
        self.items
            .iter()
            .filter(|item| item.confidence.is_recommended() && !item.ambiguous)
    }

    pub fn recommended_bytes(&self) -> u64 {
        self.recommended().filter_map(|item| item.size).sum()
    }

    pub fn sorted_by_relevance(&self) -> Vec<&ScanItem> {
        let mut items: Vec<&ScanItem> = self.items.iter().collect();
        items.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then_with(|| b.size.unwrap_or(0).cmp(&a.size.unwrap_or(0)))
                .then_with(|| a.location.to_lowercase().cmp(&b.location.to_lowercase()))
        });
        items
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(
        kind: ComponentKind,
        location: &str,
        confidence: Confidence,
        size: u64,
        ambiguous: bool,
    ) -> ScanItem {
        let mut item = ScanItem::new(kind, "x", location);
        item.confidence = confidence;
        item.size = Some(size);
        item.ambiguous = ambiguous;
        item
    }

    #[test]
    fn report_aggregates() {
        let mut report = ScanReport::empty(ScanTarget::adhoc("Zoom", None, None, vec![]));
        report.items = vec![
            item(
                ComponentKind::Directory,
                r"C:\Program Files\Zoom",
                Confidence::High,
                100,
                false,
            ),
            item(
                ComponentKind::RegistryKey,
                r"HKCU\Software\Zoom",
                Confidence::High,
                0,
                true,
            ),
            item(
                ComponentKind::File,
                r"C:\Users\u\AppData\Local\Temp\zoom.tmp",
                Confidence::Medium,
                10,
                false,
            ),
            item(ComponentKind::RegistryValue, "v", Confidence::Low, 0, false),
        ];
        assert_eq!(report.count(Confidence::High), 2);
        assert_eq!(report.count_kind(ComponentKind::File), 1);
        assert_eq!(report.total_bytes(), 110);
        assert_eq!(
            report.recommended_bytes(),
            100,
            "ambiguous items are never recommended"
        );
        assert_eq!(
            report.sorted_by_relevance()[0].location,
            r"C:\Program Files\Zoom"
        );
        assert_eq!(
            report.sorted_by_relevance().last().unwrap().confidence,
            Confidence::Low
        );
        assert_eq!(
            ScanItem::new(ComponentKind::File, "a", "l")
                .evidence_labels()
                .len(),
            0
        );
    }

    #[test]
    fn labels() {
        assert_eq!(ComponentKind::Directory.label(), "Folder");
        assert!(
            ComponentKind::RegistryKey.is_registry() && ComponentKind::Directory.is_filesystem()
        );
        assert!(Confidence::High.is_recommended() && !Confidence::Medium.is_recommended());
        assert!(Confidence::High > Confidence::Medium);
        assert_eq!(Signal::NameExact.label(), "Name matches exactly");
        let registry = RegistryRef::new(RegRoot::Hkcu, RegView::System64, r"Software\Zoom");
        assert_eq!(registry.full_path(), r"HKCU\Software\Zoom");
    }
}
