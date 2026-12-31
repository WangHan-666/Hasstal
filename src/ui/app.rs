//! Application state and frame: navigation, background jobs, dialogs and toasts.
//!
//! Rules enforced here:
//! * every long operation runs on the task runner (the UI never blocks),
//! * every destructive operation goes through a confirmation dialog,
//! * results are always the recorded reports (`CleanupReport`, `UninstallOutcome`), never
//!   estimates.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use egui::{Color32, Vec2};

use crate::core::bulk_uninstall::BulkItem;
use crate::core::components::ComponentEntry;
use crate::core::scanner::ScanPhase;
use crate::core::uninstall::UninstallOptions;
use crate::models::application::InstalledApp;
use crate::models::cleanup_item::{CleanupMode, CleanupPlan, CleanupReport};
use crate::models::history::{CleanupRecord, OperationKind, OperationStatus, UninstallRecord};
use crate::models::quarantine::{QuarantineEntry, QuarantineSession, QuarantineStatus};
use crate::models::scan_result::{ComponentKind, Confidence, ScanItem, ScanReport, ScanTarget};
use crate::models::settings::{Settings, Theme};
use crate::services::app_service::AppService;
use crate::services::cleanup_service::{CleanupOutcome, CleanupProgress, CleanupService};
use crate::services::component_service::{ComponentService, ComponentSummary};
use crate::services::history_service::HistoryService;
use crate::services::quarantine_service::QuarantineService;
use crate::services::scanner_service::{LeftoverTarget, ScannerService};
use crate::services::task::{JobHandle, JobState, TaskRunner};
use crate::services::uninstall_service::{UninstallOutcome, UninstallProgress, UninstallService};
use crate::services::Platform;
use crate::utils::logger::LogHandle;

use super::components::{banner, search_field, Icon};
use super::i18n::{self, tr};
use super::pages;
use super::theme::{self, Palette};

/// Pages of the application (navigation order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    Dashboard,
    Installed,
    DeepUninstaller,
    Leftovers,
    Components,
    Quarantine,
    History,
    Settings,
    About,
}

impl Page {
    pub const ALL: [Page; 9] = [
        Page::Dashboard,
        Page::Installed,
        Page::DeepUninstaller,
        Page::Leftovers,
        Page::Components,
        Page::Quarantine,
        Page::History,
        Page::Settings,
        Page::About,
    ];

    pub fn icon(self) -> Icon {
        match self {
            Page::Dashboard => Icon::Dashboard,
            Page::Installed => Icon::Apps,
            Page::DeepUninstaller => Icon::Uninstall,
            Page::Leftovers => Icon::Scan,
            Page::Components => Icon::Components,
            Page::Quarantine => Icon::Quarantine,
            Page::History => Icon::History,
            Page::Settings => Icon::Settings,
            Page::About => Icon::About,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Page::Dashboard => "Dashboard",
            Page::Installed => "Programs",
            Page::DeepUninstaller => "Uninstaller",
            Page::Leftovers => "Leftover Scanner",
            Page::Components => "Windows Components",
            Page::Quarantine => "Quarantine",
            Page::History => "History",
            Page::Settings => "Settings",
            Page::About => "About",
        }
    }
}

/// Where a cleanup was started from; the page that owns the job also receives the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupOrigin {
    Deep,
    Leftovers,
}

impl CleanupOrigin {
    pub fn is_deep(self) -> bool {
        matches!(self, CleanupOrigin::Deep)
    }
}

/// Dialogs shown to the user.
#[derive(Debug, Clone)]
pub enum Dialog {
    /// Confirmation with optional detail lines; a typed name is required when present.
    Confirm {
        title: String,
        message: String,
        detail: Vec<String>,
        typed_name: Option<String>,
        danger: bool,
        action: Box<PendingAction>,
    },
    /// Detailed review of a cleanup plan before execution.
    Cleanup {
        plan: Box<CleanupPlan>,
        items: Vec<ScanItem>,
        app_name: String,
        origin: CleanupOrigin,
    },
    /// Result of a cleanup (recorded, never estimated).
    CleanupResult {
        report: CleanupReport,
        session: Option<String>,
    },
}

/// What a confirmed dialog executes.
#[derive(Debug, Clone)]
pub enum PendingAction {
    PurgeEntry { id: String },
    PurgeSession { id: String },
    RestoreEntry { id: String },
    RemoveComponent { entry: Box<ComponentEntry> },
    RemoveOrphan { index: usize },
    ClearHistory { before: String },
    ResetSettings,
    BulkUninstall,
}

pub struct Toast {
    pub message: String,
    pub color: Color32,
    pub icon: super::components::Icon,
    pub until: Instant,
}

/// Tabs shown directly in the toolbar; the other pages live under "More".
const TABS: &[Page] = &[Page::Installed, Page::Quarantine, Page::Settings];
const MORE: &[Page] = &[
    Page::Leftovers,
    Page::History,
    Page::Dashboard,
    Page::DeepUninstaller,
    Page::Components,
    Page::About,
];

/// Filter for leftover tables.
#[derive(Debug, Clone, Default)]
pub struct ScanFilter {
    pub confidence: Option<Confidence>,
    pub kind: Option<ComponentKind>,
    pub text: String,
}

impl ScanFilter {
    pub fn matches(&self, item: &ScanItem) -> bool {
        if self.confidence.is_some_and(|c| c != item.confidence) {
            return false;
        }
        if self.kind.is_some_and(|k| k != item.kind) {
            return false;
        }
        let text = self.text.trim().to_lowercase();
        text.is_empty()
            || item.name.to_lowercase().contains(&text)
            || item.location.to_lowercase().contains(&text)
    }
}

/// State of the Leftover Scanner page.
pub struct ScanState {
    pub targets: Vec<LeftoverTarget>,
    pub target_index: Option<usize>,
    pub use_custom: bool,
    pub name: String,
    pub publisher: String,
    pub install_dir: String,
    pub keywords: String,
    /// The target of the current or last scan.
    pub target: Option<ScanTarget>,
    pub report: Option<ScanReport>,
    pub job: Option<JobHandle<ScanReport, ScanPhase>>,
    pub progress: Option<ScanPhase>,
    pub filter: ScanFilter,
    pub selected: HashSet<String>,
    /// Item whose evidence is shown in the details panel.
    pub detail: Option<String>,
    pub mode: CleanupMode,
    pub job_cleanup: Option<JobHandle<CleanupOutcome, CleanupProgress>>,
    pub cleanup_progress: Option<(usize, usize, String)>,
    pub last_report: Option<CleanupReport>,
    pub last_session: Option<String>,
}

/// State of the Hasstal page.
pub struct DeepState {
    pub app: Option<InstalledApp>,
    pub quiet: bool,
    pub elevated: bool,
    pub allow_needs_review: bool,
    pub job: Option<JobHandle<UninstallOutcome, UninstallProgress>>,
    pub job_scan: Option<JobHandle<ScanReport, UninstallProgress>>,
    pub progress: Option<UninstallProgress>,
    pub outcome: Option<UninstallOutcome>,
    pub selected: HashSet<String>,
    pub filter: ScanFilter,
    /// Item whose evidence is shown in the details panel.
    pub detail: Option<String>,
    pub mode: CleanupMode,
    pub job_cleanup: Option<JobHandle<CleanupOutcome, CleanupProgress>>,
    pub cleanup_progress: Option<(usize, usize, String)>,
    pub last_report: Option<CleanupReport>,
    /// Create a System Restore point before uninstalling.
    pub restore_point: bool,
    /// Uninstall window: 0 closed, 1 overview, 2 running, 3 registry, 4 files.
    pub step: u8,
    /// The yes/no question before deleting is showing.
    pub ask: bool,
    /// Leftover scan mode: 0 safe, 1 moderate, 2 advanced.
    pub scan_mode: usize,
}

/// State of the Windows Components page.
pub struct ComponentsState {
    pub entries: Vec<ComponentEntry>,
    pub summary: ComponentSummary,
    pub tab: usize,
    pub selected: Option<String>,
    pub query: String,
    pub third_party_only: bool,
    pub loaded_at: Option<Instant>,
    pub job: Option<JobHandle<String, ScanPhase>>,
}

/// The complete application state.
pub struct DeepApp {
    pub platform: Arc<Platform>,
    pub runner: Arc<TaskRunner>,
    pub apps: AppService,
    pub scanner: ScannerService,
    pub uninstall: UninstallService,
    pub cleanup: CleanupService,
    pub quarantine: QuarantineService,
    pub history: HistoryService,
    pub components: ComponentService,
    pub logs: LogHandle,
    pub settings: Settings,
    pub palette: Palette,
    pub page: Page,
    pub installed: Vec<InstalledApp>,
    pub installed_at: Option<String>,
    pub installed_query: String,
    pub installed_selected: Option<String>,
    /// Program list sort: (column, ascending).
    pub installed_sort: (usize, bool),
    /// Processes running from the selected application's folder (cached per selection).
    pub installed_running: Vec<String>,
    pub show_hidden: bool,
    pub bulk_selection: HashSet<String>,
    /// Per-application progress of the last bulk uninstall (mirrored by the job).
    pub bulk_items: Option<Arc<Mutex<Vec<BulkItem>>>>,
    pub bulk_job: Option<BulkJob>,
    pub scan: ScanState,
    pub deep: DeepState,
    pub components_state: ComponentsState,
    pub quarantine_sessions: Vec<QuarantineSession>,
    pub quarantine_selected: Option<String>,
    pub quarantine_selected_entry: Option<String>,
    pub quarantine_entries: Vec<QuarantineEntry>,
    pub quarantine_job: Option<JobHandle<String, ScanPhase>>,
    pub uninstalls: Vec<UninstallRecord>,
    pub cleanups: Vec<CleanupRecord>,
    pub stats: Option<crate::database::repository::history::HistoryStats>,
    pub activities: Vec<crate::models::history::Activity>,
    pub scan_runs: Vec<crate::database::repository::scans::ScanRunSummary>,
    pub registry_backups: Vec<crate::database::repository::backups::RegistryBackupRecord>,
    pub operation_logs: Vec<crate::database::repository::logs::LogRecord>,
    /// Uninstall registrations whose targets no longer exist (loaded on demand).
    pub orphans: Vec<crate::core::registry_cleaner::OrphanEntry>,
    pub history_tab: usize,
    pub dialog: Option<Dialog>,
    pub typed_confirmation: String,
    pub medium_reviewed: bool,
    pub toasts: VecDeque<Toast>,
    pub icons: HashMap<String, Option<egui::TextureHandle>>,
    pub banners: Vec<String>,
    /// Settings were reset or saved; the theme is re-applied on the next frame.
    pub reapply_settings: bool,
    /// An elevated instance was started; this instance closes.
    pub exit_after_relaunch: bool,
    pub mutation_running: bool,
}

impl Default for ScanState {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanState {
    pub fn new() -> Self {
        ScanState {
            targets: Vec::new(),
            target_index: None,
            use_custom: false,
            name: String::new(),
            publisher: String::new(),
            install_dir: String::new(),
            keywords: String::new(),
            target: None,
            report: None,
            job: None,
            progress: None,
            filter: ScanFilter::default(),
            selected: HashSet::new(),
            detail: None,
            mode: CleanupMode::Quarantine,
            job_cleanup: None,
            cleanup_progress: None,
            last_report: None,
            last_session: None,
        }
    }
}

impl Default for DeepState {
    fn default() -> Self {
        Self::new()
    }
}

impl DeepState {
    pub fn new() -> Self {
        DeepState {
            app: None,
            // Show the program's own uninstaller window, like other uninstallers do.
            quiet: false,
            elevated: false,
            allow_needs_review: false,
            job: None,
            job_scan: None,
            progress: None,
            outcome: None,
            selected: HashSet::new(),
            filter: ScanFilter::default(),
            detail: None,
            mode: CleanupMode::Quarantine,
            job_cleanup: None,
            cleanup_progress: None,
            restore_point: true,
            step: 0,
            ask: false,
            scan_mode: 1,
            last_report: None,
        }
    }
}

impl Default for ComponentsState {
    fn default() -> Self {
        Self::new()
    }
}

impl ComponentsState {
    pub fn new() -> Self {
        ComponentsState {
            entries: Vec::new(),
            summary: ComponentSummary::default(),
            tab: 0,
            selected: None,
            query: String::new(),
            third_party_only: true,
            loaded_at: None,
            job: None,
        }
    }
}

/// A running or finished bulk uninstall job.
pub type BulkJob = JobHandle<Vec<(UninstallRecord, Option<ScanReport>)>, usize>;

/// Whether a job is still queued or running.
pub fn job_running<T: Clone + Send + Sync + 'static, P: Clone + Send + Sync + 'static>(
    job: &Option<JobHandle<T, P>>,
) -> bool {
    job.as_ref().is_some_and(|job| job.state().is_running())
}

/// The items of a report that are pre-selected for cleanup: high confidence, unambiguous and
/// not holding personal data. Everything else needs an explicit selection.
pub fn recommended_ids(report: &ScanReport) -> HashSet<String> {
    report
        .items
        .iter()
        .filter(|item| {
            item.confidence == Confidence::High && !item.ambiguous && !item.may_contain_user_data
        })
        .map(|item| item.id.clone())
        .collect()
}

impl DeepApp {
    /// Build the application state.
    pub fn new(platform: Arc<Platform>, settings: Settings, logs: LogHandle) -> Self {
        let settings = settings.normalized();
        let mut app = DeepApp {
            apps: AppService::new(platform.clone()),
            scanner: ScannerService::new(platform.clone(), settings.scanner.sanitized()),
            uninstall: UninstallService::new(platform.clone()),
            cleanup: CleanupService::new(platform.clone(), settings.cleanup.clone()),
            quarantine: QuarantineService::new(
                platform.clone(),
                settings.cleanup.quarantine_dir.clone(),
            ),
            history: HistoryService::new(platform.clone()),
            components: ComponentService::new(platform.clone()),
            logs,
            platform,
            runner: Arc::new(TaskRunner::new()),
            settings,
            palette: Palette::dark(),
            page: Page::Installed,
            installed: Vec::new(),
            installed_at: None,
            installed_query: String::new(),
            installed_selected: None,
            installed_sort: (0, true),
            installed_running: Vec::new(),
            show_hidden: false,
            bulk_selection: HashSet::new(),
            bulk_items: None,
            bulk_job: None,
            scan: ScanState::new(),
            deep: DeepState::new(),
            components_state: ComponentsState::new(),
            quarantine_sessions: Vec::new(),
            quarantine_selected: None,
            quarantine_selected_entry: None,
            quarantine_entries: Vec::new(),
            quarantine_job: None,
            uninstalls: Vec::new(),
            cleanups: Vec::new(),
            stats: None,
            activities: Vec::new(),
            scan_runs: Vec::new(),
            registry_backups: Vec::new(),
            operation_logs: Vec::new(),
            orphans: Vec::new(),
            history_tab: 0,
            dialog: None,
            typed_confirmation: String::new(),
            medium_reviewed: false,
            toasts: VecDeque::new(),
            icons: HashMap::new(),
            banners: Vec::new(),
            reapply_settings: false,
            exit_after_relaunch: false,
            mutation_running: false,
        };
        let initial_mode = if app.settings.cleanup.dry_run_default {
            CleanupMode::DryRun
        } else {
            CleanupMode::Quarantine
        };
        app.scan.mode = initial_mode;
        app.deep.mode = initial_mode;
        app.apply_services();
        if app.platform.database.recovered() {
            app.banners.push("The history database was damaged and has been recreated; the damaged file was kept next to it.".to_string());
        }
        app
    }

    /// Rebuild the services that depend on the settings.
    fn apply_services(&mut self) {
        self.scanner =
            ScannerService::new(self.platform.clone(), self.settings.scanner.sanitized());
        self.cleanup = CleanupService::new(self.platform.clone(), self.settings.cleanup.clone());
        self.quarantine = QuarantineService::new(
            self.platform.clone(),
            self.settings.cleanup.quarantine_dir.clone(),
        );
        self.uninstall.scanner_settings = self.settings.scanner.sanitized();
        self.uninstall.timeout = Duration::from_secs(self.settings.advanced.uninstall_timeout_secs);
        self.uninstall.scan_after_uninstall = true;
    }

    /// Apply settings to services, theme and language.
    pub fn apply_settings(&mut self, ctx: &egui::Context) {
        self.settings = self.settings.normalized();
        i18n::set_language(self.settings.general.language);
        let preference = match self.settings.general.theme {
            Theme::Dark => egui::ThemePreference::Dark,
            Theme::Light => egui::ThemePreference::Light,
            Theme::System => egui::ThemePreference::System,
        };
        theme::apply(ctx, preference);
        let dark = match self.settings.general.theme {
            Theme::Dark => true,
            Theme::Light => false,
            Theme::System => ctx.theme() == egui::Theme::Dark,
        };
        self.palette = Palette::for_dark(dark);
        self.apply_services();
    }

    pub fn save_settings(&mut self) {
        self.reapply_settings = true;
        if let Err(error) = self.history.save_settings(&self.settings) {
            self.toast_error(format!("Could not save the settings: {error}"));
        }
    }

    // ------------------------------------------------------------------ feedback

    pub fn toast(&mut self, message: impl Into<String>) {
        self.toasts.push_back(Toast {
            message: message.into(),
            color: self.palette.success,
            icon: super::components::Icon::Check,
            until: Instant::now() + Duration::from_secs(5),
        });
    }

    pub fn toast_warn(&mut self, message: impl Into<String>) {
        self.toasts.push_back(Toast {
            message: message.into(),
            color: self.palette.warning,
            icon: super::components::Icon::Warning,
            until: Instant::now() + Duration::from_secs(7),
        });
    }

    pub fn toast_error(&mut self, message: impl Into<String>) {
        self.toasts.push_back(Toast {
            message: message.into(),
            color: self.palette.danger,
            icon: super::components::Icon::Warning,
            until: Instant::now() + Duration::from_secs(9),
        });
    }

    pub fn elevated(&self) -> bool {
        self.platform.is_elevated()
    }

    /// A mutating operation (uninstall, cleanup, restore, purge) is running.
    pub fn mutating(&self) -> bool {
        self.runner.mutation_in_progress()
    }

    /// Anything is running in the background (drives repaint requests).
    pub fn busy(&self) -> bool {
        self.scan.job.is_some()
            || self.deep.job.is_some()
            || self.deep.job_scan.is_some()
            || self.deep.job_cleanup.is_some()
            || self.scan.job_cleanup.is_some()
            || self.bulk_job.is_some()
            || self.quarantine_job.is_some()
            || self.components_state.job.is_some()
    }

    pub fn scan_running(&self) -> bool {
        self.scan.job.is_some()
    }

    pub fn deep_uninstall_running(&self) -> bool {
        self.deep.job.is_some()
    }

    pub fn deep_scan_running(&self) -> bool {
        self.deep.job_scan.is_some()
    }

    pub fn cleanup_running(&self, origin: CleanupOrigin) -> bool {
        if origin.is_deep() {
            self.deep.job_cleanup.is_some()
        } else {
            self.scan.job_cleanup.is_some()
        }
    }

    pub fn bulk_running(&self) -> bool {
        self.bulk_job.is_some()
    }

    pub fn quarantine_busy(&self) -> bool {
        self.quarantine_job.is_some()
    }

    // ------------------------------------------------------------------ data loading

    pub fn refresh_apps(&mut self) {
        match self.apps.refresh(self.show_hidden) {
            Ok(result) => {
                self.installed = result.apps;
                self.installed_at = self.apps.snapshot_time().ok().flatten();
                let listed = |id: &str| self.installed.iter().any(|a| a.id == id);
                if self
                    .installed_selected
                    .as_deref()
                    .is_some_and(|id| !listed(id))
                {
                    self.installed_selected = None;
                    self.installed_running.clear();
                }
                self.bulk_selection.retain(|id| listed(id));
                let errors = result.stats.errors.len();
                if errors > 0 {
                    self.toast_warn(format!(
                        "{errors} registry locations could not be read; see the log for details."
                    ));
                }
            }
            Err(error) => self.toast_error(format!(
                "Could not read the installed applications: {error}"
            )),
        }
    }

    pub fn load_history(&mut self) {
        self.uninstalls = self.history.uninstalls(200).unwrap_or_default();
        self.cleanups = self.history.cleanups(200).unwrap_or_default();
        self.stats = self.history.stats().ok();
        self.activities = self.history.activities(12).ok().unwrap_or_default();
        self.scan_runs = self.history.scans(50).unwrap_or_default();
        self.registry_backups = self
            .platform
            .database
            .with(|conn| crate::database::repository::backups::recent(conn, 100))
            .unwrap_or_default();
        self.operation_logs = self.history.operation_logs(200).unwrap_or_default();
        self.load_quarantine();
    }

    pub fn load_quarantine(&mut self) {
        self.quarantine_sessions = self.quarantine.sessions();
        let selected = self.quarantine_selected.take();
        self.quarantine_selected = selected
            .filter(|id| self.quarantine_sessions.iter().any(|s| &s.id == id))
            .or_else(|| self.quarantine_sessions.first().map(|s| s.id.clone()));
        let entries = self
            .quarantine_selected
            .as_ref()
            .and_then(|id| self.quarantine.entries(id).ok())
            .unwrap_or_default();
        if !self
            .quarantine_selected_entry
            .as_ref()
            .is_some_and(|id| entries.iter().any(|e| &e.id == id))
        {
            self.quarantine_selected_entry = entries
                .first()
                .filter(|e| e.status == QuarantineStatus::Quarantined)
                .or_else(|| entries.first())
                .map(|e| e.id.clone());
        }
        self.quarantine_entries = entries;
    }

    pub fn load_components(&mut self) {
        let apps = self.installed.clone();
        self.components_state.entries = self.components.entries(&apps);
        self.components_state.summary = self.components.summary(&self.components_state.entries);
        self.components_state.loaded_at = Some(Instant::now());
        self.components_state.selected = None;
    }

    pub fn leftover_targets(&mut self) {
        self.scan.targets = self
            .scanner
            .leftover_targets(&self.uninstalls, &self.installed);
        if self
            .scan
            .target_index
            .is_some_and(|i| i >= self.scan.targets.len())
        {
            self.scan.target_index = None;
        }
    }

    /// Uninstall registrations that point to missing targets.
    pub fn load_orphans(&mut self) {
        self.orphans = self.apps.orphan_entries();
    }

    /// Select an installed application and cache the processes running from its folder.
    pub fn select_installed(&mut self, id: Option<String>) {
        self.installed_selected = id;
        self.refresh_running();
    }

    /// Re-read the processes running from the selected application's folder.
    pub fn refresh_running(&mut self) {
        self.installed_running = self
            .installed_selected
            .as_ref()
            .and_then(|id| self.find_app(id))
            .map(|app| self.uninstall.running_for(&app))
            .unwrap_or_default();
    }

    /// Relaunch this instance with administrator rights (UAC prompt) and close it.
    pub fn relaunch_elevated(&mut self) {
        match self.platform.relaunch_elevated(&[]) {
            Ok(()) => {
                self.exit_after_relaunch = true;
                self.toast("A new window with administrator rights is starting; this one closes.");
            }
            Err(error) => self.toast_error(format!("Could not restart as administrator: {error}")),
        }
    }

    /// Ask for confirmation before a bulk uninstall.
    pub fn request_bulk(&mut self) {
        if self.mutating() {
            self.toast_warn("Wait for the running uninstall or cleanup to finish.");
            return;
        }
        let mut names: Vec<String> = self
            .installed
            .iter()
            .filter(|app| self.bulk_selection.contains(&app.id))
            .map(|app| app.name.clone())
            .collect();
        if names.is_empty() {
            self.toast_warn("Select applications to uninstall first.");
            return;
        }
        let count = names.len();
        let mut detail: Vec<String> = names.drain(..count.min(8)).collect();
        if count > 8 {
            detail.push(format!("+{} {}", count - 8, tr("more")));
        }
        detail.push(tr(
            "Programs are uninstalled one by one without windows; those without a usable command are skipped.",
        ));
        detail.push(tr(
            "Afterwards leftover files are scanned. Nothing else is deleted without your confirmation.",
        ));
        self.confirm(
            "Bulk uninstall",
            tr("Uninstall {n} programs?").replace("{n}", &count.to_string()),
            detail,
            true,
            PendingAction::BulkUninstall,
        );
    }

    /// Find an application by id in the installed list or the Hasstal selection.
    pub fn find_app(&self, id: &str) -> Option<InstalledApp> {
        self.installed
            .iter()
            .find(|a| a.id == id)
            .or_else(|| self.deep.app.as_ref().filter(|a| a.id == id))
            .cloned()
    }

    /// Open a folder in Windows Explorer; failures are reported as toasts.
    pub fn open_folder(&mut self, path: &str) {
        match open_path(path) {
            Ok(()) => {}
            Err(error) => self.toast_error(format!("Could not open the folder: {error}")),
        }
    }

    // ------------------------------------------------------------------ scanning

    /// Start a background leftover scan.
    pub fn start_scan(&mut self, target: ScanTarget) {
        if self.scan_running() {
            self.toast_warn("A scan is already running.");
            return;
        }
        self.scan.selected.clear();
        self.scan.last_report = None;
        self.scan.target = Some(target.clone());
        let scanner = self.scanner.clone_for_job();
        let apps = self.installed.clone();
        match self.runner.spawn_with_progress::<ScanReport, ScanPhase, _>(
            "scan",
            false,
            move |cancel, progress| scanner.scan(target, &apps, cancel, progress),
        ) {
            Ok(job) => {
                self.scan.job = Some(job);
                self.scan.progress = Some(ScanPhase::Preparing);
                self.page = Page::Leftovers;
                self.toast(tr("Scan started"));
            }
            Err(message) => self.toast_error(message),
        }
    }

    pub fn cancel_scan(&mut self) {
        if let Some(job) = &self.scan.job {
            if !job.is_cancelled() {
                job.cancel();
                self.toast("Cancelling the scan at the next safe point; nothing has been changed.");
            }
        }
    }

    // ------------------------------------------------------------------ uninstall

    pub fn deep_options(&self) -> UninstallOptions {
        UninstallOptions {
            quiet: self.deep.quiet,
            elevated: self.deep.elevated,
            log_dir: Some(self.platform.log_dir.clone()),
            is_elevated: self.elevated(),
            allow_needs_review: self.deep.allow_needs_review,
        }
    }

    /// Ask for confirmation before running an uninstaller.
    pub fn request_uninstall(&mut self, app_id: &str) {
        let Some(app) = self.find_app(app_id) else {
            self.toast_error("The application is no longer listed.");
            return;
        };
        let plan = UninstallService::plan(&app, &self.deep_options());
        if !plan.is_runnable() {
            self.toast_error(format!(
                "{} — {} {}",
                app.name,
                tr("Cannot be uninstalled automatically:"),
                plan.blocked_reason.clone().unwrap_or_default()
            ));
            return;
        }
        self.deep.app = Some(app);
        self.deep.outcome = None;
        self.deep.step = 1;
    }

    pub fn start_uninstall(
        &mut self,
        app_id: &str,
        quiet: bool,
        elevated: bool,
        allow_needs_review: bool,
    ) {
        let Some(app) = self.find_app(app_id) else {
            self.toast_error("The application is no longer listed.");
            return;
        };
        if self.mutating() {
            self.toast_warn("Wait for the running uninstall or cleanup to finish.");
            return;
        }
        let options = UninstallOptions {
            quiet,
            elevated,
            allow_needs_review,
            log_dir: Some(self.platform.log_dir.clone()),
            is_elevated: self.elevated(),
        };
        let mut service = self.uninstall.clone_for_job();
        service.restore_point = self.deep.restore_point;
        let scan = &mut service.scanner_settings;
        match self.deep.scan_mode {
            0 => scan.max_depth = scan.max_depth.min(2),
            2 => {
                scan.max_depth = 4;
                scan.scan_temp = true;
                scan.scan_user_profile = true;
            }
            _ => {}
        }
        let deep_app = app.clone();
        match self
            .runner
            .spawn_with_progress::<UninstallOutcome, UninstallProgress, _>(
                "uninstall",
                true,
                move |cancel, progress| service.uninstall(&app, &options, cancel, progress),
            ) {
            Ok(job) => {
                self.deep.app = Some(deep_app);
                self.deep.job = Some(job);
                self.deep.step = 2;
                self.deep.progress = Some(UninstallProgress::Preparing);
                self.deep.outcome = None;
                self.deep.selected.clear();
                self.deep.last_report = None;
                self.page = Page::DeepUninstaller;
            }
            Err(message) => self.toast_error(message),
        }
    }

    pub fn cancel_uninstall(&mut self) {
        if let Some(job) = &self.deep.job {
            if !job.is_cancelled() {
                job.cancel();
                self.toast("Cancellation requested: the uninstaller is not started; a running uninstaller is never killed.");
            }
        }
    }

    /// Rescan the leftovers of the uninstalled application (background job).
    pub fn start_deep_scan(&mut self) {
        let Some(app) = self.deep.app.clone() else {
            return;
        };
        if self.deep_scan_running() {
            return;
        }
        let service = self.uninstall.clone_for_job();
        match self
            .runner
            .spawn_with_progress::<ScanReport, UninstallProgress, _>(
                "leftover-scan",
                false,
                move |cancel, progress| service.scan_leftovers(&app, cancel, Some(&progress)),
            ) {
            Ok(job) => {
                self.deep.job_scan = Some(job);
                self.deep.selected.clear();
            }
            Err(message) => self.toast_error(message),
        }
    }

    pub fn cancel_deep_scan(&mut self) {
        if let Some(job) = &self.deep.job_scan {
            if !job.is_cancelled() {
                job.cancel();
                self.toast("Cancelling the leftover scan at the next safe point.");
            }
        }
    }

    // ------------------------------------------------------------------ cleanup

    /// Build the cleanup plan and open the review dialog.
    pub fn prepare_cleanup(
        &mut self,
        items: Vec<ScanItem>,
        mode: CleanupMode,
        app_name: String,
        origin: CleanupOrigin,
    ) {
        if self.mutating() {
            self.toast_warn("Wait for the running uninstall or cleanup to finish.");
            return;
        }
        if items.is_empty() {
            self.toast_warn("Select at least one item first.");
            return;
        }
        let prepared = self.cleanup.plan(&items, mode, false);
        if prepared.plan.items.is_empty() {
            self.toast_error("The items could not be planned; nothing will be changed.");
            return;
        }
        self.medium_reviewed = false;
        self.typed_confirmation.clear();
        self.dialog = Some(Dialog::Cleanup {
            plan: Box::new(prepared.plan),
            items,
            app_name,
            origin,
        });
    }

    /// Execute a reviewed plan; the blocking work runs as a background job.
    pub fn start_cleanup(
        &mut self,
        items: Vec<ScanItem>,
        mode: CleanupMode,
        app_name: String,
        accept_medium: bool,
        origin: CleanupOrigin,
    ) {
        if self.mutating() {
            self.toast_warn("Wait for the running uninstall or cleanup to finish.");
            return;
        }
        let prepared = self.cleanup.plan(&items, mode, accept_medium);
        let count = prepared.plan.allowed().count();
        if count == 0 {
            self.toast_warn("None of the selected items can be processed.");
            return;
        }
        let service = CleanupService::new(self.platform.clone(), self.settings.cleanup.clone());
        let elevated = self.elevated();
        let job = self
            .runner
            .spawn_with_progress::<CleanupOutcome, CleanupProgress, _>(
                "cleanup",
                true,
                move |cancel, progress| {
                    service.execute(
                        &prepared,
                        &app_name,
                        accept_medium,
                        elevated,
                        cancel,
                        progress,
                    )
                },
            );
        let job = match job {
            Ok(job) => job,
            Err(message) => {
                self.toast_error(message);
                return;
            }
        };
        self.scan.selected.clear();
        self.deep.selected.clear();
        match origin {
            CleanupOrigin::Deep => {
                self.deep.job_cleanup = Some(job);
                self.deep.cleanup_progress = Some((0, count, String::new()));
                self.page = Page::DeepUninstaller;
            }
            CleanupOrigin::Leftovers => {
                self.scan.job_cleanup = Some(job);
                self.scan.cleanup_progress = Some((0, count, String::new()));
                self.page = Page::Leftovers;
            }
        }
    }

    pub fn cancel_cleanup(&mut self, origin: CleanupOrigin) {
        let job = if origin.is_deep() {
            &self.deep.job_cleanup
        } else {
            &self.scan.job_cleanup
        };
        if let Some(job) = job {
            if !job.is_cancelled() {
                job.cancel();
                self.toast("Cancellation requested: the remaining items are skipped; the item in progress is completed first.");
            }
        }
    }

    // ------------------------------------------------------------------ bulk uninstall

    /// Uninstall the selected applications one after another (confirmation first).
    pub fn start_bulk(&mut self) {
        if self.mutating() {
            self.toast_warn("Wait for the running uninstall or cleanup to finish.");
            return;
        }
        let items: Vec<BulkItem> = self
            .installed
            .iter()
            .filter(|app| self.bulk_selection.contains(&app.id))
            .map(|app| BulkItem::new(app.clone()))
            .collect();
        if items.is_empty() {
            self.toast_warn("Select applications to uninstall first.");
            return;
        }
        let options = UninstallOptions {
            quiet: true,
            elevated: self.deep.elevated,
            log_dir: Some(self.platform.log_dir.clone()),
            is_elevated: self.elevated(),
            allow_needs_review: false,
        };
        let restore_point = self.deep.restore_point;
        let is_elevated = self.elevated();
        let mirror = Arc::new(Mutex::new(items.clone()));
        let shared = mirror.clone();
        let platform = self.platform.clone();
        let launcher = self.uninstall.launcher.clone();
        let registry = self.uninstall.registry.clone();
        let timeout = self.uninstall.timeout;
        let scanner_settings = self.uninstall.scanner_settings.clone();
        let observer = move |item: &crate::core::bulk_uninstall::BulkItem| {
            if let Ok(mut guard) = shared.lock() {
                if let Some(slot) = guard.iter_mut().find(|slot| slot.app.id == item.app.id) {
                    *slot = item.clone();
                }
            }
        };
        let job = self
            .runner
            .spawn_with_progress::<Vec<(UninstallRecord, Option<ScanReport>)>, usize, _>(
                "bulk-uninstall",
                true,
                move |cancel, progress| {
                    let mut queue = items;
                    let service = UninstallService {
                        platform,
                        launcher,
                        registry,
                        timeout,
                        scanner_settings,
                        scan_after_uninstall: true,
                        restore_point,
                    };
                    if restore_point {
                        service.create_restore_point(is_elevated)?;
                    }
                    service.bulk_observed(&mut queue, &options, cancel, progress, &observer)
                },
            );
        match job {
            Ok(job) => {
                self.bulk_job = Some(job);
                self.bulk_items = Some(mirror);
                self.bulk_selection.clear();
                self.toast("Bulk uninstall started; the uninstallers run one after another.");
            }
            Err(message) => self.toast_error(message),
        }
    }

    pub fn cancel_bulk(&mut self) {
        if let Some(job) = &self.bulk_job {
            if !job.is_cancelled() {
                job.cancel();
                self.toast("Cancellation requested: the remaining applications are skipped; a running uninstaller is never killed.");
            }
        }
    }

    // ------------------------------------------------------------------ quarantine, components, history

    fn run_job(
        &mut self,
        name: &str,
        work: impl FnOnce(Arc<AtomicBool>) -> crate::utils::Result<String> + Send + 'static,
    ) -> Result<(), String> {
        self.runner.spawn::<String, _>(name, true, work).map(|job| {
            self.quarantine_job = Some(job);
        })
    }

    pub fn request_purge_entry(&mut self, id: &str) {
        let location = self
            .quarantine_entries
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.original_location.clone())
            .unwrap_or_default();
        self.confirm_typed(
            "Delete permanently",
            "The quarantined item is deleted for good; it can no longer be restored.",
            vec![location.clone()],
            "DELETE",
            PendingAction::PurgeEntry { id: id.to_string() },
        );
    }

    pub fn request_purge_session(&mut self, id: &str) {
        let Some(session) = self.quarantine_sessions.iter().find(|s| s.id == id) else {
            return;
        };
        self.confirm_typed(
            "Delete permanently",
            format!(
                "All {} items of the quarantine session of {} are deleted for good.",
                session.entry_count, session.app_name
            ),
            vec![format!("{} remain restorable", session.restorable_count)],
            "DELETE",
            PendingAction::PurgeSession { id: id.to_string() },
        );
    }

    pub fn request_restore(&mut self, id: &str) {
        let Some(entry) = self.quarantine_entries.iter().find(|e| e.id == id) else {
            return;
        };
        if entry.status != QuarantineStatus::Quarantined {
            self.toast_warn("Only quarantined items can be restored.");
            return;
        }
        self.confirm(
            "Restore",
            "The item is moved or written back to its original location.",
            vec![
                entry.original_location.clone(),
                "Files are never overwritten: if something exists at the original location again, the restore stops.".to_string(),
                "Registry keys are merged back with the saved values; restoring is not transactional, so a failure can leave a partially restored key.".to_string(),
            ],
            false,
            PendingAction::RestoreEntry { id: id.to_string() },
        );
    }

    /// Enable or disable a component (background job; the UI stays responsive).
    pub fn toggle_component(&mut self, entry: &ComponentEntry, enabled: bool) {
        if self.components_state.job.is_some() {
            self.toast_warn("A component change is still running.");
            return;
        }
        let entry = entry.clone();
        let service = CleanupService::new(self.platform.clone(), self.settings.cleanup.clone());
        let recorder = ComponentService::new(self.platform.clone());
        let elevated = self.elevated();
        let label = entry.item.name.clone();
        let result = self
            .runner
            .spawn::<String, _>("toggle-component", false, move |cancel| {
                if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(crate::utils::Error::Cancelled);
                }
                service.toggle(&entry, enabled, elevated)?;
                let summary = if enabled { "enabled" } else { "disabled" };
                recorder.record(
                    OperationKind::ComponentChange,
                    OperationStatus::Success,
                    &entry.item.name,
                    &format!("Component {summary}."),
                )?;
                Ok(format!("{label} {summary}."))
            });
        match result {
            Ok(job) => self.components_state.job = Some(job),
            Err(message) => self.toast_error(message),
        }
    }

    pub fn request_remove_component(&mut self, entry: &ComponentEntry) {
        self.confirm(
            "Remove component",
            format!("Remove {} permanently from Windows?", entry.item.name),
            vec![
                format!("Kind: {}", entry.item.kind.label()),
                format!("Owner: {}", entry.owner.clone().unwrap_or_else(|| "none identified".to_string())),
                "Services are stopped and deleted; registry-backed items are backed up before removal. The review dialog shows every planned step.".to_string(),
            ],
            true,
            PendingAction::RemoveComponent { entry: Box::new(entry.clone()) },
        );
    }

    fn remove_component(&mut self, entry: ComponentEntry) {
        let name = entry.owner.clone().unwrap_or_default();
        self.prepare_cleanup(
            vec![entry.item],
            CleanupMode::Quarantine,
            name,
            CleanupOrigin::Leftovers,
        );
    }

    pub fn request_remove_orphan(&mut self, index: usize) {
        let orphans = self.apps.orphan_entries();
        let Some(orphan) = orphans.get(index) else {
            return;
        };
        self.confirm(
            "Remove entry",
            format!(
                "Delete the broken uninstall entry of {}?",
                orphan.display_name
            ),
            vec![
                orphan.display_path(),
                format!("Reason: {}", orphan.reason),
                "A .reg backup is written before the key is deleted.".to_string(),
            ],
            true,
            PendingAction::RemoveOrphan { index },
        );
    }

    fn remove_orphan(&mut self, index: usize) {
        let orphans = self.apps.orphan_entries();
        let Some(orphan) = orphans.get(index) else {
            return;
        };
        let orphan = orphan.clone();
        match self.cleanup.remove_orphan_entry(
            &orphan,
            self.elevated(),
            Arc::new(AtomicBool::new(false)),
        ) {
            Ok(backup) => {
                self.toast(format!(
                    "Removed the entry {}; backup {}",
                    orphan.display_path(),
                    backup.full_path()
                ));
                self.refresh_apps();
                self.load_history();
                self.load_orphans();
            }
            Err(error) => self.toast_error(format!("Could not remove the entry: {error}")),
        }
    }

    /// Write the history to the `exports` folder (no file dialog is used; the path is shown).
    pub fn export_history(&mut self, markdown: bool) {
        let dir = self.platform.data_dir.join("exports");
        if let Err(error) = std::fs::create_dir_all(&dir) {
            self.toast_error(format!("Could not create the export folder: {error}"));
            return;
        }
        let extension = if markdown { "md" } else { "json" };
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let path = dir.join(format!("hasstal-history-{stamp}.{extension}"));
        match self.history.export_to(&path, markdown) {
            Ok(path) => self.toast(format!("Export written to {}", path.display())),
            Err(error) => self.toast_error(format!("Export failed: {error}")),
        }
    }

    // ------------------------------------------------------------------ dialogs

    pub fn confirm(
        &mut self,
        title: &str,
        message: impl Into<String>,
        detail: Vec<String>,
        danger: bool,
        action: PendingAction,
    ) {
        self.dialog = Some(Dialog::Confirm {
            title: title.to_string(),
            message: message.into(),
            detail,
            typed_name: None,
            danger,
            action: Box::new(action),
        });
        self.typed_confirmation.clear();
    }

    pub fn confirm_typed(
        &mut self,
        title: &str,
        message: impl Into<String>,
        detail: Vec<String>,
        name: &str,
        action: PendingAction,
    ) {
        self.dialog = Some(Dialog::Confirm {
            title: title.to_string(),
            message: message.into(),
            detail,
            typed_name: Some(name.to_string()),
            danger: true,
            action: Box::new(action),
        });
        self.typed_confirmation.clear();
    }

    // ------------------------------------------------------------------ job polling

    /// Observe the background jobs and ingest their results once per frame.
    pub fn poll_jobs(&mut self) {
        self.mutation_running = self.runner.mutation_in_progress();
        if let Some(job) = &self.scan.job {
            match job.state() {
                JobState::Running { progress } => self.scan.progress = progress,
                JobState::Finished(report) => {
                    let count = report.items.len();
                    let high = report.count(Confidence::High);
                    let errors = report.errors.len();
                    self.scan.selected = recommended_ids(&report);
                    self.scan.report = Some(report);
                    self.scan.job = None;
                    self.scan.progress = None;
                    self.toast(format!(
                        "Scan finished: {count} candidates, {high} with high confidence"
                    ));
                    if errors > 0 {
                        self.toast_warn(format!(
                            "{errors} locations could not be examined; see the report details."
                        ));
                    }
                    self.load_history();
                    self.leftover_targets();
                }
                JobState::Failed(message) => {
                    self.scan.job = None;
                    self.scan.progress = None;
                    self.toast_error(format!("Scan failed: {message}"));
                }
                JobState::Cancelled => {
                    self.scan.job = None;
                    self.scan.progress = None;
                    self.toast_warn("Scan cancelled. The system was not changed.");
                }
                JobState::Queued => {}
            }
        }
        if let Some(job) = &self.deep.job {
            match job.state() {
                JobState::Running { progress } => self.deep.progress = progress,
                JobState::Finished(outcome) => {
                    let removed = outcome.removed();
                    let leftovers = outcome
                        .leftovers
                        .as_ref()
                        .map(|r| r.items.len())
                        .unwrap_or(0);
                    // Nothing is pre-selected while the program is still installed (for
                    // example when its uninstaller was closed): those files are in use.
                    self.deep.selected = outcome
                        .leftovers
                        .as_ref()
                        .filter(|_| removed)
                        .map(recommended_ids)
                        .unwrap_or_default();
                    // Straight to the leftovers, without asking for a scan.
                    self.deep.step = if removed && leftovers > 0 { 3 } else { 0 };
                    self.deep.outcome = Some(outcome);
                    self.deep.job = None;
                    self.deep.progress = None;
                    self.load_history();
                    self.refresh_apps();
                    self.leftover_targets();
                    self.page = Page::DeepUninstaller;
                    if removed {
                        self.toast(
                            tr("Uninstall finished. Leftover candidates: {n}")
                                .replace("{n}", &leftovers.to_string()),
                        );
                    } else {
                        self.toast_warn(tr(
                            "The uninstaller finished but the application is still present.",
                        ));
                    }
                }
                JobState::Failed(message) => {
                    self.deep.job = None;
                    self.deep.progress = None;
                    self.load_history();
                    self.toast_error(format!("Uninstall failed: {message}"));
                    self.deep.step = 0;
                }
                JobState::Cancelled => {
                    self.deep.job = None;
                    self.deep.progress = None;
                    self.toast_warn("Uninstall cancelled before the uninstaller was started.");
                    self.deep.step = 0;
                    self.load_history();
                }
                JobState::Queued => {}
            }
        }
        if let Some(job) = &self.deep.job_scan {
            match job.state() {
                JobState::Running { progress } => self.deep.progress = progress,
                JobState::Finished(report) => {
                    let count = report.items.len();
                    let removed = self.deep.outcome.as_ref().is_some_and(|o| o.removed());
                    self.deep.selected = if removed {
                        recommended_ids(&report)
                    } else {
                        HashSet::new()
                    };
                    if let Some(outcome) = self.deep.outcome.as_mut() {
                        outcome.leftovers = Some(report);
                    }
                    self.deep.job_scan = None;
                    self.deep.progress = None;
                    self.deep.step = if removed && count > 0 { 3 } else { 0 };
                    self.load_history();
                    self.toast(format!("Leftover scan finished: {count} candidates."));
                }
                JobState::Failed(message) => {
                    self.deep.job_scan = None;
                    self.deep.progress = None;
                    self.toast_error(format!("Leftover scan failed: {message}"));
                }
                JobState::Cancelled => {
                    self.deep.job_scan = None;
                    self.deep.progress = None;
                    self.toast_warn("Leftover scan cancelled.");
                }
                JobState::Queued => {}
            }
        }
        self.poll_cleanup(CleanupOrigin::Leftovers);
        self.poll_cleanup(CleanupOrigin::Deep);
        if let Some(job) = &self.bulk_job {
            match job.state() {
                JobState::Finished(_) => {
                    self.bulk_job = None;
                    self.load_history();
                    self.refresh_apps();
                    self.toast(
                        "Bulk uninstall finished; every application was recorded in the history.",
                    );
                }
                JobState::Failed(message) => {
                    self.bulk_job = None;
                    self.load_history();
                    self.toast_error(format!("Bulk uninstall failed: {message}"));
                }
                JobState::Cancelled => {
                    self.bulk_job = None;
                    self.load_history();
                    self.toast_warn("Bulk uninstall cancelled.");
                }
                JobState::Running { .. } | JobState::Queued => {}
            }
        }
        if let Some(job) = &self.quarantine_job {
            match job.state() {
                JobState::Finished(message) => {
                    self.quarantine_job = None;
                    self.toast(message);
                    self.load_history();
                    self.load_quarantine();
                }
                JobState::Failed(message) => {
                    self.quarantine_job = None;
                    self.toast_error(message);
                    self.load_quarantine();
                }
                JobState::Cancelled => {
                    self.quarantine_job = None;
                    self.toast_warn("Operation cancelled.");
                    self.load_quarantine();
                }
                JobState::Running { .. } | JobState::Queued => {}
            }
        }
        if let Some(job) = &self.components_state.job {
            match job.state() {
                JobState::Finished(message) => {
                    self.components_state.job = None;
                    self.toast(message);
                    self.load_components();
                    self.load_history();
                }
                JobState::Failed(message) => {
                    self.components_state.job = None;
                    self.toast_error(message);
                }
                JobState::Cancelled => {
                    self.components_state.job = None;
                    self.toast_warn("Component change cancelled.");
                }
                JobState::Running { .. } | JobState::Queued => {}
            }
        }
        self.toasts.retain(|t| t.until > Instant::now());
    }

    fn poll_cleanup(&mut self, origin: CleanupOrigin) {
        let job = if origin.is_deep() {
            &self.deep.job_cleanup
        } else {
            &self.scan.job_cleanup
        };
        let Some(handle) = job else { return };
        match handle.state() {
            JobState::Running { progress } => {
                if let Some(CleanupProgress::Item {
                    index,
                    total,
                    label,
                }) = progress
                {
                    let slot = if origin.is_deep() {
                        &mut self.deep.cleanup_progress
                    } else {
                        &mut self.scan.cleanup_progress
                    };
                    *slot = Some((index, total, label));
                }
            }
            JobState::Finished(outcome) => {
                let successes = outcome.report.success_count();
                let failed = outcome.report.failed_count();
                let skipped = outcome.report.skipped_count();
                let simulated = outcome.report.results.iter().any(|r| r.simulated());
                let session = outcome.manifest.as_ref().map(|m| m.session_id.clone());
                let report = outcome.report.clone();
                self.clear_cleanup(origin);
                if failed == 0 {
                    self.toast(format!(
                        "{} finished: {successes} processed, {skipped} skipped.",
                        if simulated { "Dry run" } else { "Cleanup" }
                    ));
                } else {
                    self.toast_warn(format!("Cleanup finished with {failed} failures."));
                }
                let wizard = origin.is_deep() && self.deep.step >= 3;
                if !wizard || failed > 0 {
                    self.dialog = Some(Dialog::CleanupResult {
                        report,
                        session: session.clone(),
                    });
                }
                match origin {
                    CleanupOrigin::Deep => {
                        if let Some(report) = self
                            .deep
                            .outcome
                            .as_mut()
                            .and_then(|o| o.leftovers.as_mut())
                        {
                            report.items.retain(|item| {
                                !outcome.report.results.iter().any(|r| {
                                    r.success() && !r.simulated() && r.location == item.location
                                })
                            });
                        }
                        self.deep.last_report = Some(outcome.report);
                        self.deep.selected = self
                            .deep
                            .outcome
                            .as_ref()
                            .and_then(|o| o.leftovers.as_ref())
                            .map(recommended_ids)
                            .unwrap_or_default();
                        if self.deep.step >= 3 {
                            self.deep.step = if self.deep.step == 3 { 4 } else { 0 };
                        }
                    }
                    CleanupOrigin::Leftovers => {
                        self.scan.last_report = Some(outcome.report);
                        self.scan.last_session = session;
                    }
                }
                self.load_history();
                self.refresh_apps();
            }
            JobState::Failed(message) => {
                self.clear_cleanup(origin);
                self.toast_error(format!("Cleanup failed: {message}"));
                self.load_history();
            }
            JobState::Cancelled => {
                self.clear_cleanup(origin);
                self.toast_warn(
                    "Cleanup cancelled; already processed items are recorded in the history.",
                );
                self.load_history();
            }
            JobState::Queued => {}
        }
    }

    fn clear_cleanup(&mut self, origin: CleanupOrigin) {
        if origin.is_deep() {
            self.deep.job_cleanup = None;
            self.deep.cleanup_progress = None;
        } else {
            self.scan.job_cleanup = None;
            self.scan.cleanup_progress = None;
        }
    }

    // ------------------------------------------------------------------ icons

    pub fn app_icon(
        &mut self,
        ctx: &egui::Context,
        app: &InstalledApp,
    ) -> Option<egui::TextureHandle> {
        let (path, index) = app.icon_reference()?;
        if let Some(cached) = self.icons.get(&path) {
            return cached.clone();
        }
        let loaded = crate::windows::icons::load_icon(&path, index)
            .ok()
            .map(|icon| {
                let image = egui::ColorImage::from_rgba_unmultiplied(
                    [icon.width as usize, icon.height as usize],
                    &icon.rgba,
                );
                ctx.load_texture(
                    format!("app-icon:{path}"),
                    image,
                    egui::TextureOptions::default(),
                )
            });
        self.icons.insert(path, loaded.clone());
        loaded
    }

    pub fn draw_app_icon(&mut self, ui: &mut egui::Ui, app: &InstalledApp, size: f32) {
        if let Some(texture) = self.app_icon(ui.ctx(), app) {
            let sized = egui::load::SizedTexture::new(texture.id(), texture.resolution_vec2());
            ui.add(egui::Image::from_texture(sized).fit_to_exact_size(Vec2::splat(size)));
        } else {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
            Icon::Apps.paint(ui, rect.shrink2(Vec2::splat(6.0)), self.palette.text_dim);
        }
    }

    // ------------------------------------------------------------------ frame

    /// Everything that does not draw: settings, background jobs, shutdown and repaints.
    pub fn logic(&mut self, ctx: &egui::Context) {
        if self.reapply_settings {
            self.reapply_settings = false;
            self.apply_settings(ctx);
        }
        self.poll_jobs();
        if self.busy() {
            ctx.request_repaint();
        } else if !self.toasts.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        if self.exit_after_relaunch {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// One frame: navigation, header, page, dialogs and toasts.
    pub fn frame(&mut self, ui: &mut egui::Ui) {
        let palette = self.palette;
        let header_frame = egui::Frame::new()
            .fill(palette.surface)
            .inner_margin(egui::Margin::symmetric(16, 8));
        egui::Panel::top("toolbar")
            .frame(header_frame)
            .show(ui, |ui| {
                self.toolbar(ui);
            });
        let central = egui::Frame::new()
            .fill(palette.background)
            .inner_margin(egui::Margin::same(14));
        // The status strip is added before the central panel so that it keeps its room.
        let status_frame = egui::Frame::new()
            .fill(palette.surface)
            .inner_margin(egui::Margin::symmetric(24, 4));
        egui::Panel::bottom("status")
            .exact_size(theme::STATUS_HEIGHT)
            .frame(status_frame)
            .show(ui, |ui| {
                let clip = ui.clip_rect();
                ui.painter().line_segment(
                    [
                        egui::pos2(clip.left(), clip.top() + 0.5),
                        egui::pos2(clip.right(), clip.top() + 0.5),
                    ],
                    theme::hairline(&palette),
                );
                ui.horizontal(|ui| {
                    let apps = self.installed.len();
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(
                                tr("Apps installed: {n}").replace("{n}", &apps.to_string()),
                            )
                            .size(theme::FONT_SMALL)
                            .color(palette.text_dim),
                        )
                        .selectable(false),
                    );
                    let quarantined: u64 = self
                        .quarantine_sessions
                        .iter()
                        .map(|session| session.total_size)
                        .sum();
                    if quarantined > 0 {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(tr("Quarantine: {size}").replace(
                                    "{size}",
                                    &crate::utils::format::human_size(quarantined),
                                ))
                                .size(theme::FONT_SMALL)
                                .color(palette.text_dim),
                            )
                            .selectable(false),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let status = if self.elevated() {
                            "Running as administrator"
                        } else {
                            "Running with standard rights"
                        };
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(tr(status))
                                    .size(theme::FONT_SMALL)
                                    .color(palette.text_dim),
                            )
                            .selectable(false),
                        );
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!("v{}", crate::VERSION))
                                    .size(theme::FONT_SMALL)
                                    .color(palette.text_dim),
                            )
                            .selectable(false),
                        );
                    });
                });
            });
        egui::CentralPanel::default().frame(central).show(ui, |ui| {
            if matches!(self.page, Page::Installed) {
                // The program list scrolls by itself and fills the window.
                self.page(ui);
            } else {
                self.command_bar(ui);
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.page(ui));
            }
        });
        let ctx = ui.ctx().clone();
        self.show_dialogs(&ctx);
        self.show_toasts(&ctx);
    }

    /// Revo-style command bar: the page's main actions as icon buttons.
    fn command_bar(&mut self, ui: &mut egui::Ui) {
        let palette = self.palette;
        let page = self.page;
        let mut navigate: Option<Page> = None;
        ui.horizontal(|ui| {
            match page {
                Page::Dashboard => {
                    if command_button(ui, &palette, Icon::Refresh, "Refresh", true, false) {
                        self.refresh_apps();
                        self.load_history();
                        self.load_components();
                        self.toast("Refreshed");
                    }
                    if command_button(ui, &palette, Icon::Scan, "Leftover scanner", true, false) {
                        navigate = Some(Page::Leftovers);
                    }
                }
                Page::Leftovers => {
                    if command_button(ui, &palette, Icon::Refresh, "Refresh", true, false) {
                        self.leftover_targets();
                        self.load_orphans();
                    }
                }
                Page::Components => {
                    if command_button(ui, &palette, Icon::Refresh, "Refresh", true, false) {
                        self.load_components();
                    }
                }
                Page::Quarantine => {
                    let entry = self.quarantine_selected_entry.clone();
                    let session = self.quarantine_selected.clone();
                    let restore = command_button(
                        ui,
                        &palette,
                        Icon::Restore,
                        "Restore",
                        entry.is_some(),
                        false,
                    );
                    let purge = command_button(
                        ui,
                        &palette,
                        Icon::Trash,
                        "Delete permanently",
                        entry.is_some() || session.is_some(),
                        false,
                    );
                    if command_button(ui, &palette, Icon::Refresh, "Refresh", true, false) {
                        self.load_quarantine();
                    }
                    if restore {
                        if let Some(id) = entry.clone() {
                            self.request_restore(&id);
                        }
                    }
                    if purge {
                        if let Some(id) = entry {
                            self.request_purge_entry(&id);
                        } else if let Some(id) = session {
                            self.request_purge_session(&id);
                        }
                    }
                }
                Page::History => {
                    let thirty_days = (chrono::Local::now() - chrono::Duration::days(30))
                        .format("%Y-%m-%d")
                        .to_string();
                    if command_button(
                        ui,
                        &palette,
                        Icon::File,
                        "Export history (JSON)",
                        true,
                        false,
                    ) {
                        self.export_history(false);
                    }
                    if command_button(
                        ui,
                        &palette,
                        Icon::File,
                        "Export history (Markdown)",
                        true,
                        false,
                    ) {
                        self.export_history(true);
                    }
                    if command_button(
                        ui,
                        &palette,
                        Icon::Trash,
                        "Clear older than 30 days",
                        true,
                        false,
                    ) {
                        self.confirm(
                            "Clear history",
                            tr(
                                "Delete the history entries older than 30 days? Quarantined files are kept.",
                            ),
                            Vec::new(),
                            true,
                            PendingAction::ClearHistory { before: thirty_days },
                        );
                    }
                    if command_button(
                        ui,
                        &palette,
                        Icon::Trash,
                        "Clear all history",
                        true,
                        false,
                    ) {
                        self.confirm(
                            "Clear history",
                            tr(
                                "Delete the complete history? Quarantined files are kept; only the records are removed.",
                            ),
                            Vec::new(),
                            true,
                            PendingAction::ClearHistory {
                                before: "9999".to_string(),
                            },
                        );
                    }
                }
                Page::Installed | Page::DeepUninstaller | Page::Settings | Page::About => {}
            }
        });
        if let Some(page) = navigate {
            self.page = page;
            self.page_entered();
        }
    }

    /// Big action buttons on the left, page tabs on the right (Revo-style).
    fn toolbar(&mut self, ui: &mut egui::Ui) {
        let palette = self.palette;
        let selected = self
            .installed_selected
            .as_ref()
            .and_then(|id| self.find_app(id));
        let checked = self.bulk_selection.len();
        let idle = !self.mutating() && !self.bulk_running();
        let mut navigate: Option<Page> = None;
        let mut uninstall = false;
        let mut open = false;
        let mut refresh = false;
        ui.horizontal_wrapped(|ui| {
            let (mark, _) = ui.allocate_exact_size(egui::Vec2::splat(28.0), egui::Sense::hover());
            ui.painter().rect_filled(mark, 8.0, palette.accent);
            ui.painter().text(
                mark.center(),
                egui::Align2::CENTER_CENTER,
                "H",
                egui::FontId::proportional(18.0),
                Color32::WHITE,
            );
            ui.label(
                egui::RichText::new(crate::APP_NAME)
                    .size(theme::FONT_HEADING)
                    .strong(),
            );
            ui.add_space(12.0);
            let label = if checked > 1 {
                format!("{} ({checked})", tr("Uninstall"))
            } else {
                tr("Uninstall")
            };
            let can_uninstall = idle && (checked > 0 || selected.is_some());
            uninstall = tool_button(ui, &palette, Icon::Trash, &label, can_uninstall, true);
            let has_folder = selected
                .as_ref()
                .is_some_and(|a| a.install_location.is_some());
            let text = tr("Open folder");
            open = tool_button(ui, &palette, Icon::Folder, &text, has_folder, false);
            refresh = tool_button(ui, &palette, Icon::Refresh, &tr("Refresh"), true, false);
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);
            for page in TABS {
                let active = self.page == *page;
                let text = tr(page.title());
                if tab_button(ui, &palette, page.icon(), &text, active) {
                    navigate = Some(*page);
                }
            }
            ui.menu_button(tr("More"), |ui| {
                for page in MORE {
                    if ui
                        .selectable_label(self.page == *page, tr(page.title()))
                        .clicked()
                    {
                        navigate = Some(*page);
                        ui.close();
                    }
                }
            });
            if self.busy() {
                ui.add(egui::Spinner::new().size(15.0));
                ui.label(tr("Working..."));
            }
        });
        if self.page == Page::Installed {
            ui.add_space(6.0);
            search_field(ui, &mut self.installed_query, &palette);
        }

        if uninstall {
            self.uninstall_chosen();
        }
        if let Some(app) = selected {
            if open {
                let path = app.install_location_string().unwrap_or_default();
                self.open_folder(&path);
            }
        }
        if refresh {
            self.refresh_apps();
            self.load_history();
            if self.components_state.loaded_at.is_some() {
                self.load_components();
            }
            if self.page == Page::Leftovers {
                self.leftover_targets();
                self.load_orphans();
            }
            self.toast(tr("Refreshed"));
        }
        if let Some(page) = navigate {
            self.page = page;
            self.page_entered();
        }
    }

    /// Uninstall the checked programs, or the highlighted one when fewer than two are checked.
    pub fn uninstall_chosen(&mut self) {
        match self.bulk_selection.len() {
            0 => {
                if let Some(id) = self.installed_selected.clone() {
                    self.request_uninstall(&id);
                }
            }
            1 => {
                if let Some(id) = self.bulk_selection.iter().next().cloned() {
                    self.select_installed(Some(id.clone()));
                    self.request_uninstall(&id);
                }
            }
            _ => self.request_bulk(),
        }
    }

    fn page(&mut self, ui: &mut egui::Ui) {
        match self.page {
            Page::Dashboard => pages::dashboard::show(self, ui),
            Page::Installed => pages::installed::show(self, ui),
            Page::DeepUninstaller => pages::deep::show(self, ui),
            Page::Leftovers => pages::leftovers::show(self, ui),
            Page::Components => pages::components::show(self, ui),
            Page::Quarantine => pages::quarantine::show(self, ui),
            Page::History => pages::history::show(self, ui),
            Page::Settings => pages::settings::show(self, ui),
            Page::About => pages::about::show(self, ui),
        }
    }

    fn page_entered(&mut self) {
        match self.page {
            Page::Components => {
                if self.components_state.loaded_at.is_none() {
                    self.load_components();
                }
            }
            Page::Leftovers => {
                if self.scan.targets.is_empty() {
                    self.leftover_targets();
                }
                self.load_orphans();
            }
            Page::Quarantine if self.quarantine_sessions.is_empty() => self.load_quarantine(),
            _ => {}
        }
    }

    // ------------------------------------------------------------------ dialogs & toasts

    /// The uninstall window, step by step: overview, uninstaller, registry leftovers,
    /// file leftovers. Deleting goes through the cleanup review and the quarantine.
    fn show_wizard(&mut self, ctx: &egui::Context) {
        let step = self.deep.step;
        let Some(app) = self.deep.app.clone().filter(|_| step > 0) else {
            return;
        };
        let palette = self.palette;
        let registry = step == 3;
        let mut items: Vec<ScanItem> = self
            .deep
            .outcome
            .as_ref()
            .and_then(|o| o.leftovers.as_ref())
            .map(|r| r.items.clone())
            .unwrap_or_default();
        items.retain(|item| item.native_path.is_none() == registry);
        // As in Revo, an empty registry list is skipped.
        if step == 3 && items.is_empty() {
            self.deep.step = 4;
            return;
        }
        if step == 4 && items.is_empty() {
            self.deep.step = 0;
            return;
        }
        let (mut start, mut delete, mut next, mut close) = (false, false, false, false);
        egui::Window::new(format!("{} - {}", tr("Uninstall"), app.name))
            .id(egui::Id::unique("uninstall-wizard"))
            .collapsible(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(680.0)
            .show(ctx, |ui| match step {
                1 => {
                    for text in [&app.publisher, &app.version].into_iter().flatten() {
                        ui.label(text);
                    }
                    for warning in &UninstallService::plan(&app, &self.deep_options()).warnings {
                        ui.label(warning);
                    }
                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut self.deep.restore_point,
                        tr("Create a System Restore point first"),
                    );
                    ui.horizontal(|ui| {
                        ui.label(tr("Scan mode"));
                        for (index, name) in ["Safe", "Moderate", "Advanced"].iter().enumerate() {
                            ui.radio_value(&mut self.deep.scan_mode, index, tr(name));
                        }
                    });
                    ui.horizontal(|ui| {
                        let button = egui::Button::new(tr("Continue")).fill(palette.accent);
                        start = ui.add(button).clicked();
                        close = ui.button(tr("Cancel")).clicked();
                    });
                }
                2 => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(pages::deep::phase_text(self.deep.progress.as_ref()));
                    });
                    if ui.button(tr("Cancel")).clicked() {
                        self.cancel_uninstall();
                    }
                }
                _ => {
                    ui.strong(tr(if registry {
                        "Registry leftovers"
                    } else {
                        "File leftovers"
                    }));
                    ui.label(format!("{} {}", items.len(), tr("items")));
                    let recommended = self
                        .deep
                        .outcome
                        .as_ref()
                        .and_then(|o| o.leftovers.as_ref())
                        .map(recommended_ids)
                        .unwrap_or_default();
                    egui::ScrollArea::vertical()
                        .max_height(340.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for item in &items {
                                let mut checked = self.deep.selected.contains(&item.id);
                                let mut text = item.location.clone();
                                if !recommended.contains(&item.id) {
                                    text = format!("{text}  ({})", tr("check first"));
                                }
                                if ui.checkbox(&mut checked, text).changed() {
                                    self.deep.ask = false;
                                    if checked {
                                        self.deep.selected.insert(item.id.clone());
                                    } else {
                                        self.deep.selected.remove(&item.id);
                                    }
                                }
                            }
                        });
                    ui.separator();
                    let count = items
                        .iter()
                        .filter(|i| self.deep.selected.contains(&i.id))
                        .count();
                    if self.mutating() {
                        ui.spinner();
                    } else if self.deep.ask {
                        ui.strong(
                            tr("Delete {n} items? They can be restored from the quarantine.")
                                .replace("{n}", &count.to_string()),
                        );
                        if items.iter().any(|i| {
                            self.deep.selected.contains(&i.id) && !recommended.contains(&i.id)
                        }) {
                            ui.colored_label(
                                palette.warning,
                                tr("Items marked \"check first\" may belong to another program or hold your data."),
                            );
                        }
                        ui.horizontal(|ui| {
                            let button = egui::Button::new(tr("Yes")).fill(palette.danger);
                            delete = ui.add(button).clicked();
                            if ui.button(tr("No")).clicked() {
                                self.deep.ask = false;
                            }
                        });
                    } else {
                        ui.horizontal(|ui| {
                            if ui.button(tr("Select all")).clicked() {
                                self.deep
                                    .selected
                                    .extend(items.iter().map(|item| item.id.clone()));
                            }
                            if ui.button(tr("Deselect all")).clicked() {
                                self.deep.selected.clear();
                            }
                            let ready = count > 0 && self.settings.cleanup.quarantine_enabled;
                            let button = egui::Button::new(tr("Delete")).fill(palette.danger);
                            if ui.add_enabled(ready, button).clicked() {
                                self.deep.ask = true;
                            }
                            let label = if registry { "Next" } else { "Finish" };
                            next = ui.button(tr(label)).clicked();
                        });
                    }
                }
            });
        if start {
            let (quiet, elevated, review) = (
                self.deep.quiet,
                self.deep.elevated,
                self.deep.allow_needs_review,
            );
            self.start_uninstall(&app.id, quiet, elevated, review);
            if self.deep.step != 2 {
                self.deep.step = 0;
            }
        }
        if delete {
            let chosen = items
                .into_iter()
                .filter(|item| self.deep.selected.contains(&item.id))
                .collect();
            let name = app.name.clone();
            self.deep.ask = false;
            self.start_cleanup(
                chosen,
                CleanupMode::Quarantine,
                name,
                true,
                CleanupOrigin::Deep,
            );
        }
        if next || close {
            self.deep.ask = false;
        }
        if next {
            self.deep.step = if registry { 4 } else { 0 };
        }
        if close {
            self.deep.step = 0;
        }
    }

    fn show_dialogs(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.dialog.clone() else {
            self.show_wizard(ctx);
            return;
        };
        let palette = self.palette;
        let frame = egui::Frame::new()
            .fill(palette.surface)
            .stroke(egui::Stroke::new(1.0, palette.border))
            .corner_radius(egui::CornerRadius::same(8))
            .inner_margin(egui::Margin::same(20));
        match dialog {
            Dialog::Confirm {
                title,
                message,
                detail,
                typed_name,
                danger,
                action,
            } => {
                let mut open = true;
                let mut result: Option<bool> = None;
                egui::Window::new(tr(&title))
                    .id(egui::Id::unique("confirm-dialog"))
                    .collapsible(false)
                    .resizable(false)
                    .order(egui::Order::Foreground)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .frame(frame)
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.set_max_width(560.0);
                        banner(
                            ui,
                            &palette,
                            if danger { Icon::Warning } else { Icon::Shield },
                            if danger { palette.danger } else { palette.info },
                            &message,
                        );
                        for line in &detail {
                            ui.add_space(4.0);
                            ui.label(egui::RichText::new(format!("• {line}")).color(palette.text));
                        }
                        if matches!(*action, PendingAction::BulkUninstall) {
                            ui.add_space(8.0);
                            ui.checkbox(
                                &mut self.deep.restore_point,
                                tr("Create a System Restore point first"),
                            );
                        }
                        ui.add_space(10.0);
                        if let Some(target) = typed_name.as_deref() {
                            // Permanent deletions ask for the word DELETE rather than for an
                            // application name; the prompt has to say which one is expected.
                            let prompt = if target.eq_ignore_ascii_case("DELETE") {
                                tr("Type DELETE to confirm")
                            } else {
                                format!("{target}: {}", tr("Type the application name to confirm"))
                            };
                            ui.label(prompt);
                            let response = ui.add(
                                egui::TextEdit::singleline(&mut self.typed_confirmation)
                                    .desired_width(f32::INFINITY),
                            );
                            if response.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                && typed_matches(typed_name.as_deref(), &self.typed_confirmation)
                            {
                                result = Some(true);
                            }
                        }
                        let can_confirm =
                            typed_matches(typed_name.as_deref(), &self.typed_confirmation);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(
                                    can_confirm,
                                    egui::Button::new(tr("Yes, continue")).fill(if danger {
                                        palette.danger
                                    } else {
                                        palette.accent
                                    }),
                                )
                                .clicked()
                            {
                                result = Some(true);
                            }
                            if ui.add(egui::Button::new(tr("Cancel"))).clicked() {
                                result = Some(false);
                            }
                        });
                    });
                match (open, result) {
                    (_, Some(true)) => {
                        self.dialog = None;
                        self.typed_confirmation.clear();
                        self.run_pending(*action);
                    }
                    (_, Some(false)) | (false, None) => {
                        self.dialog = None;
                        self.typed_confirmation.clear();
                    }
                    (true, None) => {}
                }
            }
            Dialog::Cleanup {
                plan,
                items,
                app_name,
                origin,
            } => {
                let mut open = true;
                let mut confirmed = false;
                let mut dry_run = false;
                let mut cancelled = false;
                let mode = plan.mode;
                // The plan refuses Medium-confidence items until they are accepted, so
                // they have to be looked up among all selected items - not among the
                // allowed ones - for the review to offer that choice at all.
                let has_medium = items.iter().any(|i| i.confidence == Confidence::Medium);
                // Once accepted, the plan is rebuilt so that the review shows them as allowed.
                let plan = if has_medium && self.medium_reviewed {
                    self.cleanup.plan(&items, mode, true).plan
                } else {
                    (*plan).clone()
                };
                let threshold = self
                    .settings
                    .general
                    .large_cleanup_threshold_mb
                    .saturating_mul(1024 * 1024);
                let typed_required = self.settings.general.confirm_large_cleanups_by_name
                    && plan.total_bytes() >= threshold;
                let typed_target = if app_name.trim().is_empty() {
                    "DELETE".to_string()
                } else {
                    app_name.clone()
                };
                egui::Window::new(tr("Review cleanup"))
                    .id(egui::Id::unique("cleanup-dialog"))
                    .collapsible(false)
                    .resizable(true)
                    .order(egui::Order::Foreground)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .frame(frame)
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.set_max_width(720.0);
                        pages::cleanup::review(
                            self,
                            ui,
                            &plan,
                            &items,
                            &app_name,
                            typed_required,
                            &typed_target,
                        );
                        ui.add_space(10.0);
                        let allowed = plan.allowed().count() > 0;
                        let typed_ok = !typed_required
                            || self
                                .typed_confirmation
                                .trim()
                                .eq_ignore_ascii_case(&typed_target);
                        // Medium-confidence items do not block the rest: when they were not
                        // accepted they are left out of the run (see `cleanup_selection`).
                        let can_proceed = allowed && typed_ok && !self.mutating();
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(
                                    allowed,
                                    egui::Button::new(tr("Dry run (preview only)"))
                                        .fill(palette.info),
                                )
                                .clicked()
                            {
                                dry_run = true;
                            }
                            if ui
                                .add_enabled(
                                    can_proceed,
                                    egui::Button::new(tr("Yes, continue")).fill(palette.danger),
                                )
                                .clicked()
                            {
                                confirmed = true;
                            }
                            if ui.add(egui::Button::new(tr("Cancel"))).clicked() {
                                cancelled = true;
                            }
                        });
                    });
                if confirmed || dry_run || cancelled || !open {
                    self.dialog = None;
                    self.typed_confirmation.clear();
                }
                if dry_run {
                    self.start_cleanup(items, CleanupMode::DryRun, app_name, true, origin);
                } else if confirmed {
                    let accept_medium = self.medium_reviewed;
                    let selection = cleanup_selection(&items, accept_medium);
                    self.start_cleanup(selection, mode, app_name, accept_medium, origin);
                }
            }
            Dialog::CleanupResult { report, session } => {
                let mut open = true;
                let mut close = false;
                egui::Window::new(tr("Results"))
                    .id(egui::Id::unique("cleanup-result"))
                    .collapsible(false)
                    .resizable(true)
                    .order(egui::Order::Foreground)
                    .default_pos(egui::pos2(120.0, 120.0))
                    .open(&mut open)
                    .show(ctx, |ui| {
                        pages::cleanup::result(self, ui, &report, session.as_deref());
                        if ui.add(egui::Button::new(tr("Close"))).clicked() {
                            close = true;
                        }
                    });
                if close || !open {
                    self.dialog = None;
                }
            }
        }
    }

    fn show_toasts(&mut self, ctx: &egui::Context) {
        let palette = self.palette;
        let mut y = 24.0;
        for toast in &self.toasts {
            let galley = ui_galley(ctx, &toast.message, palette.text);
            let size = Vec2::new(galley.size().x + 64.0, galley.size().y + 18.0)
                .max(Vec2::new(220.0, 40.0));
            let screen = ctx.viewport_rect();
            let rect = egui::Rect::from_min_size(
                egui::pos2(screen.max.x - size.x - 24.0, screen.max.y - size.y - y),
                size,
            );
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::unique("toasts"),
            ));
            // Soft shadow, then the card: surface fill, hairline, accent bar and icon.
            painter.rect_filled(
                rect.translate(egui::Vec2::new(0.0, 3.0)),
                egui::CornerRadius::same(6),
                Color32::from_black_alpha(if palette.dark { 60 } else { 40 }),
            );
            painter.rect_filled(rect, egui::CornerRadius::same(4), palette.surface);
            painter.rect_stroke(
                rect,
                egui::CornerRadius::same(4),
                theme::hairline(&palette),
                egui::StrokeKind::Middle,
            );
            painter.rect_filled(
                egui::Rect::from_min_max(rect.min, egui::pos2(rect.min.x + 3.0, rect.max.y)),
                egui::CornerRadius::same(2),
                toast.color,
            );
            painter.add(egui::Shape::Vec(toast.icon.shapes(
                egui::Rect::from_center_size(
                    egui::pos2(rect.left() + 18.0, rect.center().y),
                    Vec2::splat(16.0),
                ),
                toast.color,
            )));
            painter.galley(
                egui::pos2(rect.left() + 34.0, rect.center().y - galley.size().y / 2.0),
                galley,
                palette.text,
            );
            y += size.y + 10.0;
        }
    }

    fn run_pending(&mut self, action: PendingAction) {
        match action {
            PendingAction::PurgeEntry { id } => {
                let platform = self.platform.clone();
                let root = self.settings.cleanup.quarantine_dir.clone();
                let outcome = self.run_job("purge-entry", move |cancel| {
                    let service = QuarantineService::new(platform, root);
                    service.purge(&id, cancel)?;
                    Ok("Quarantined item deleted permanently.".to_string())
                });
                if let Err(message) = outcome {
                    self.toast_error(message);
                }
            }
            PendingAction::PurgeSession { id } => {
                let platform = self.platform.clone();
                let root = self.settings.cleanup.quarantine_dir.clone();
                if let Err(message) = self.run_job("purge-session", move |cancel| {
                    let service = QuarantineService::new(platform, root);
                    service.purge_session(&id, cancel)?;
                    Ok("Quarantine session deleted permanently.".to_string())
                }) {
                    self.toast_error(message);
                }
            }
            PendingAction::RestoreEntry { id } => {
                let platform = self.platform.clone();
                let root = self.settings.cleanup.quarantine_dir.clone();
                if let Err(message) = self.run_job("restore-entry", move |cancel| {
                    let service = QuarantineService::new(platform, root);
                    let entry = service.restore(&id, cancel)?;
                    Ok(format!("Restored {}.", entry.original_location))
                }) {
                    self.toast_error(message);
                }
            }
            PendingAction::RemoveComponent { entry } => self.remove_component(*entry),
            PendingAction::RemoveOrphan { index } => self.remove_orphan(index),
            PendingAction::ClearHistory { before } => match self.history.clear_before(&before) {
                Ok(count) => {
                    self.toast(format!(
                        "Removed {count} history entries. Quarantined files are kept."
                    ));
                    self.load_history();
                }
                Err(error) => self.toast_error(format!("Could not clear the history: {error}")),
            },
            PendingAction::ResetSettings => {
                if let Err(error) = self
                    .platform
                    .database
                    .with(crate::database::repository::settings::clear_all)
                {
                    self.toast_error(format!("Could not reset the settings: {error}"));
                    return;
                }
                self.settings = Settings::default();
                self.apply_services();
                self.reapply_settings = true;
                self.toast(
                    "Settings were reset to their defaults. History and quarantine are kept.",
                );
            }
            PendingAction::BulkUninstall => self.start_bulk(),
        }
    }
}

impl UninstallService {
    /// A copy that can be moved into a background job (all providers are shared).
    pub fn clone_for_job(&self) -> Self {
        UninstallService {
            platform: self.platform.clone(),
            launcher: self.launcher.clone(),
            registry: self.registry.clone(),
            timeout: self.timeout,
            scanner_settings: self.scanner_settings.clone(),
            scan_after_uninstall: self.scan_after_uninstall,
            restore_point: self.restore_point,
        }
    }
}

impl ScannerService {
    /// A copy that can be moved into a background job.
    pub fn clone_for_job(&self) -> ScannerService {
        ScannerService::new(self.platform.clone(), self.settings.clone())
    }
}

/// A toolbar button with a leading vector icon inside the button itself.
fn command_button(
    ui: &mut egui::Ui,
    palette: &Palette,
    icon: Icon,
    label: &str,
    enabled: bool,
    primary: bool,
) -> bool {
    let text_color = if !enabled {
        palette.text_dim
    } else if primary {
        Color32::WHITE
    } else {
        palette.text
    };
    let fill = if !enabled {
        palette.surface_alt
    } else if primary {
        palette.accent
    } else {
        palette.surface_alt
    };
    let response = ui.add_enabled(
        enabled,
        egui::Button::new(egui::RichText::new(format!("    {}", tr(label))).color(text_color))
            .fill(fill),
    );
    let icon_color = if !enabled {
        palette.text_dim
    } else if primary {
        Color32::WHITE
    } else {
        palette.accent_text
    };
    icon.paint(
        ui,
        egui::Rect::from_center_size(
            egui::pos2(response.rect.left() + 14.0, response.rect.center().y),
            Vec2::splat(15.0),
        ),
        icon_color,
    );
    response.clicked()
}

/// Large toolbar button: icon above its label.
fn tool_button(
    ui: &mut egui::Ui,
    palette: &Palette,
    icon: Icon,
    label: &str,
    enabled: bool,
    primary: bool,
) -> bool {
    let color = if !enabled {
        palette.text_dim
    } else if primary {
        Color32::WHITE
    } else {
        palette.text
    };
    let fill = if primary && enabled {
        palette.accent
    } else {
        palette.surface_alt
    };
    let text = egui::RichText::new(format!("\n{label}")).color(color);
    let response = ui.add_enabled(
        enabled,
        egui::Button::new(text)
            .fill(fill)
            .min_size(Vec2::new(96.0, 54.0)),
    );
    let center = egui::pos2(response.rect.center().x, response.rect.top() + 17.0);
    icon.paint(
        ui,
        egui::Rect::from_center_size(center, Vec2::splat(20.0)),
        color,
    );
    response.clicked()
}

/// Toolbar tab that opens a page.
fn tab_button(ui: &mut egui::Ui, palette: &Palette, icon: Icon, label: &str, active: bool) -> bool {
    let color = if active {
        palette.accent_text
    } else {
        palette.text_dim
    };
    let text = egui::RichText::new(format!("\n{label}")).color(color);
    let fill = if active {
        palette.accent.gamma_multiply(0.22)
    } else {
        Color32::TRANSPARENT
    };
    let response = ui.add(
        egui::Button::new(text)
            .fill(fill)
            .min_size(Vec2::new(72.0, 54.0)),
    );
    let center = egui::pos2(response.rect.center().x, response.rect.top() + 17.0);
    icon.paint(
        ui,
        egui::Rect::from_center_size(center, Vec2::splat(19.0)),
        color,
    );
    response.clicked()
}

fn ui_galley(ctx: &egui::Context, text: &str, color: Color32) -> std::sync::Arc<egui::Galley> {
    ctx.fonts_mut(|fonts| {
        fonts.layout(
            text.to_string(),
            egui::FontId::proportional(theme::FONT_BODY),
            color,
            420.0,
        )
    })
}

/// Open a folder in Windows Explorer through the shell (no command is executed).
pub fn open_path(path: &str) -> crate::utils::Result<()> {
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        let operation = windows::core::w!("open");
        let file = crate::windows::registry::win32::wide(path);
        let result = unsafe {
            windows::Win32::UI::Shell::ShellExecuteW(
                None,
                PCWSTR::from_raw(operation.as_ptr()),
                PCWSTR::from_raw(file.as_ptr()),
                None::<&PCWSTR>,
                None::<&PCWSTR>,
                windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
            )
        };
        if result.0 as isize > 32 {
            Ok(())
        } else {
            Err(crate::utils::Error::windows(
                "ShellExecuteW",
                result.0 as u32,
                "could not open the folder",
            ))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(crate::utils::Error::Unsupported(
            "opening folders is only available on Windows".into(),
        ))
    }
}

/// Launch the desktop application (Windows only).
#[cfg(windows)]
pub fn run() -> anyhow::Result<()> {
    let data_dir = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .map(|dir| {
            // Installs from before the rebrand keep their history and quarantine.
            let old = dir.join("DeepUninstaller");
            let new = dir.join(crate::APP_NAME);
            if old.is_dir() && !new.exists() {
                old
            } else {
                new
            }
        })
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default().join("data"));
    let platform = Arc::new(Platform::system(data_dir, None)?);
    let settings = platform
        .database
        .with(|conn| {
            Ok(crate::database::repository::settings::load_app_settings(
                conn,
            ))
        })
        .unwrap_or_default();
    let settings = settings.normalized();
    let logs = crate::utils::logger::init(
        &platform.log_dir,
        &settings.advanced.log_level,
        settings.advanced.log_retention_days,
    )?;
    let icon = load_window_icon()?;
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1320.0, 860.0])
        .with_min_inner_size([1000.0, 680.0])
        .with_title(crate::APP_NAME)
        .with_app_id("hasstal")
        .with_icon(icon);
    let creator: eframe::AppCreator<'_> = Box::new(creator(platform, settings, logs));
    // `eframe::Error` is not `Send + Sync`; convert it into a portable message.
    eframe::run_native(
        crate::APP_NAME,
        eframe::NativeOptions {
            viewport,
            centered: true,
            ..Default::default()
        },
        creator,
    )
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(())
}

#[cfg(windows)]
/// Build the application once the window and graphics context exist.
fn creator(
    platform: Arc<Platform>,
    settings: Settings,
    logs: LogHandle,
) -> impl FnOnce(
    &eframe::CreationContext<'_>,
) -> std::result::Result<
    Box<dyn eframe::App>,
    std::boxed::Box<dyn std::error::Error + Send + Sync + 'static>,
> {
    move |cc| Ok(Box::new(bootstrap(cc, platform, settings, logs)))
}

/// Whether the typed confirmation matches the required name (empty requirement = nothing typed needed).
fn typed_matches(required: Option<&str>, typed: &str) -> bool {
    required.is_none_or(|name| typed.trim().eq_ignore_ascii_case(name))
}

#[cfg(windows)]
fn bootstrap(
    cc: &eframe::CreationContext<'_>,
    platform: Arc<Platform>,
    settings: Settings,
    logs: LogHandle,
) -> DeepApp {
    theme::install_fonts(&cc.egui_ctx);
    let mut app = DeepApp::new(platform, settings, logs);
    app.apply_settings(&cc.egui_ctx);
    if app.settings.general.refresh_on_startup {
        app.refresh_apps();
    } else if let Ok(apps) = app.apps.snapshot(false) {
        app.installed = apps;
        app.installed_at = app.apps.snapshot_time().ok().flatten();
    }
    app.load_history();
    app.leftover_targets();
    app
}

#[cfg(windows)]
fn load_window_icon() -> anyhow::Result<egui::IconData> {
    let png = include_bytes!("../../assets/icons/logo-64.png");
    let image = image::load_from_memory(png)?;
    let rgba = image.to_rgba8();
    Ok(egui::IconData {
        width: rgba.width(),
        height: rgba.height(),
        rgba: rgba.into_raw(),
    })
}

impl eframe::App for DeepApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        DeepApp::logic(self, ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.frame(ui);
    }
}

/// The items a cleanup runs on. Medium-confidence items take part only when the user
/// accepted them explicitly in the review; otherwise they are left out and the rest of
/// the selection proceeds. (The cleanup service refuses a selection that still contains
/// Medium-confidence items without that acceptance, so they must be removed here rather
/// than handed over and skipped.)
pub(crate) fn cleanup_selection(items: &[ScanItem], accept_medium: bool) -> Vec<ScanItem> {
    if accept_medium {
        return items.to_vec();
    }
    items
        .iter()
        .filter(|item| item.confidence != Confidence::Medium)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(name: &str, confidence: Confidence) -> ScanItem {
        let mut item = ScanItem::new(ComponentKind::Directory, name, format!(r"C:\Apps\{name}"));
        item.confidence = confidence;
        item
    }

    #[test]
    fn unaccepted_medium_items_are_left_out_of_the_cleanup() {
        let items = vec![
            item("High", Confidence::High),
            item("Medium", Confidence::Medium),
            item("Low", Confidence::Low),
        ];
        let names = |items: &[ScanItem]| -> Vec<String> {
            items.iter().map(|item| item.name.clone()).collect()
        };
        let unaccepted = cleanup_selection(&items, false);
        let accepted = cleanup_selection(&items, true);
        assert_eq!(
            names(&unaccepted),
            ["High", "Low"],
            "without the acceptance only the non-medium items run"
        );
        assert_eq!(
            names(&accepted),
            ["High", "Medium", "Low"],
            "with the acceptance the whole selection runs"
        );
    }
}
