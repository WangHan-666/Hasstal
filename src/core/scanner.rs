//! Deep leftover scanner: finds files, folders, registry keys/values, services, tasks,
//! startup entries and shortcuts that belong to a target application.
//!
//! Every candidate is scored with the evidence-based matching engine
//! ([`crate::core::matching`]), cross-checked against *all other installed applications*
//! (ambiguity), deduplicated and classified. The scanner only produces candidates: it never
//! modifies anything. It respects a time budget, an entry limit per root, and can be cancelled
//! at any time through the shared `AtomicBool`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::core::known_locations::{self, KnownApp};
use crate::core::matching::{self, Identity, LocationKind, Match};
use crate::models::application::InstalledApp;
use crate::models::scan_result::{
    ComponentKind, Confidence, Evidence, RegistryRef, ScanItem, ScanReport, ScanStats, ScanTarget,
    Signal, TargetKind,
};
use crate::models::settings::ScannerSettings;
use crate::utils::format::now_iso;
use crate::utils::winpath;
use crate::windows::filesystem::{self, KnownPaths, SizeLimits};
use crate::windows::registry::{RegRoot, RegValue, RegView, Registry, UNINSTALL_PATH};
use crate::windows::scheduled_tasks::{TaskController, TaskInfo};
use crate::windows::services::{ServiceController, ServiceInfo};
use crate::windows::shortcuts::read_lnk;
use crate::windows::startup::{
    collect_registry_startups, collect_startup_folder_entries, StartupEntry,
};

pub const APP_PATHS_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
pub const MUI_CACHE_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MuiCache";
pub const COMPAT_STORE_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store";
pub const STARTUP_APPROVED_KEYS: [&str; 3] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
];
/// CLSID locations: `(key path, hive, view)`.
const CLSID_KEYS: [(&str, RegRoot, RegView); 3] = [
    (r"SOFTWARE\Classes\CLSID", RegRoot::Hklm, RegView::System64),
    (r"SOFTWARE\Classes\CLSID", RegRoot::Hkcu, RegView::System64),
    (
        r"SOFTWARE\Wow6432Node\Classes\CLSID",
        RegRoot::Hklm,
        RegView::System64,
    ),
];
const CLSID_SERVER_KEYS: [&str; 2] = ["InprocServer32", "LocalServer32"];

/// Suffixes Windows appends to executable paths in its cache keys.
const CACHE_SUFFIXES: [&str; 3] = [
    ".FriendlyAppName",
    ".ApplicationCompany",
    ". HardingEnabled",
];

/// Vendor keys below `Software` that are never candidates and are never descended into.
const SYSTEM_VENDORS: [&str; 7] = [
    "microsoft",
    "classes",
    "policies",
    "wow6432node",
    "registeredapplications",
    "clients",
    "ole",
];

/// Minimum score for a candidate to be reported (pure substring/publisher-word hits are dropped).
pub const MIN_SCORE: u32 = 12;

/// Maximum number of unreadable roots/keys reported.
const MAX_ERRORS: usize = 50;

/// Maximum files measured inside one candidate directory.
const MAX_MEASURED_FILES: u64 = 20_000;

/// Scan phases in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPhase {
    Preparing,
    Filesystem,
    Shortcuts,
    Registry,
    Services,
    ScheduledTasks,
    Startup,
    Finalizing,
}

impl ScanPhase {
    pub const fn label(self) -> &'static str {
        match self {
            ScanPhase::Preparing => "Preparing",
            ScanPhase::Filesystem => "Searching files and folders",
            ScanPhase::Shortcuts => "Examining shortcuts",
            ScanPhase::Registry => "Searching the registry",
            ScanPhase::Services => "Examining services",
            ScanPhase::ScheduledTasks => "Examining scheduled tasks",
            ScanPhase::Startup => "Examining startup entries",
            ScanPhase::Finalizing => "Measuring and classifying",
        }
    }
}

/// Progress events emitted during a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEvent {
    Phase(ScanPhase),
    Progress { examined: usize, found: usize },
    Finished,
}

/// The scanner. Holds the platform providers so it can be reused for many scans.
pub struct Scanner {
    pub registry: Arc<dyn Registry>,
    pub services: Arc<dyn ServiceController>,
    pub tasks: Arc<dyn TaskController>,
    pub known: KnownPaths,
    pub settings: ScannerSettings,
}

/// Internal scan state shared by all phases.
struct Ctx<'a> {
    identity: &'a Identity,
    apps: &'a [&'static KnownApp],
    others: Vec<(String, Identity)>,
    settings: &'a ScannerSettings,
    known: &'a KnownPaths,
    cancel: &'a AtomicBool,
    deadline: Option<Instant>,
    /// Display form of the recorded installation directory (original casing).
    install_display: Option<String>,
    items: Vec<ScanItem>,
    keys: Vec<String>,
    errors: Vec<String>,
    stats: ScanStats,
    examined_in_root: usize,
    exceeded: bool,
}

impl Ctx<'_> {
    /// Count one examined entry; returns `false` when the scan must stop (cancelled or
    /// budget exhausted). A root stops at `max_entries_per_root`; the scan continues with
    /// the next root.
    fn tick(&mut self, on_event: &mut dyn FnMut(ScanEvent)) -> bool {
        if self.cancel.load(Ordering::Relaxed) {
            return false;
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.exceeded = true;
            return false;
        }
        self.stats.entries_examined += 1;
        self.examined_in_root += 1;
        if self.examined_in_root > self.settings.max_entries_per_root {
            self.exceeded = true;
            return false;
        }
        if self.stats.entries_examined.is_multiple_of(500) {
            on_event(ScanEvent::Progress {
                examined: self.stats.entries_examined,
                found: self.items.len(),
            });
        }
        true
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn root_error(&mut self, location: &str, error: impl std::fmt::Display) {
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(format!("{location}: {error}"));
        }
    }

    fn push(&mut self, item: ScanItem, key: String) {
        self.items.push(item);
        self.keys.push(key);
    }

    /// Whether a candidate with this key was already recorded.
    fn has_key(&self, key: &str) -> bool {
        self.keys.iter().any(|k| k == key)
    }

    /// Replace an existing candidate when the new one is stronger.
    fn push_or_upgrade(&mut self, item: ScanItem, key: String) {
        if let Some(index) = self.keys.iter().position(|k| *k == key) {
            if self.items[index].confidence < item.confidence {
                self.items[index] = item;
            }
            return;
        }
        self.push(item, key);
    }
}

impl Scanner {
    pub fn new(
        registry: Arc<dyn Registry>,
        services: Arc<dyn ServiceController>,
        tasks: Arc<dyn TaskController>,
        known: KnownPaths,
        settings: ScannerSettings,
    ) -> Self {
        Scanner {
            registry,
            services,
            tasks,
            known,
            settings: settings.sanitized(),
        }
    }

    /// Run a scan for `target`. `others` are all other installed applications on the machine
    /// (used to detect ambiguous ownership). The callback receives progress events.
    pub fn scan(
        &self,
        target: &ScanTarget,
        others: &[InstalledApp],
        cancel: &AtomicBool,
        on_event: &mut dyn FnMut(ScanEvent),
    ) -> ScanReport {
        let started = Instant::now();
        let started_at = now_iso();
        on_event(ScanEvent::Phase(ScanPhase::Preparing));
        let (identity, apps) = identity_for_target(target);
        let other_identities: Vec<(String, Identity)> = others
            .iter()
            .filter(|app| !matches!(&target.kind, TargetKind::App(target_app) if target_app.id == app.id))
            .map(|app| (app.name.clone(), Identity::from_app(app)))
            .collect();
        let deadline = Some(Instant::now() + Duration::from_secs(self.settings.time_budget_secs));
        let mut ctx = Ctx {
            identity: &identity,
            apps: &apps,
            others: other_identities,
            settings: &self.settings,
            known: &self.known,
            cancel,
            deadline,
            install_display: target.install_location(),
            items: Vec::new(),
            keys: Vec::new(),
            errors: Vec::new(),
            stats: ScanStats::default(),
            examined_in_root: 0,
            exceeded: false,
        };
        let phase = |ctx: &mut Ctx<'_>, on_event: &mut dyn FnMut(ScanEvent), phase: ScanPhase| {
            !ctx.exceeded && !ctx.cancelled() && {
                on_event(ScanEvent::Phase(phase));
                true
            }
        };
        let s = &self.settings;
        if s.scan_filesystem && phase(&mut ctx, on_event, ScanPhase::Filesystem) {
            self.scan_filesystem(&mut ctx, on_event);
            self.scan_known_locations(&mut ctx);
        }
        if s.scan_shortcuts && phase(&mut ctx, on_event, ScanPhase::Shortcuts) {
            self.scan_shortcuts(&mut ctx, on_event);
        }
        if s.scan_registry && phase(&mut ctx, on_event, ScanPhase::Registry) {
            self.scan_registry(&mut ctx, target, on_event);
        }
        if s.scan_services && phase(&mut ctx, on_event, ScanPhase::Services) {
            self.scan_services(&mut ctx, on_event);
        }
        if s.scan_scheduled_tasks && phase(&mut ctx, on_event, ScanPhase::ScheduledTasks) {
            self.scan_tasks(&mut ctx, on_event);
        }
        if s.scan_startup && phase(&mut ctx, on_event, ScanPhase::Startup) {
            self.scan_startup(&mut ctx, on_event);
        }
        on_event(ScanEvent::Phase(ScanPhase::Finalizing));
        let cancelled = ctx.cancelled();
        ctx.stats.time_budget_exceeded = ctx.exceeded;
        self.mark_ambiguity(&mut ctx);
        let items = self.finalize(&mut ctx);
        ctx.stats.candidates = items.len();
        ctx.stats.high = items
            .iter()
            .filter(|i| i.confidence == Confidence::High)
            .count();
        ctx.stats.medium = items
            .iter()
            .filter(|i| i.confidence == Confidence::Medium)
            .count();
        ctx.stats.low = items
            .iter()
            .filter(|i| i.confidence == Confidence::Low)
            .count();
        ctx.stats.matched_bytes = items.iter().filter_map(|i| i.size).sum();
        on_event(ScanEvent::Finished);
        ScanReport {
            id: uuid::Uuid::new_v4().to_string(),
            target: target.clone(),
            started_at,
            finished_at: now_iso(),
            duration_ms: started.elapsed().as_millis() as u64,
            cancelled,
            items,
            stats: ctx.stats,
            errors: ctx.errors,
        }
    }

    // ---------------------------------------------------------------- filesystem

    /// `(root, number of candidate levels below the root, location kind)`.
    fn roots(&self) -> Vec<(PathBuf, usize, LocationKind)> {
        let levels = |wanted: usize| wanted.min(usize::from(self.settings.max_depth)).max(1);
        let k = &self.known;
        let mut roots = Vec::new();
        for (path, wanted, kind) in [
            (&k.program_files, 1, LocationKind::ProgramFiles),
            (&k.program_files_x86, 1, LocationKind::ProgramFiles),
            (&k.program_data, 2, LocationKind::ApplicationData),
            (&k.app_data_roaming, 1, LocationKind::ApplicationData),
            (&k.app_data_local, 2, LocationKind::ApplicationData),
            (&k.app_data_local_low, 1, LocationKind::ApplicationData),
        ] {
            if let Some(path) = path {
                roots.push((path.clone(), levels(wanted), kind));
            }
        }
        if self.settings.scan_user_profile {
            if let Some(profile) = &k.user_profile {
                roots.push((profile.clone(), 1, LocationKind::UserProfile));
            }
        }
        if self.settings.scan_temp {
            if let Some(temp) = &k.temp_dir {
                roots.push((temp.clone(), 1, LocationKind::Temp));
            }
        }
        roots
    }

    fn scan_filesystem(&self, ctx: &mut Ctx<'_>, on_event: &mut dyn FnMut(ScanEvent)) {
        let roots = self.roots();
        let temp_key = self
            .known
            .temp_dir
            .as_ref()
            .map(|t| winpath::key(&t.to_string_lossy()));
        for (root, levels, kind) in &roots {
            ctx.stats.roots_scanned += 1;
            ctx.examined_in_root = 0;
            self.walk(root, *levels, 1, *kind, temp_key.as_deref(), ctx, on_event);
            if ctx.cancelled() {
                return;
            }
        }
        // The recorded installation directory may lie outside the standard roots.
        let Some(install) = &ctx.identity.install_location_key else {
            return;
        };
        if ctx.has_key(install.as_str()) {
            return;
        }
        let display = ctx
            .install_display
            .clone()
            .unwrap_or_else(|| install.clone());
        let native = native_path(&display);
        if !native.symlink_metadata().is_ok() || inside_roots(&native, &roots) {
            return;
        }
        let m = matching::score_path(ctx.identity, &display, LocationKind::Other, 0);
        if keep(&m) {
            self.push_directory(ctx, &native, &display, m, LocationKind::Other);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        dir: &Path,
        levels: usize,
        relative_depth: usize,
        kind: LocationKind,
        temp_key: Option<&str>,
        ctx: &mut Ctx<'_>,
        on_event: &mut dyn FnMut(ScanEvent),
    ) {
        let read = match std::fs::read_dir(dir) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            // Windows locks some system folders even for administrators:
            // skip them quietly instead of reporting a scan error.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                tracing::debug!("skipped protected folder: {error}");
                return;
            }
            Err(error) => {
                ctx.root_error(&dir.to_string_lossy(), error);
                return;
            }
        };
        let mut entries: Vec<_> = read.flatten().collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            if !ctx.tick(on_event) {
                return;
            }
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if filesystem::is_link(&metadata) {
                ctx.stats.skipped_links += 1;
                continue;
            }
            let is_dir = metadata.is_dir();
            let display = path.to_string_lossy().to_string();
            let kind =
                if temp_key.is_some_and(|temp| winpath::is_within(&winpath::key(&display), temp)) {
                    LocationKind::Temp
                } else {
                    kind
                };
            let m = matching::score_path(ctx.identity, &display, kind, relative_depth);
            if keep(&m) {
                if is_dir {
                    // Folders matched by name alone are still examined: the product folder
                    // inside them (e.g. `Publisher\Product`) may carry structural evidence.
                    let structural = m.evidence.iter().any(|e| {
                        matches!(
                            e.signal,
                            Signal::InstallLocation
                                | Signal::InsideInstallLocation
                                | Signal::KnownLocation
                                | Signal::ProductCode
                        )
                    });
                    self.push_directory(ctx, &path, &display, m, kind);
                    if structural {
                        continue;
                    }
                } else {
                    let mut item = self.fs_item(ComponentKind::File, &path, &display, m);
                    item.size = Some(metadata.len());
                    ctx.push_or_upgrade(item, winpath::key(&display));
                    continue;
                }
            }
            if is_dir && levels > 1 {
                self.walk(
                    &path,
                    levels - 1,
                    relative_depth + 1,
                    kind,
                    temp_key,
                    ctx,
                    on_event,
                );
                if ctx.cancelled() || ctx.exceeded {
                    return;
                }
            }
        }
    }

    fn push_directory(
        &self,
        ctx: &mut Ctx<'_>,
        path: &Path,
        display: &str,
        m: Match,
        kind: LocationKind,
    ) {
        let mut item = self.fs_item(ComponentKind::Directory, path, display, m);
        if let Some(children) = child_names(path) {
            if let Some(evidence) = matching::corroborate(ctx.identity, &children) {
                item = with_evidence(item, evidence, ctx.identity);
            }
        }
        if kind == LocationKind::Temp && item.confidence > Confidence::Medium {
            item.confidence = Confidence::Medium;
        }
        ctx.push(item, winpath::key(display));
    }

    fn fs_item(&self, kind: ComponentKind, path: &Path, display: &str, m: Match) -> ScanItem {
        let mut item = ScanItem::new(kind, winpath::file_name(display), display);
        item.native_path = Some(path.to_path_buf());
        apply_match(&mut item, &m);
        if kind == ComponentKind::File {
            if let Ok(metadata) = std::fs::symlink_metadata(path) {
                item.details.last_write = modified_unix(&metadata);
            }
        }
        item
    }

    /// Documented locations of well-known products (`%APPDATA%\Code`, ...).
    fn scan_known_locations(&self, ctx: &mut Ctx<'_>) {
        for app in ctx.apps {
            for location in app.locations {
                let Some(base) = location.root.base(ctx.known) else {
                    continue;
                };
                let native = Path::new(&base).join(location.path);
                let Ok(metadata) = native.symlink_metadata() else {
                    continue;
                };
                if !metadata.is_dir() || filesystem::is_link(&metadata) {
                    continue;
                }
                let full = native.to_string_lossy().to_string();
                let detail = format!(
                    "Documented {} location of {}",
                    if location.user_data {
                        "user data"
                    } else {
                        "application"
                    },
                    app.name
                );
                let m = matching::apply_corroboration(
                    Match::default(),
                    Evidence {
                        signal: Signal::KnownLocation,
                        detail,
                    },
                    ctx.identity,
                );
                let mut item = self.fs_item(ComponentKind::Directory, &native, &full, m);
                item.may_contain_user_data = location.user_data;
                ctx.push_or_upgrade(item, winpath::key(&full));
            }
        }
    }

    fn scan_shortcuts(&self, ctx: &mut Ctx<'_>, on_event: &mut dyn FnMut(ScanEvent)) {
        for (root, depth) in self.known.shortcut_roots() {
            ctx.examined_in_root = 0;
            let mut stack = vec![(root.clone(), 0usize)];
            while let Some((dir, level)) = stack.pop() {
                let read = match std::fs::read_dir(&dir) {
                    Ok(read) => read,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    // Windows locks some system folders even for administrators:
                    // skip them quietly instead of reporting a scan error.
                    Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                        tracing::debug!("skipped protected folder: {error}");
                        continue;
                    }
                    Err(error) => {
                        ctx.root_error(&dir.to_string_lossy(), error);
                        continue;
                    }
                };
                for entry in read.flatten() {
                    if !ctx.tick(on_event) {
                        return;
                    }
                    let path = entry.path();
                    let Ok(metadata) = entry.metadata() else {
                        continue;
                    };
                    if filesystem::is_link(&metadata) {
                        ctx.stats.skipped_links += 1;
                        continue;
                    }
                    if metadata.is_dir() {
                        if level < depth {
                            stack.push((path, level + 1));
                        }
                        continue;
                    }
                    let Some(name) = path.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let Ok(shortcut) = read_lnk(&path) else {
                        continue;
                    };
                    let m = matching::score_shortcut(
                        ctx.identity,
                        name.replace('&', "").as_str(),
                        shortcut.target.as_deref(),
                        shortcut.arguments.as_deref(),
                        shortcut.icon_location.as_deref(),
                    );
                    if !keep(&m) {
                        continue;
                    }
                    let display = path.to_string_lossy().to_string();
                    let mut item = self.fs_item(ComponentKind::File, &path, &display, m);
                    item.name = format!("{name}.lnk");
                    item.size = Some(metadata.len());
                    ctx.push_or_upgrade(item, winpath::key(&display));
                }
            }
        }
    }

    // ---------------------------------------------------------------- registry

    fn scan_registry(
        &self,
        ctx: &mut Ctx<'_>,
        target: &ScanTarget,
        on_event: &mut dyn FnMut(ScanEvent),
    ) {
        ctx.examined_in_root = 0;
        'roots: for root in [RegRoot::Hkcu, RegRoot::Hklm] {
            for view in [RegView::System64, RegView::System32] {
                let vendor_key = match self.registry.open_key_optional(root, "SOFTWARE", view) {
                    Ok(Some(key)) => key,
                    Ok(None) => continue,
                    Err(error) => {
                        ctx.root_error(&root.full_path("SOFTWARE"), error);
                        continue;
                    }
                };
                for vendor in vendor_key.subkeys().unwrap_or_default() {
                    if !ctx.tick(on_event) {
                        break 'roots;
                    }
                    let vendor_lower = vendor.to_lowercase();
                    if SYSTEM_VENDORS.contains(&vendor_lower.as_str()) {
                        continue;
                    }
                    let vendor_path = format!(r"SOFTWARE\{vendor}");
                    let m = matching::score_registry_key(ctx.identity, &vendor_path);
                    if !m.is_match() {
                        continue;
                    }
                    let publisher_only = m.evidence.iter().all(|e| {
                        matches!(e.signal, Signal::PublisherExact | Signal::PublisherWord)
                    });
                    if keep(&m) && !is_own_entry(target, root, view, &vendor_path) {
                        self.push_registry_key(ctx, root, view, &vendor_path, m);
                    }
                    // Second level: `Vendor\Product` keys are only kept with name evidence
                    // (or when the vendor key itself only matched by publisher).
                    if ctx.settings.max_depth < 2 && !publisher_only {
                        continue;
                    }
                    if let Ok(Some(product_key)) =
                        self.registry.open_key_optional(root, &vendor_path, view)
                    {
                        for product in product_key.subkeys().unwrap_or_default() {
                            if !ctx.tick(on_event) {
                                break 'roots;
                            }
                            let product_path = format!(r"SOFTWARE\{vendor}\{product}");
                            let m = matching::score_registry_key(ctx.identity, &product_path);
                            let named = m.evidence.iter().any(|e| {
                                matches!(
                                    e.signal,
                                    Signal::NameExact
                                        | Signal::NameWords
                                        | Signal::NameWord
                                        | Signal::ExecutableName
                                        | Signal::RegistryStructure
                                        | Signal::KnownLocation
                                        | Signal::InsideInstallLocation
                                        | Signal::ProductCode
                                )
                            });
                            if keep(&m)
                                && (named || publisher_only)
                                && !is_own_entry(target, root, view, &product_path)
                            {
                                self.push_registry_key(ctx, root, view, &product_path, m);
                            }
                        }
                    }
                    if ctx.cancelled() {
                        return;
                    }
                }
            }
        }
        self.scan_uninstall_entries(ctx, target, on_event);
        self.scan_app_paths(ctx, on_event);
        self.scan_cache_values(ctx, on_event);
        self.scan_com_classes(ctx, on_event);
    }

    fn push_registry_key(
        &self,
        ctx: &mut Ctx<'_>,
        root: RegRoot,
        view: RegView,
        path: &str,
        m: Match,
    ) {
        let display = registry_display(root, view, path);
        let Ok(Some(key)) = self.registry.open_key_optional(root, path, view) else {
            return;
        };
        let mut item = ScanItem::new(
            ComponentKind::RegistryKey,
            winpath::file_name(&path.replace('\\', "/")),
            &display,
        );
        apply_match(&mut item, &m);
        item.registry = Some(RegistryRef::new(root, view, path));
        if let Ok(info) = key.info() {
            item.details.subkey_count = info.subkey_count;
            item.details.last_write = info.last_write;
        }
        if let Ok(values) = key.values() {
            let text: Vec<(String, String)> = values
                .iter()
                .filter_map(|v| {
                    v.data
                        .as_str()
                        .map(|s| (v.name.clone(), crate::utils::expand_env(s).0))
                })
                .collect();
            item.details.registry_values = values.into_iter().take(40).collect();
            if let Some(evidence) = registry_corroboration(ctx.identity, &text) {
                item = with_evidence(item, evidence, ctx.identity);
            }
        }
        ctx.push_or_upgrade(item, winpath::key(&display));
    }

    fn scan_uninstall_entries(
        &self,
        ctx: &mut Ctx<'_>,
        target: &ScanTarget,
        on_event: &mut dyn FnMut(ScanEvent),
    ) {
        for root in [RegRoot::Hklm, RegRoot::Hkcu] {
            for view in [RegView::System64, RegView::System32] {
                let Some(key) = self
                    .registry
                    .open_key_optional(root, UNINSTALL_PATH, view)
                    .ok()
                    .flatten()
                else {
                    continue;
                };
                for leaf in key.subkeys().unwrap_or_default() {
                    if !ctx.tick(on_event) {
                        return;
                    }
                    let path = format!(r"{UNINSTALL_PATH}\{leaf}");
                    if is_own_entry(target, root, view, &path) {
                        continue;
                    }
                    let Some(entry) = self
                        .registry
                        .open_key_optional(root, &path, view)
                        .ok()
                        .flatten()
                    else {
                        continue;
                    };
                    let Ok(values) = entry.values() else { continue };
                    let text = |name: &str| {
                        values
                            .iter()
                            .find(|v| v.name.eq_ignore_ascii_case(name))
                            .and_then(|v| v.data.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                    };
                    let display_name = text("DisplayName").unwrap_or_else(|| leaf.clone());
                    let m = matching::score_registry_value(
                        ctx.identity,
                        &display_name,
                        text("UninstallString")
                            .or_else(|| text("QuietUninstallString"))
                            .or_else(|| text("InstallLocation"))
                            .as_deref(),
                    );
                    if keep(&m) {
                        self.push_registry_key(ctx, root, view, &path, m);
                    }
                }
            }
        }
    }

    fn scan_app_paths(&self, ctx: &mut Ctx<'_>, on_event: &mut dyn FnMut(ScanEvent)) {
        for root in [RegRoot::Hklm, RegRoot::Hkcu] {
            for view in [RegView::System64, RegView::System32] {
                let Some(key) = self
                    .registry
                    .open_key_optional(root, APP_PATHS_KEY, view)
                    .ok()
                    .flatten()
                else {
                    continue;
                };
                for leaf in key.subkeys().unwrap_or_default() {
                    if !ctx.tick(on_event) {
                        return;
                    }
                    let path = format!(r"{APP_PATHS_KEY}\{leaf}");
                    let Ok(Some(entry)) = self.registry.open_key_optional(root, &path, view) else {
                        continue;
                    };
                    let mut m = matching::score_registry_key(ctx.identity, &path);
                    if let Ok(Some(data)) = entry.value("") {
                        let text = data.as_str().map(|t| t.to_string());
                        let (program, _) = text
                            .as_deref()
                            .map(crate::core::uninstall::split_command_line)
                            .unwrap_or_default();
                        if let Some(program) = program {
                            let (signal, detail) =
                                matching::executable_signal(ctx.identity, &program);
                            if signal != Signal::NameSubstring {
                                m = matching::apply_corroboration(
                                    m,
                                    Evidence { signal, detail },
                                    ctx.identity,
                                );
                            }
                        }
                    }
                    if keep(&m) {
                        self.push_registry_key(ctx, root, view, &path, m);
                    }
                }
            }
        }
    }

    fn scan_cache_values(&self, ctx: &mut Ctx<'_>, on_event: &mut dyn FnMut(ScanEvent)) {
        for root in [RegRoot::Hkcu, RegRoot::Hklm] {
            for key_path in [MUI_CACHE_KEY, COMPAT_STORE_KEY] {
                let Some(key) = self
                    .registry
                    .open_key_optional(root, key_path, RegView::System64)
                    .ok()
                    .flatten()
                else {
                    continue;
                };
                let Ok(values) = key.values() else { continue };
                for value in values {
                    if !ctx.tick(on_event) {
                        return;
                    }
                    let base = CACHE_SUFFIXES
                        .iter()
                        .fold(value.name.as_str(), |name, suffix| {
                            name.strip_suffix(suffix).unwrap_or(name)
                        });
                    let m = cache_value_match(ctx.identity, base, value.data.as_str());
                    if keep(&m) {
                        self.push_registry_value(ctx, root, RegView::System64, key_path, &value, m);
                    }
                }
            }
            for key_path in STARTUP_APPROVED_KEYS {
                let Some(key) = self
                    .registry
                    .open_key_optional(root, key_path, RegView::System64)
                    .ok()
                    .flatten()
                else {
                    continue;
                };
                let Ok(values) = key.values() else { continue };
                for value in values {
                    if !ctx.tick(on_event) {
                        return;
                    }
                    let m = matching::score_registry_value(ctx.identity, &value.name, None);
                    if m.score >= 20 {
                        self.push_registry_value(ctx, root, RegView::System64, key_path, &value, m);
                    }
                }
            }
        }
    }

    fn push_registry_value(
        &self,
        ctx: &mut Ctx<'_>,
        root: RegRoot,
        view: RegView,
        key_path: &str,
        value: &RegValue,
        m: Match,
    ) {
        let display = format!("{}\\{}", root.full_path(key_path), value.name);
        let mut item = ScanItem::new(ComponentKind::RegistryValue, value.name.clone(), &display);
        apply_match(&mut item, &m);
        let mut reference = RegistryRef::new(root, view, key_path);
        reference.value_name = Some(value.name.clone());
        item.registry = Some(reference);
        item.details.registry_values = vec![value.clone()];
        ctx.push_or_upgrade(item, winpath::key(&display));
    }

    /// COM classes whose server executable lies in the installation directory or is one of
    /// the application's executables. Only such proven registrations are ever candidates.
    fn scan_com_classes(&self, ctx: &mut Ctx<'_>, on_event: &mut dyn FnMut(ScanEvent)) {
        if ctx.identity.exe_names.is_empty() && ctx.identity.install_location_key.is_none() {
            return;
        }
        for (path, hive, view) in CLSID_KEYS {
            let Some(key) = self
                .registry
                .open_key_optional(hive, path, view)
                .ok()
                .flatten()
            else {
                continue;
            };
            for class in key.subkeys().unwrap_or_default() {
                if !ctx.tick(on_event) {
                    return;
                }
                if !crate::utils::validator::is_valid_product_code(&class) {
                    continue;
                }
                let class_path = format!(r"{path}\{class}");
                let mut evidence: Option<Evidence> = None;
                for server in CLSID_SERVER_KEYS {
                    let Ok(Some(server_key)) = self.registry.open_key_optional(
                        hive,
                        &format!(r"{class_path}\{server}"),
                        view,
                    ) else {
                        continue;
                    };
                    let Ok(Some(data)) = server_key.value("") else {
                        continue;
                    };
                    let Some(text) = data.as_str() else { continue };
                    let (expanded, _) = crate::utils::expand_env(text);
                    let (program, _) = crate::core::uninstall::split_command_line(&expanded);
                    if let Some(program) = program {
                        let (signal, detail) = matching::executable_signal(ctx.identity, &program);
                        if matches!(signal, Signal::ExecutableReference | Signal::ExecutableName) {
                            evidence = Some(Evidence { signal, detail });
                            break;
                        }
                    }
                }
                if let Some(evidence) = evidence {
                    let m = matching::apply_corroboration(Match::default(), evidence, ctx.identity);
                    self.push_registry_key(ctx, hive, view, &class_path, m);
                }
                if ctx.cancelled() {
                    return;
                }
            }
        }
    }

    // ---------------------------------------------------------------- components

    fn scan_services(&self, ctx: &mut Ctx<'_>, on_event: &mut dyn FnMut(ScanEvent)) {
        match self.services.list() {
            Ok(services) => {
                ctx.examined_in_root = 0;
                for service in services {
                    if !ctx.tick(on_event) {
                        return;
                    }
                    let m = matching::score_component(
                        ctx.identity,
                        service.binary_path.as_deref(),
                        Some(&service.display_name),
                    );
                    if keep(&m) {
                        self.push_component(
                            ctx,
                            ComponentKind::Service,
                            m,
                            Some(service),
                            None,
                            None,
                        );
                    }
                }
            }
            Err(error) => ctx.root_error("services", error),
        }
    }

    fn scan_tasks(&self, ctx: &mut Ctx<'_>, on_event: &mut dyn FnMut(ScanEvent)) {
        match self.tasks.list() {
            Ok(tasks) => {
                ctx.examined_in_root = 0;
                for task in tasks {
                    if !ctx.tick(on_event) {
                        return;
                    }
                    let m = matching::score_component(
                        ctx.identity,
                        task.executable.as_deref(),
                        Some(&task.name),
                    );
                    if keep(&m) && !task.path.starts_with(r"\Microsoft\Windows\") {
                        self.push_component(
                            ctx,
                            ComponentKind::ScheduledTask,
                            m,
                            None,
                            Some(task),
                            None,
                        );
                    }
                }
            }
            Err(error) => ctx.root_error("scheduled tasks", error),
        }
    }

    fn scan_startup(&self, ctx: &mut Ctx<'_>, on_event: &mut dyn FnMut(ScanEvent)) {
        let mut entries = collect_registry_startups(self.registry.as_ref());
        entries.extend(collect_startup_folder_entries(ctx.known));
        ctx.examined_in_root = 0;
        for entry in entries {
            if !ctx.tick(on_event) {
                return;
            }
            let m = matching::score_component(
                ctx.identity,
                entry.exe_path.as_deref(),
                Some(&entry.name),
            );
            if keep(&m) {
                self.push_component(ctx, ComponentKind::StartupEntry, m, None, None, Some(entry));
            }
        }
    }

    fn push_component(
        &self,
        ctx: &mut Ctx<'_>,
        kind: ComponentKind,
        m: Match,
        service: Option<ServiceInfo>,
        task: Option<TaskInfo>,
        startup: Option<StartupEntry>,
    ) {
        let display = if let Some(service) = &service {
            format!("Service \\{} ({})", service.name, service.display_name)
        } else if let Some(task) = &task {
            format!("Task {}", task.path)
        } else if let Some(startup) = &startup {
            startup.location.clone()
        } else {
            String::new()
        };
        let name = service
            .as_ref()
            .map(|s| s.display_name.clone())
            .or_else(|| task.as_ref().map(|t| t.name.clone()))
            .or_else(|| startup.as_ref().map(|e| e.name.clone()))
            .unwrap_or_default();
        let mut item = ScanItem::new(kind, name, &display);
        apply_match(&mut item, &m);
        match (service, task, startup) {
            (Some(service), _, _) => {
                item.location = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", service.name);
                item.details.service = Some(service);
            }
            (_, Some(task), _) => item.details.task = Some(task),
            (_, _, Some(startup)) => {
                item.registry = startup.registry.clone();
                item.details.startup_command = startup.command.clone();
                if let Some(path) = &startup.file_path {
                    item.native_path = Some(path.clone());
                    item.location = path.to_string_lossy().to_string();
                } else {
                    item.location = format!("{}\\{}", startup.location, startup.name);
                }
            }
            _ => {}
        }
        let key = winpath::key(&item.location);
        ctx.push_or_upgrade(item, key);
    }

    // ---------------------------------------------------------------- finalization

    /// Mark items that another installed application matches as well.
    fn mark_ambiguity(&self, ctx: &mut Ctx<'_>) {
        if ctx.others.is_empty() {
            return;
        }
        for index in 0..ctx.items.len() {
            if ctx.items[index].confidence == Confidence::Low {
                continue;
            }
            let item = &ctx.items[index];
            let startup_exe = item
                .details
                .startup_command
                .as_deref()
                .and_then(|command| crate::core::uninstall::split_command_line(command).0);
            let mut owner: Option<(String, u32)> = None;
            for (other_name, other) in &ctx.others {
                let other_match = match item.kind {
                    ComponentKind::Directory | ComponentKind::File => {
                        matching::score_path(other, &item.location, LocationKind::Other, 1)
                    }
                    ComponentKind::RegistryKey => item
                        .registry
                        .as_ref()
                        .map(|r| matching::score_registry_key(other, &r.key_path))
                        .unwrap_or_default(),
                    ComponentKind::RegistryValue => item
                        .registry
                        .as_ref()
                        .map(|r| {
                            matching::score_registry_value(
                                other,
                                r.value_name.as_deref().unwrap_or_default(),
                                item.details
                                    .registry_values
                                    .first()
                                    .and_then(|v| v.data.as_str()),
                            )
                        })
                        .unwrap_or_default(),
                    ComponentKind::Service => item
                        .details
                        .service
                        .as_ref()
                        .map(|s| {
                            matching::score_component(
                                other,
                                s.binary_path.as_deref(),
                                Some(&s.display_name),
                            )
                        })
                        .unwrap_or_default(),
                    ComponentKind::ScheduledTask => item
                        .details
                        .task
                        .as_ref()
                        .map(|t| {
                            matching::score_component(other, t.executable.as_deref(), Some(&t.name))
                        })
                        .unwrap_or_default(),
                    ComponentKind::StartupEntry => {
                        matching::score_component(other, startup_exe.as_deref(), Some(&item.name))
                    }
                };
                if other_match.confidence >= Confidence::Medium
                    && owner
                        .as_ref()
                        .is_none_or(|(_, score)| other_match.score > *score)
                {
                    owner = Some((other_name.clone(), other_match.score));
                }
            }
            if let Some((name, _)) = owner {
                ctx.items[index].ambiguous = true;
                ctx.items[index].owner_hint = Some(name);
            }
        }
    }

    fn finalize(&self, ctx: &mut Ctx<'_>) -> Vec<ScanItem> {
        let deadline = ctx.deadline;
        let items = std::mem::take(&mut ctx.items);
        let keys = std::mem::take(&mut ctx.keys);
        // Remove nested candidates: a directory (or key) kept with at least the same
        // confidence as a nested item subsumes it.
        let mut keep_flags = vec![true; items.len()];
        for (i, key) in keys.iter().enumerate() {
            for (j, other) in keys.iter().enumerate() {
                if i == j
                    || !matches!(
                        items[j].kind,
                        ComponentKind::Directory | ComponentKind::RegistryKey
                    )
                    || *key == *other
                    || !winpath::is_within(key, other)
                {
                    continue;
                }
                // `items[i]` lies inside `items[j]`: keep the stronger one, or the outer one
                // when both are equally confident.
                if items[j].confidence >= items[i].confidence {
                    keep_flags[i] = false;
                } else {
                    keep_flags[j] = false;
                }
            }
        }
        let mut out: Vec<ScanItem> = items
            .into_iter()
            .zip(keep_flags)
            .filter_map(|(item, keep)| keep.then_some(item))
            .collect();
        for item in &mut out {
            let Some(native) = &item.native_path else {
                continue;
            };
            if item.kind == ComponentKind::Directory && item.confidence != Confidence::Low {
                let limits = SizeLimits {
                    max_files: MAX_MEASURED_FILES,
                    deadline,
                };
                let (bytes, complete) = filesystem::measure(native, &limits);
                item.size = Some(bytes);
                if complete && deadline.is_none_or(|d| Instant::now() < d) {
                    let (files, dirs) = filesystem::count_entries(native);
                    item.details.file_count = Some(files);
                    item.details.dir_count = Some(dirs);
                }
            } else if item.size.is_none() {
                if let Ok(metadata) = std::fs::symlink_metadata(native) {
                    item.size = Some(metadata.len());
                }
            }
        }
        out.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then_with(|| b.size.unwrap_or(0).cmp(&a.size.unwrap_or(0)))
                .then_with(|| a.location.to_lowercase().cmp(&b.location.to_lowercase()))
        });
        out
    }
}

/// Whether a scored match is strong enough to be reported.
pub fn keep(m: &Match) -> bool {
    m.score >= MIN_SCORE
}

/// Score a cache value whose *name* is an executable path (`MuiCache`, compatibility store).
fn cache_value_match(identity: &Identity, name: &str, data: Option<&str>) -> Match {
    let mut best = matching::score_registry_value(identity, name, data);
    if let Some(program) = crate::core::uninstall::split_command_line(name).0 {
        let (signal, detail) = matching::executable_signal(identity, &program);
        if signal != Signal::NameSubstring {
            let m = matching::apply_corroboration(
                Match::default(),
                Evidence { signal, detail },
                identity,
            );
            if m.score > best.score {
                best = m;
            }
        }
        let stem = winpath::file_name(&program);
        let stem = stem
            .rsplit_once('.')
            .map(|(s, _)| s)
            .unwrap_or(stem)
            .to_string();
        let m = matching::score_registry_value(identity, &stem, None);
        if m.score > best.score {
            best = m;
        }
    }
    best
}

/// Build the identity for a scan target, enriched with the knowledge base.
pub fn identity_for_target(target: &ScanTarget) -> (Identity, Vec<&'static KnownApp>) {
    let mut identity = match &target.kind {
        TargetKind::App(app) => Identity::from_app(app),
        TargetKind::AdHoc {
            name,
            publisher,
            install_location,
            keywords,
        } => Identity::adhoc(
            name,
            publisher.as_deref(),
            install_location.as_deref(),
            keywords.clone(),
        ),
    };
    // The knowledge base contributes executable names and documented locations only; its
    // aliases are not used as keywords (a name word alone never establishes ownership).
    let apps = known_locations::find_apps(&identity);
    for app in &apps {
        for exe in app.exe_names {
            let lower = exe.to_lowercase();
            if !identity.exe_names.contains(&lower) {
                identity.exe_names.push(lower);
            }
        }
    }
    (identity, apps)
}

fn apply_match(item: &mut ScanItem, m: &Match) {
    item.evidence = m.evidence.clone();
    item.score = m.score;
    item.confidence = m.confidence;
    item.reasons = m.evidence.iter().map(|e| e.detail.clone()).collect();
}

/// Re-classify an item with an additional piece of evidence.
fn with_evidence(mut item: ScanItem, evidence: Evidence, identity: &Identity) -> ScanItem {
    let improved = matching::apply_corroboration(
        Match {
            evidence: item.evidence.clone(),
            score: item.score,
            confidence: item.confidence,
        },
        evidence,
        identity,
    );
    apply_match(&mut item, &improved);
    item
}

fn child_names(dir: &Path) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).ok()?.flatten().take(300) {
        names.push(entry.file_name().to_string_lossy().to_string());
    }
    Some(names)
}

/// Native path for a display path (`\\` separators on Windows, `/` elsewhere).
pub fn native_path(display: &str) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(display.replace('/', "\\"))
    } else {
        PathBuf::from(display.replace('\\', "/"))
    }
}

fn inside_roots(path: &Path, roots: &[(PathBuf, usize, LocationKind)]) -> bool {
    let key = winpath::key(&path.to_string_lossy());
    roots
        .iter()
        .any(|(root, _, _)| winpath::is_within(&key, &winpath::key(&root.to_string_lossy())))
}

fn modified_unix(metadata: &std::fs::Metadata) -> Option<u64> {
    let modified = metadata.modified().ok()?;
    modified
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Display path of a registry key including the WOW6432Node prefix for the 32-bit view of HKLM.
fn registry_display(root: RegRoot, view: RegView, path: &str) -> String {
    if view == RegView::System32
        && root == RegRoot::Hklm
        && !path.to_lowercase().starts_with("software\\wow6432node")
    {
        return root.full_path(&format!(
            r"SOFTWARE\Wow6432Node\{}",
            path.strip_prefix("SOFTWARE\\").unwrap_or(path)
        ));
    }
    root.full_path(path)
}

/// Whether `path` is the target application's own uninstall entry.
fn is_own_entry(target: &ScanTarget, root: RegRoot, view: RegView, path: &str) -> bool {
    match &target.kind {
        TargetKind::App(app) => {
            app.registry_key.eq_ignore_ascii_case(&root.full_path(path))
                || app
                    .registry_key
                    .eq_ignore_ascii_case(&registry_display(root, view, path))
        }
        TargetKind::AdHoc { .. } => false,
    }
}

/// Evidence from registry value data that references the application's executables.
fn registry_corroboration(identity: &Identity, values: &[(String, String)]) -> Option<Evidence> {
    // A registration that names the same publisher as the target is an independent
    // confirmation of the name match (uninstall entries carry this value).
    if let Some(publisher) = identity.publisher.as_deref().filter(|p| !p.is_empty()) {
        let same_publisher = values.iter().any(|(name, data)| {
            name.eq_ignore_ascii_case("Publisher") && data.trim().eq_ignore_ascii_case(publisher)
        });
        if same_publisher {
            return Some(Evidence {
                signal: Signal::PublisherExact,
                detail: "The entry names the application's publisher".to_string(),
            });
        }
    }
    for (_, data) in values {
        // A value that stores a path inside the installation directory (install or
        // data folders recorded by the application itself).
        if let Some(install) = &identity.install_location_key {
            if winpath::is_within(&winpath::key(data), install) {
                return Some(Evidence {
                    signal: Signal::ExecutableReference,
                    detail: "Value data points into the application's installation directory"
                        .to_string(),
                });
            }
        }
        if let Some(program) = crate::core::uninstall::split_command_line(data).0 {
            let (signal, detail) = matching::executable_signal(identity, &program);
            if matches!(signal, Signal::ExecutableReference | Signal::ExecutableName) {
                return Some(Evidence {
                    signal,
                    detail: format!("Value data references the application: {detail}"),
                });
            }
        }
        let lower = data.to_lowercase();
        if identity.exe_names.iter().any(|exe| lower.contains(exe)) {
            return Some(Evidence {
                signal: Signal::ExecutableName,
                detail: "Value data mentions the application's executable".to_string(),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::application::InstallType;
    use crate::windows::mock::{MemoryRegistry, MemoryServiceController, MemoryTaskController};
    use crate::windows::registry::RegValueData as V;
    use crate::windows::services::{ServiceStartType, ServiceState};

    fn zoom(known: &KnownPaths) -> InstalledApp {
        let mut app = InstalledApp::new(
            "Zoom",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            RegRoot::Hklm,
            RegView::System64,
        );
        app.publisher = Some("Zoom Video Communications".into());
        app.install_location = known.program_files.as_ref().map(|root| root.join("Zoom"));
        app.uninstall_string = app
            .install_location
            .as_ref()
            .map(|p| format!("\"{}\"", p.join("uninstaller.exe").to_string_lossy()));
        app.install_type = InstallType::Win32;
        app
    }

    fn layout() -> (tempfile::TempDir, KnownPaths, Arc<MemoryRegistry>, Scanner) {
        let dir = tempfile::tempdir().unwrap();
        let known = KnownPaths::layout_under(dir.path());
        let registry = Arc::new(MemoryRegistry::new());
        let settings = ScannerSettings {
            scan_temp: true,
            ..ScannerSettings::default()
        };
        let scanner = Scanner::new(
            registry.clone(),
            Arc::new(MemoryServiceController::empty()),
            Arc::new(MemoryTaskController::empty()),
            known.clone(),
            settings,
        );
        (dir, known, registry, scanner)
    }

    fn scanners_with(
        services: Vec<ServiceInfo>,
        tasks: Vec<TaskInfo>,
        known: &KnownPaths,
    ) -> (Arc<MemoryRegistry>, Scanner) {
        let registry = Arc::new(MemoryRegistry::new());
        let scanner = Scanner::new(
            registry.clone(),
            Arc::new(MemoryServiceController::with(services)),
            Arc::new(MemoryTaskController::with(tasks)),
            known.clone(),
            ScannerSettings::default(),
        );
        (registry, scanner)
    }

    fn touch(path: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"x").unwrap();
    }

    #[test]
    fn finds_folders_and_registry_of_the_target() {
        let (_dir, known, registry, scanner) = layout();
        let program_files = known.program_files.as_ref().unwrap();
        std::fs::create_dir_all(program_files.join("Zoom/bin")).unwrap();
        touch(&program_files.join("Zoom/bin/Zoom.exe"));
        std::fs::create_dir_all(known.app_data_roaming.as_ref().unwrap().join("Zoom")).unwrap();
        std::fs::create_dir_all(known.app_data_roaming.as_ref().unwrap().join("Unrelated"))
            .unwrap();
        std::fs::create_dir_all(
            known
                .program_data
                .as_ref()
                .unwrap()
                .join("Zoom Video Communications/Zoom"),
        )
        .unwrap();
        touch(&known.temp_dir.as_ref().unwrap().join("zoom-installer.tmp"));
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
            vec![("version", V::String("5".into()))],
        );
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Zoom Video Communications\Zoom",
            vec![("Install", V::String(r"C:\Program Files\Zoom".into()))],
        );
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            vec![(
                "Zoom",
                V::String(r#""C:\Program Files\Zoom\Zoom.exe" --autostart"#.into()),
            )],
        );
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            MUI_CACHE_KEY,
            vec![
                (
                    "C:\\Program Files\\Zoom\\Zoom.exe.FriendlyAppName",
                    V::String("Zoom".into()),
                ),
                (
                    "C:\\Windows\\notepad.exe.FriendlyAppName",
                    V::String("Notepad".into()),
                ),
            ],
        );
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            &format!(r"{APP_PATHS_KEY}\Zoom.exe"),
            vec![("", V::String(r"C:\Program Files\Zoom\Zoom.exe".into()))],
        );
        let zoom_dir = program_files.join("Zoom");
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Classes\CLSID\{01234567-89AB-CDEF-0123-456789ABCDEF}\InprocServer32",
            vec![(
                "",
                V::String(zoom_dir.join("zoom.dll").to_string_lossy().to_string()),
            )],
        );
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Classes\CLSID\{11111111-89AB-CDEF-0123-456789ABCDEF}\InprocServer32",
            vec![("", V::String(r"C:\Windows\System32\other.dll".into()))],
        );
        registry.seed(
            RegRoot::Hklm,
            RegView::System64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            vec![("DisplayName", V::String("Zoom".into()))],
        );

        let target = ScanTarget::from_app(&zoom(&known));
        let others = vec![InstalledApp::new(
            "Unrelated",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Unrelated",
            RegRoot::Hklm,
            RegView::System64,
        )];
        let report = scanner.scan(&target, &others, &AtomicBool::new(false), &mut |_| {});
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let by_key = |kind: ComponentKind, suffix: &str| {
            report
                .items
                .iter()
                .find(|i| i.kind == kind && winpath::key(&i.location).ends_with(suffix))
                .cloned()
        };
        let install = by_key(ComponentKind::Directory, "program files/zoom").expect("install dir");
        assert!(install.confidence == Confidence::High, "{install:#?}");
        assert!(install
            .evidence
            .iter()
            .any(|e| e.signal == Signal::InstallLocation));
        assert!(install.native_path.is_some());
        assert!(
            report
                .items
                .iter()
                .all(|i| !winpath::key(&i.location).ends_with("zoom/bin")),
            "children of a kept folder are subsumed"
        );
        let roaming = by_key(ComponentKind::Directory, "roaming/zoom").unwrap();
        assert!(roaming.confidence >= Confidence::Medium, "{roaming:#?}");
        let pd = by_key(ComponentKind::Directory, "zoom video communications/zoom").unwrap();
        assert!(
            pd.confidence == Confidence::High,
            "vendor\\product structure is high: {pd:#?}"
        );
        let temp = by_key(ComponentKind::File, "zoom-installer.tmp").unwrap();
        assert!(
            temp.confidence <= Confidence::Medium,
            "temp hits never exceed medium: {temp:#?}"
        );
        assert_eq!(
            report
                .items
                .iter()
                .filter(|i| winpath::key(&i.location).ends_with("zoom-installer.tmp"))
                .count(),
            1,
            "temp is covered by two roots but reported once"
        );
        let reg = by_key(ComponentKind::RegistryKey, "hkcu/software/zoom").unwrap();
        assert!(reg.confidence >= Confidence::Medium, "{reg:#?}");
        let structure =
            by_key(ComponentKind::RegistryKey, "zoom video communications/zoom").unwrap();
        assert!(structure.confidence == Confidence::High);
        let run = by_key(ComponentKind::StartupEntry, "run/zoom").unwrap();
        assert!(run.confidence == Confidence::High, "{run:#?}");
        let mui = by_key(ComponentKind::RegistryValue, "zoom.exe.friendlyappname").unwrap();
        assert!(mui.confidence >= Confidence::Medium, "{mui:#?}");
        let app_path = by_key(ComponentKind::RegistryKey, "app paths/zoom.exe").unwrap();
        assert!(app_path.confidence == Confidence::High);
        let clsid = by_key(
            ComponentKind::RegistryKey,
            "clsid/{01234567-89ab-cdef-0123-456789abcdef}",
        )
        .unwrap();
        assert!(
            clsid.confidence == Confidence::High
                && clsid
                    .evidence
                    .iter()
                    .any(|e| e.signal == Signal::ExecutableReference),
            "{clsid:#?}"
        );
        assert!(
            by_key(
                ComponentKind::RegistryKey,
                "clsid\\{11111111-89ab-cdef-0123-456789abcdef}"
            )
            .is_none(),
            "foreign COM classes are ignored"
        );
        assert!(
            report
                .items
                .iter()
                .all(|i| !i.location.to_lowercase().contains("notepad")
                    && !i.location.contains("Unrelated")),
            "nothing foreign is reported: {:?}",
            report.items.iter().map(|i| &i.location).collect::<Vec<_>>()
        );
        assert!(
            report
                .items
                .iter()
                .all(|i| !winpath::key(&i.location).ends_with("uninstall/zoom")),
            "the target's own uninstall entry is not a leftover"
        );
        assert!(report.stats.roots_scanned >= 5 && report.stats.entries_examined > 5);
        assert!(!report.cancelled && !report.stats.time_budget_exceeded);
        assert_eq!(
            report.stats.high + report.stats.medium + report.stats.low,
            report.items.len()
        );
        assert!(
            report
                .items
                .iter()
                .filter(|i| i.kind == ComponentKind::Directory)
                .all(|i| i.size.is_some()),
            "directories are measured"
        );
    }

    #[test]
    fn services_tasks_and_startup_entries() {
        let (dir, _known, _registry, _scanner) = layout();
        let known = KnownPaths::layout_under(dir.path());
        let zoom_dir = known.program_files.as_ref().unwrap().join("Zoom");
        std::fs::create_dir_all(&zoom_dir).unwrap();
        let service_exe = zoom_dir.join("zoomsvc.exe").to_string_lossy().to_string();
        let task_exe = zoom_dir.join("zoom.exe").to_string_lossy().to_string();
        let services = vec![
            ServiceInfo {
                name: "zoomsvc".into(),
                display_name: "Zoom Service".into(),
                raw_binary_path: None,
                binary_path: Some(service_exe.clone()),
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
        ];
        let tasks = vec![
            TaskInfo {
                name: "Zoom Updater".into(),
                path: r"\Zoom\Zoom Updater".into(),
                enabled: true,
                state: "Ready".into(),
                executable: Some(task_exe.clone()),
                arguments: Some("--update".into()),
                working_directory: None,
                author: None,
                description: None,
            },
            TaskInfo {
                name: "MicrosoftCompatibilityAppraiser".into(),
                path: r"\Microsoft\Windows\Application Experience\MicrosoftCompatibilityAppraiser"
                    .into(),
                enabled: true,
                state: "Ready".into(),
                executable: Some(r"C:\Windows\System32\compattelrunner.exe".into()),
                arguments: None,
                working_directory: None,
                author: None,
                description: None,
            },
        ];
        let (registry, scanner) = scanners_with(services, tasks, &known);
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
            vec![("version", V::String("5".into()))],
        );
        let target = ScanTarget::from_app(&zoom(&known));
        let report = scanner.scan(&target, &[], &AtomicBool::new(false), &mut |_| {});
        let service = report
            .items
            .iter()
            .find(|i| i.kind == ComponentKind::Service)
            .unwrap();
        assert_eq!(service.details.service.as_ref().unwrap().name, "zoomsvc");
        assert!(service.confidence == Confidence::High);
        let task = report
            .items
            .iter()
            .find(|i| i.kind == ComponentKind::ScheduledTask)
            .unwrap();
        assert_eq!(
            task.details.task.as_ref().unwrap().path,
            r"\Zoom\Zoom Updater"
        );
        assert_eq!(
            report.count_kind(ComponentKind::Service),
            1,
            "Windows services are never candidates"
        );
        assert_eq!(report.count_kind(ComponentKind::ScheduledTask), 1);
    }

    #[test]
    fn ambiguity_and_cancellation() {
        let (_dir, known, _registry, scanner) = layout();
        std::fs::create_dir_all(known.app_data_roaming.as_ref().unwrap().join("Zoom")).unwrap();
        let other_entry = InstalledApp::new(
            "Zoom",
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zoom",
            RegRoot::Hkcu,
            RegView::System64,
        );
        let target = ScanTarget::from_app(&zoom(&known));
        let report = scanner.scan(
            &target,
            &[other_entry],
            &AtomicBool::new(false),
            &mut |_| {},
        );
        let roaming = report
            .items
            .iter()
            .find(|i| {
                i.kind == ComponentKind::Directory
                    && winpath::key(&i.location).ends_with("roaming/zoom")
            })
            .unwrap();
        assert!(roaming.ambiguous, "{roaming:#?}");
        assert_eq!(roaming.owner_hint.as_deref(), Some("Zoom"));
        assert!(
            !report
                .recommended()
                .any(|i| winpath::key(&i.location).ends_with("roaming/zoom")),
            "ambiguous items are not recommended"
        );
        let report = scanner.scan(&target, &[], &AtomicBool::new(true), &mut |_| {});
        assert!(report.cancelled && report.items.is_empty());
    }

    #[test]
    fn known_locations_and_adhoc_targets() {
        let (_dir, known, registry, scanner) = layout();
        std::fs::create_dir_all(known.app_data_roaming.as_ref().unwrap().join("Code")).unwrap();
        let mut app = InstalledApp::new(
            "Microsoft Visual Studio Code",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Code",
            RegRoot::Hklm,
            RegView::System64,
        );
        app.publisher = Some("Microsoft Corporation".into());
        app.install_location = Some(PathBuf::from(r"C:\Program Files\Microsoft VS Code"));
        let target = ScanTarget::from_app(&app);
        let report = scanner.scan(&target, &[], &AtomicBool::new(false), &mut |_| {});
        let hit = report
            .items
            .iter()
            .find(|i| winpath::key(&i.location).ends_with("roaming/code"))
            .expect("known location found");
        assert!(
            hit.evidence
                .iter()
                .any(|e| e.signal == Signal::KnownLocation),
            "{hit:#?}"
        );
        assert!(hit.may_contain_user_data, "VS Code user data is flagged");
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
            vec![("version", V::String("5".into()))],
        );
        let adhoc = ScanTarget::adhoc("Zoom", None, None, vec![]);
        let report = scanner.scan(&adhoc, &[], &AtomicBool::new(false), &mut |_| {});
        assert!(
            report
                .items
                .iter()
                .any(|i| i.kind == ComponentKind::RegistryKey
                    && winpath::key(&i.location).ends_with("hkcu/software/zoom")),
            "known-app executables enrich ad-hoc identities"
        );
        let (identity, _) = identity_for_target(&adhoc);
        assert!(identity.exe_names.contains(&"zoom.exe".to_string()));
        assert!(keep(&Match {
            evidence: vec![Evidence {
                signal: Signal::NameWord,
                detail: String::new()
            }],
            score: MIN_SCORE,
            confidence: Confidence::Low
        }));
        assert!(!keep(&Match {
            evidence: vec![Evidence {
                signal: Signal::NameSubstring,
                detail: String::new()
            }],
            score: 6,
            confidence: Confidence::Low
        }));
    }

    #[test]
    fn events_report_phases_and_links_are_skipped() {
        let (dir, known, _registry, scanner) = layout();
        std::fs::create_dir_all(known.program_files.as_ref().unwrap()).unwrap();
        if crate::utils::create_symlink(
            &dir.path().join("elsewhere"),
            &known.program_files.as_ref().unwrap().join("ZoomLink"),
        )
        .is_err()
        {
            eprintln!("symlinks are not permitted on this machine; link test skipped");
            return;
        }
        let target = ScanTarget::from_app(&zoom(&known));
        let mut phases = Vec::new();
        let report = scanner.scan(&target, &[], &AtomicBool::new(false), &mut |event| {
            if let ScanEvent::Phase(phase) = event {
                phases.push(phase);
            }
        });
        assert!(
            phases.contains(&ScanPhase::Filesystem)
                && phases.contains(&ScanPhase::Registry)
                && phases.contains(&ScanPhase::Finalizing)
        );
        assert_eq!(ScanPhase::Services.label(), "Examining services");
        assert!(
            report
                .items
                .iter()
                .all(|i| !i.location.contains("ZoomLink")),
            "links are never candidates"
        );
        assert_eq!(report.stats.skipped_links, 1);
    }

    #[test]
    fn budget_is_respected() {
        let (_dir, known, _registry, _scanner) = layout();
        for index in 0..1_100 {
            std::fs::create_dir_all(
                known
                    .app_data_roaming
                    .as_ref()
                    .unwrap()
                    .join(format!("Folder{index}")),
            )
            .unwrap();
        }
        let settings = ScannerSettings {
            max_entries_per_root: 10,
            ..ScannerSettings::default()
        };
        let scanner = Scanner::new(
            Arc::new(MemoryRegistry::new()),
            Arc::new(MemoryServiceController::empty()),
            Arc::new(MemoryTaskController::empty()),
            known.clone(),
            settings,
        );
        let target = ScanTarget::from_app(&zoom(&known));
        let report = scanner.scan(&target, &[], &AtomicBool::new(false), &mut |_| {});
        assert!(
            report.stats.time_budget_exceeded,
            "entry limit triggers the budget flag"
        );
        assert!(
            report.stats.entries_examined > 10,
            "remaining roots are still examined"
        );
    }
}
