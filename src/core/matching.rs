//! Application identity and evidence-based matching.
//!
//! Leftover detection never relies on the application name alone. Every candidate
//! (file, folder, registry key, service, task, startup entry) is compared against an
//! [`Identity`] built from the application's metadata (name, publisher, installation
//! directory, executable names, MSI product code, extra keywords) and receives a list
//! of [`Evidence`] items with weights. The evidence is then classified into a
//! [`Confidence`]:
//!
//! * **High** - structural proof (the item *is* the installation directory, lies inside
//!   it, carries the MSI product code, is a documented application-specific location)
//!   or at least two independent signals including a strong name match.
//! * **Medium** - one strong signal (exact name) or several weak ones.
//! * **Low** - weak association only (a single word, substring or publisher match).
//!
//! Publisher evidence alone never exceeds Low. Generic product names ("Visual C++
//! Redistributable") are capped at Low because they cannot prove ownership. Ambiguity
//! is handled by the caller ([`crate::core::scanner`]): when another installed
//! application matches a candidate equally well, the candidate is never High.

use crate::models::application::{normalize_name, InstalledApp};
use crate::models::scan_result::{Confidence, Evidence, Signal};
use crate::utils::winpath;

/// Words that carry no ownership information when they come from a publisher name.
const PUBLISHER_STOP_WORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "of",
    "inc",
    "ltd",
    "llc",
    "gmbh",
    "srl",
    "plc",
    "co",
    "corp",
    "corporation",
    "company",
    "limited",
    "sa",
    "ag",
    "bv",
    "pty",
    "spa",
    "sl",
    "oy",
    "oyj",
    "nv",
    "na",
    "lp",
    "llp",
    "se",
    "asa",
    "sca",
    "sasu",
    "doo",
    "ooo",
    "pte",
    "kk",
    "aps",
    "ab",
    "as",
    "cv",
    "sro",
    "technologies",
    "technology",
    "tech",
    "software",
    "systems",
    "solutions",
    "group",
    "holdings",
    "international",
    "services",
    "ventures",
    "labs",
    "studio",
    "studios",
    "communications",
    "enterprises",
    "industries",
    "products",
    "development",
    "digital",
    "media",
    "interactive",
    "gaming",
    "computer",
    "computers",
    "elektronik",
    "electronic",
    "electronics",
];

/// Words that are too common in product names to establish ownership on their own.
const GENERIC_NAME_WORDS: &[&str] = &[
    "app",
    "apps",
    "update",
    "updater",
    "setup",
    "installer",
    "uninstaller",
    "uninstall",
    "client",
    "service",
    "services",
    "runtime",
    "redistributable",
    "redistributables",
    "framework",
    "sdk",
    "tool",
    "tools",
    "toolkit",
    "manager",
    "server",
    "agent",
    "helper",
    "launcher",
    "browser",
    "player",
    "editor",
    "viewer",
    "desktop",
    "light",
    "pro",
    "plus",
    "cloud",
    "sync",
    "driver",
    "drivers",
    "component",
    "components",
    "core",
    "engine",
    "platform",
    "system",
    "systems",
    "visual",
    "studio",
    "code",
    "common",
    "shared",
    "pack",
    "packs",
    "language",
    "net",
    "frameworks",
    "library",
    "libraries",
    "connector",
    "extension",
    "extensions",
    "plugin",
    "plugins",
    "addin",
    "addins",
    "bridge",
    "host",
    "monitor",
    "tray",
    "menu",
    "bar",
    "skin",
    "skins",
    "theme",
    "themes",
    "doc",
    "docs",
    "help",
    "readme",
    "license",
    "config",
    "configuration",
    "settings",
    "data",
    "cache",
    "temp",
    "tmp",
    "log",
    "logs",
    "bin",
    "lib",
    "libs",
    "assets",
    "resources",
    "include",
    "src",
    "source",
    "build",
    "release",
    "debug",
    "test",
    "tests",
    "sample",
    "samples",
    "demo",
    "example",
    "examples",
    "backup",
    "copy",
    "default",
    "standard",
    "professional",
    "enterprise",
    "home",
    "business",
    "premium",
    "ultimate",
    "express",
    "essentials",
    "basic",
    "starter",
    "community",
    "edition",
    "version",
    "ver",
    "web",
    "online",
    "secure",
    "security",
    "privacy",
    "audio",
    "video",
    "image",
    "images",
    "photo",
    "photos",
    "music",
    "files",
    "file",
    "share",
    "transfer",
    "remote",
    "virtual",
    "network",
    "windows",
    "win",
    "win32",
    "win64",
    "pc",
    "microsoft",
    "oracle",
    "java",
    "javascript",
    "python",
    "ruby",
    "module",
    "modules",
    "package",
    "packages",
    "console",
    "terminal",
    "shell",
    "explorer",
    "search",
    "index",
    "indexer",
    "c++",
    "cplusplus",
    "dotnet",
    "directx",
    "build",
    "tools",
];

/// Tokens that describe versions, architectures or editions and are ignored for matching.
const NOISE_TOKENS: &[&str] = &[
    "x64", "x86", "x86_64", "amd64", "arm64", "win64", "win32", "bit", "64", "32", "86", "beta",
    "alpha", "rc", "rtm", "preview", "lite", "trial", "portable", "latest", "new", "old", "v",
    "version", "release",
];

/// Where a candidate was found; influences how much an exact name match is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationKind {
    /// `Program Files` / `Program Files (x86)`: exact-name folders are strong evidence.
    ProgramFiles,
    /// `ProgramData`, `AppData\Roaming`, `AppData\Local`, `AppData\LocalLow`: application data.
    ApplicationData,
    /// Direct children of the user profile (`.vendor` folders).
    UserProfile,
    /// Temp directories: weak evidence only.
    Temp,
    /// Any other location (custom install drive, ...).
    Other,
}

/// Identity of the application that leftovers are searched for.
#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub name: String,
    pub normalized_name: String,
    /// Version/architecture noise removed from the name.
    pub stripped_name: String,
    /// Words of the name that are distinctive enough to establish ownership.
    pub name_words: Vec<String>,
    pub publisher: Option<String>,
    /// Distinctive words of the publisher name.
    pub publisher_words: Vec<String>,
    /// Path key of the installation directory, when known.
    pub install_location_key: Option<String>,
    /// Lower-cased file names of executables belonging to the application.
    pub exe_names: Vec<String>,
    pub product_code: Option<String>,
    /// Extra identifiers (known application locations, ad-hoc keywords).
    pub keywords: Vec<String>,
    /// The name consists only of generic words; such identities can never reach High
    /// confidence through name evidence.
    pub generic: bool,
}

/// Whether `word` is too common to establish ownership by itself.
pub fn is_generic_word(word: &str) -> bool {
    GENERIC_NAME_WORDS.contains(&word)
}

/// Whether `word` carries no ownership information for publisher names.
pub fn is_publisher_stop_word(word: &str) -> bool {
    PUBLISHER_STOP_WORDS.contains(&word)
}

/// Whether the token is a version/architecture/edition marker.
pub fn is_noise_token(word: &str) -> bool {
    NOISE_TOKENS.contains(&word)
        || (word.starts_with(|c: char| c.is_ascii_digit())
            && word
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == '_'))
}

/// Significant words of a text: lower-case, at least three characters, not noise.
pub fn significant_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    for word in normalize_name(text).split(' ') {
        if word.len() >= 3 && !is_noise_token(word) && !words.iter().any(|w| w == word) {
            words.push(word.to_string());
        }
    }
    words
}

/// Words that may establish ownership: significant, non-generic, not publisher boilerplate.
pub fn distinctive_words(text: &str) -> Vec<String> {
    significant_words(text)
        .into_iter()
        .filter(|w| !is_generic_word(w) && !is_publisher_stop_word(w))
        .collect()
}

/// Remove version, architecture and edition noise from a normalized name.
pub fn strip_noise(normalized: &str) -> String {
    normalized
        .split(' ')
        .filter(|w| !w.is_empty() && !is_noise_token(w))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Words of a path component / file name (extension of a file ignored).
pub fn tokens(component: &str) -> Vec<String> {
    let is_file = winpath::extension(component).is_some_and(|ext| {
        [
            "exe", "dll", "lnk", "ini", "json", "xml", "cfg", "dat", "log", "txt", "bat", "cmd",
            "sys",
        ]
        .contains(&ext.as_str())
    });
    let named = winpath::file_name(component);
    let stem = if is_file {
        named.rsplit_once('.').map_or(named, |(stem, _)| stem)
    } else {
        named
    };
    normalize_name(stem)
        .split(' ')
        .map(|t| t.trim_matches(['.', '-', '_']))
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

impl Identity {
    /// Build the identity from an installed application record.
    pub fn from_app(app: &InstalledApp) -> Identity {
        let mut identity = Identity::from_parts(
            &app.name,
            app.publisher.as_deref(),
            app.install_location_string().as_deref(),
            app.msi_product_code
                .clone()
                .or_else(|| app.package_full_name.clone()),
        );
        for command in [
            app.uninstall_string.as_deref(),
            app.quiet_uninstall_string.as_deref(),
        ] {
            let Some(command) = command else { continue };
            let (program, _) = crate::core::uninstall::split_command_line(command);
            if let Some(program) = program.filter(|p| !crate::core::uninstall::is_bare_name(p)) {
                identity.register_executable(winpath::file_name(&program));
            }
        }
        if let Some((icon, _)) = app.icon_reference() {
            identity.register_executable(winpath::file_name(&icon));
        }
        identity
    }

    /// Build an identity for an application that is already gone.
    pub fn adhoc(
        name: &str,
        publisher: Option<&str>,
        install_location: Option<&str>,
        keywords: Vec<String>,
    ) -> Identity {
        let mut identity = Identity::from_parts(name, publisher, install_location, None);
        for keyword in keywords {
            // Keywords are matched as whole words, so compound phrases are split.
            for word in distinctive_words(&keyword) {
                if !identity.keywords.contains(&word) {
                    identity.keywords.push(word);
                }
            }
        }
        for word in identity.name_words.clone() {
            if word.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                identity.register_executable(&format!("{word}.exe"));
            }
        }
        identity
    }

    fn from_parts(
        name: &str,
        publisher: Option<&str>,
        install_location: Option<&str>,
        product_code: Option<String>,
    ) -> Identity {
        let normalized_name = normalize_name(name);
        let name_words = distinctive_words(name);
        Identity {
            name: name.to_string(),
            stripped_name: strip_noise(&normalized_name),
            normalized_name,
            generic: name_words.is_empty(),
            name_words,
            publisher: publisher
                .filter(|p| !p.trim().is_empty())
                .map(str::to_string),
            publisher_words: publisher.map(distinctive_words).unwrap_or_default(),
            install_location_key: install_location
                .filter(|p| !p.trim().is_empty())
                .map(winpath::key),
            exe_names: Vec::new(),
            product_code,
            keywords: Vec::new(),
        }
    }

    fn register_executable(&mut self, file_name: &str) {
        let lower = file_name.to_lowercase();
        if lower.ends_with(".exe") && !self.exe_names.contains(&lower) {
            self.exe_names.push(lower);
        }
    }
}

/// Result of scoring a candidate.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub evidence: Vec<Evidence>,
    pub score: u32,
    pub confidence: Confidence,
}

impl Default for Match {
    fn default() -> Self {
        Match {
            evidence: Vec::new(),
            score: 0,
            confidence: Confidence::Low,
        }
    }
}

impl Match {
    fn push(&mut self, signal: Signal, weight: u32, detail: String) {
        if self.evidence.iter().any(|e| e.signal == signal) {
            return;
        }
        self.evidence.push(Evidence { signal, detail });
        self.score += weight;
    }

    fn merge(&mut self, other: Match, weight_for: impl Fn(Signal) -> u32) {
        for evidence in other.evidence {
            self.push(
                evidence.signal,
                weight_for(evidence.signal),
                evidence.detail,
            );
        }
    }

    fn has(&self, signal: Signal) -> bool {
        self.evidence.iter().any(|e| e.signal == signal)
    }

    fn only_publisher(&self) -> bool {
        !self.evidence.is_empty()
            && self
                .evidence
                .iter()
                .all(|e| matches!(e.signal, Signal::PublisherExact | Signal::PublisherWord))
    }

    /// Classify the accumulated evidence under the given cap.
    fn classify(mut self, cap: Confidence) -> Match {
        self.score = self.score.min(100);
        if self.evidence.is_empty() {
            self.confidence = Confidence::Low;
            return self;
        }
        let structural = [
            Signal::InstallLocation,
            Signal::InsideInstallLocation,
            Signal::ProductCode,
            Signal::KnownLocation,
            Signal::ExecutableReference,
            Signal::ShortcutTarget,
        ]
        .iter()
        .any(|s| self.has(*s));
        let strong_name = [
            Signal::NameExact,
            Signal::NameWords,
            Signal::ExecutableName,
            Signal::ShortcutTarget,
        ]
        .iter()
        .any(|s| self.has(*s));
        let distinct = self.evidence.len();
        self.confidence = if structural
            || (self.score >= 45 && distinct >= 2 && strong_name)
            || (self.score >= 60 && distinct >= 3)
        {
            Confidence::High
        } else if self.score >= 35 || (self.score >= 20 && distinct >= 2) {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        if cap < self.confidence {
            self.confidence = cap;
        }
        self
    }

    pub fn is_match(&self) -> bool {
        !self.evidence.is_empty()
    }
}

const W_INSTALL_LOCATION: u32 = 100;
const W_INSIDE_INSTALL: u32 = 60;
const W_PRODUCT_CODE: u32 = 80;
const W_KNOWN_LOCATION: u32 = 60;
const W_KNOWN_IDENTIFIER: u32 = 30;
const W_EXECUTABLE_REFERENCE: u32 = 55;
const W_NAME_EXACT: u32 = 40;
const W_NAME_WORDS: u32 = 30;
const W_NAME_WORD: u32 = 12;
const W_NAME_SUBSTRING: u32 = 6;
const W_PUBLISHER_EXACT: u32 = 15;
const W_PUBLISHER_WORD: u32 = 6;
const W_STRUCTURE: u32 = 25;
const W_EXE_NAME: u32 = 35;
const W_SHORTCUT: u32 = 50;
const W_CORROBORATION: u32 = 20;

fn weight(signal: Signal) -> u32 {
    match signal {
        Signal::InstallLocation => W_INSTALL_LOCATION,
        Signal::InsideInstallLocation => W_INSIDE_INSTALL,
        Signal::ProductCode => W_PRODUCT_CODE,
        Signal::KnownLocation => W_KNOWN_LOCATION,
        Signal::KnownIdentifier => W_KNOWN_IDENTIFIER,
        Signal::ExecutableReference => W_EXECUTABLE_REFERENCE,
        Signal::NameExact => W_NAME_EXACT,
        Signal::NameWords => W_NAME_WORDS,
        Signal::NameWord => W_NAME_WORD,
        Signal::NameSubstring => W_NAME_SUBSTRING,
        Signal::PublisherExact => W_PUBLISHER_EXACT,
        Signal::PublisherWord => W_PUBLISHER_WORD,
        Signal::RegistryStructure => W_STRUCTURE,
        Signal::ContentCorroboration => W_CORROBORATION,
        Signal::ShortcutTarget => W_SHORTCUT,
        Signal::ExecutableName => W_EXE_NAME,
    }
}

/// Evidence that a path lies inside the installation directory.
fn install_evidence(identity: &Identity, path: &str, m: &mut Match) {
    let Some(install) = &identity.install_location_key else {
        return;
    };
    let key = winpath::key(path);
    if key == *install {
        m.push(
            Signal::InstallLocation,
            W_INSTALL_LOCATION,
            "This is the recorded installation directory".into(),
        );
    } else if winpath::is_within(&key, install) {
        m.push(
            Signal::InsideInstallLocation,
            W_INSIDE_INSTALL,
            "Located inside the installation directory".into(),
        );
    }
}

/// Name evidence for a component; returns whether the name matched (exactly or all words).
fn name_evidence(identity: &Identity, component: &str, m: &mut Match) -> bool {
    let normalized = normalize_name(component.trim_start_matches('.'));
    let stripped = strip_noise(&normalized);
    if normalized == identity.normalized_name || stripped == identity.stripped_name {
        m.push(
            Signal::NameExact,
            W_NAME_EXACT,
            format!("Name matches the application name ({component})"),
        );
        return true;
    }
    let component_tokens = tokens(component.trim_start_matches('.'));
    let present = identity
        .name_words
        .iter()
        .filter(|w| component_tokens.contains(w))
        .count();
    if identity.name_words.len() >= 2 && present == identity.name_words.len() {
        m.push(
            Signal::NameWords,
            W_NAME_WORDS,
            format!("All name words match ({})", identity.name_words.join(", ")),
        );
        return true;
    }
    if let Some(word) = identity
        .name_words
        .iter()
        .find(|w| w.len() >= 4 && component_tokens.contains(w))
    {
        m.push(
            Signal::NameWord,
            W_NAME_WORD,
            format!("Name word \"{word}\""),
        );
    } else if let Some(word) = identity
        .name_words
        .iter()
        .find(|w| w.len() >= 4 && normalized.contains(w.as_str()))
    {
        m.push(
            Signal::NameSubstring,
            W_NAME_SUBSTRING,
            format!("Partial name match (\"{word}\")"),
        );
    }
    false
}

/// Publisher evidence for a path or key component.
pub fn score_publisher(identity: &Identity, component: &str) -> Match {
    let mut m = Match::default();
    let normalized = normalize_name(component);
    if normalized.is_empty() {
        return m;
    }
    if let Some(publisher) = &identity.publisher {
        let publisher_normalized = normalize_name(publisher);
        if !publisher_normalized.is_empty()
            && (normalized == publisher_normalized
                || strip_noise(&normalized) == strip_noise(&publisher_normalized))
        {
            m.push(
                Signal::PublisherExact,
                W_PUBLISHER_EXACT,
                format!("Publisher name ({publisher})"),
            );
            return m;
        }
    }
    // A publisher word that is also a word of the application name is not independent
    // evidence ("Zoom" of "Zoom Video Communications" must not double-count for "Zoom").
    if let Some(word) = identity
        .publisher_words
        .iter()
        .find(|w| tokens(component).contains(w) && !identity.name_words.contains(w))
    {
        m.push(
            Signal::PublisherWord,
            W_PUBLISHER_WORD,
            format!("Publisher word \"{word}\""),
        );
    }
    m
}

fn keyword_evidence(identity: &Identity, text_key: &str, leaf_tokens: &[String], m: &mut Match) {
    for keyword in &identity.keywords {
        if leaf_tokens.contains(keyword)
            || text_key.contains(&format!("/{keyword}"))
            || text_key.ends_with(keyword.as_str())
        {
            m.push(
                Signal::KnownIdentifier,
                W_KNOWN_IDENTIFIER,
                format!("Known identifier \"{keyword}\""),
            );
            return;
        }
    }
}

fn cap_for(identity: &Identity, kind: Option<LocationKind>) -> Confidence {
    let mut cap = if identity.generic {
        Confidence::Low
    } else {
        Confidence::High
    };
    if kind == Some(LocationKind::Temp) {
        cap = Confidence::Medium;
    }
    cap
}

fn finalize(m: Match, cap: Confidence, identity: &Identity) -> Match {
    let mut cap = cap;
    if m.only_publisher() {
        cap = Confidence::Low;
    }
    if m.has(Signal::KnownLocation) && !identity.generic {
        cap = Confidence::High;
    }
    m.classify(cap)
}

/// Score a filesystem path (any separator; compared case-insensitively).
pub fn score_path(
    identity: &Identity,
    path: &str,
    kind: LocationKind,
    relative_depth: usize,
) -> Match {
    let components: Vec<String> = winpath::normalize(path)
        .split('/')
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    let Some(leaf) = components.last().cloned() else {
        return Match::default();
    };
    let parent = (components.len() >= 2).then(|| components[components.len() - 2].clone());
    let mut m = Match::default();
    install_evidence(identity, path, &mut m);
    if let Some(code) = &identity.product_code {
        if winpath::key(path).contains(&code.to_lowercase()) {
            m.push(
                Signal::ProductCode,
                W_PRODUCT_CODE,
                format!("Contains the product code {code}"),
            );
        }
    }
    let name_exact = name_evidence(identity, &leaf, &mut m);
    let root_bonus = match (name_exact, kind) {
        (true, LocationKind::ProgramFiles) if relative_depth <= 1 => {
            Some((20, "Program folder named exactly like the application"))
        }
        (true, LocationKind::ApplicationData) if relative_depth <= 2 => Some((
            10,
            "Application data folder named exactly like the application",
        )),
        (true, LocationKind::UserProfile) if relative_depth == 1 => {
            Some((15, "Per-user folder named exactly like the application"))
        }
        _ => None,
    };
    if let Some((weight, detail)) = root_bonus {
        m.push(Signal::RegistryStructure, weight, detail.to_string());
    }
    if let Some(parent) = &parent {
        let parent_key = winpath::key(parent);
        if let Some(install) = &identity.install_location_key {
            if parent_key == *install {
                m.push(
                    Signal::InsideInstallLocation,
                    W_INSIDE_INSTALL,
                    "Direct child of the installation directory".into(),
                );
            }
        }
        if score_publisher(identity, parent).is_match()
            && name_exact
            && !m.has(Signal::RegistryStructure)
        {
            m.push(
                Signal::RegistryStructure,
                W_STRUCTURE,
                "Vendor folder containing a folder named like the application".into(),
            );
        }
    }
    m.merge(score_publisher(identity, &leaf), weight);
    let leaf_key = winpath::key(&leaf);
    keyword_evidence(identity, &leaf_key, &tokens(&leaf), &mut m);
    finalize(m, cap_for(identity, Some(kind)), identity)
}

/// Score a registry key path (below the root).
pub fn score_registry_key(identity: &Identity, key_path: &str) -> Match {
    let components: Vec<String> = key_path
        .trim_matches('\\')
        .split('\\')
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    let Some(leaf) = components.last().cloned() else {
        return Match::default();
    };
    let parent = (components.len() >= 2).then(|| components[components.len() - 2].clone());
    let mut m = Match::default();
    if let Some(code) = &identity.product_code {
        if leaf.eq_ignore_ascii_case(code) {
            m.push(
                Signal::ProductCode,
                W_PRODUCT_CODE,
                format!("Key named after the product code {code}"),
            );
        }
    }
    if let Some(install) = &identity.install_location_key {
        if components.iter().any(|c| winpath::key(c) == *install) {
            m.push(
                Signal::InsideInstallLocation,
                W_INSIDE_INSTALL,
                "Key named after the installation directory".into(),
            );
        }
    }
    let name_exact = name_evidence(identity, &leaf, &mut m);
    if let Some(parent) = &parent {
        if score_publisher(identity, parent).is_match() && name_exact {
            m.push(
                Signal::RegistryStructure,
                W_STRUCTURE,
                "Registry structure matches publisher and product".into(),
            );
        }
    }
    m.merge(score_publisher(identity, &leaf), weight);
    keyword_evidence(identity, &winpath::key(key_path), &tokens(&leaf), &mut m);
    finalize(m, cap_for(identity, None), identity)
}

/// Score a registry value (Run/RunOnce/MuiCache style entries that reference commands).
pub fn score_registry_value(identity: &Identity, value_name: &str, data: Option<&str>) -> Match {
    let mut m = Match::default();
    name_evidence(identity, value_name, &mut m);
    if let Some(command) = data {
        let (program, _) = crate::core::uninstall::split_command_line(command);
        if let Some(program) = program {
            let (signal, detail) = executable_signal(identity, &program);
            if signal != Signal::NameSubstring {
                m.push(signal, weight(signal), detail);
            } else if let Some(word) = identity.name_words.iter().find(|w| {
                winpath::file_name(&program)
                    .to_lowercase()
                    .contains(w.as_str())
            }) {
                m.push(
                    Signal::NameSubstring,
                    W_NAME_SUBSTRING,
                    format!("Executable name contains \"{word}\""),
                );
            }
        }
    }
    finalize(m, cap_for(identity, None), identity)
}

/// Evidence that an executable path belongs to the application.
pub fn executable_signal(identity: &Identity, program: &str) -> (Signal, String) {
    if let Some(install) = &identity.install_location_key {
        if winpath::is_within(program, install) {
            return (
                Signal::ExecutableReference,
                "Runs the application's executable from its installation directory".to_string(),
            );
        }
    }
    let file = winpath::file_name(program).to_lowercase();
    if identity.exe_names.contains(&file) {
        return (
            Signal::ExecutableName,
            format!("Runs the application's executable ({file})"),
        );
    }
    (Signal::NameSubstring, String::new())
}

/// Score a service, task or startup entry by its executable and display name.
pub fn score_component(
    identity: &Identity,
    executable: Option<&str>,
    display_name: Option<&str>,
) -> Match {
    let mut m = Match::default();
    if let Some(executable) = executable {
        let (signal, detail) = executable_signal(identity, executable);
        if signal != Signal::NameSubstring {
            m.push(signal, weight(signal), detail);
        } else if let Some(word) = identity.name_words.iter().find(|w| {
            w.len() >= 4
                && winpath::file_name(executable)
                    .to_lowercase()
                    .contains(w.as_str())
        }) {
            m.push(
                Signal::NameSubstring,
                W_NAME_SUBSTRING,
                format!("Executable name contains \"{word}\""),
            );
        }
    }
    if let Some(name) = display_name {
        let mut display = Match::default();
        name_evidence(identity, name, &mut display);
        for evidence in display.evidence.into_iter().filter(|e| {
            matches!(
                e.signal,
                Signal::NameExact | Signal::NameWord | Signal::NameSubstring
            )
        }) {
            m.push(
                evidence.signal,
                weight(evidence.signal) / 2,
                format!("Display name: {}", evidence.detail),
            );
        }
    }
    finalize(m, cap_for(identity, None), identity)
}

/// Score a shortcut (`.lnk`) by name, target, arguments and icon location.
pub fn score_shortcut(
    identity: &Identity,
    name: &str,
    target: Option<&str>,
    arguments: Option<&str>,
    icon: Option<&str>,
) -> Match {
    let mut m = Match::default();
    name_evidence(identity, name, &mut m);
    for reference in [target, arguments, icon].into_iter().flatten() {
        if let Some(install) = &identity.install_location_key {
            if winpath::is_within(reference, install) {
                m.push(
                    Signal::ShortcutTarget,
                    W_SHORTCUT,
                    "Points into the installation directory".into(),
                );
            }
        }
        let file = winpath::file_name(reference).to_lowercase();
        if identity.exe_names.contains(&file) {
            m.push(
                Signal::ExecutableName,
                W_EXE_NAME,
                format!("Targets the application executable ({file})"),
            );
        }
    }
    finalize(m, cap_for(identity, None), identity)
}

/// Evidence from the contents of a directory: executables or configuration files that
/// are named after the application corroborate a name match.
pub fn corroborate(identity: &Identity, children: &[String]) -> Option<Evidence> {
    let lowered: Vec<String> = children.iter().map(|c| c.to_lowercase()).collect();
    if let Some(exe) = lowered.iter().find(|c| identity.exe_names.contains(c)) {
        return Some(Evidence {
            signal: Signal::ExecutableName,
            detail: format!("Contains the application's executable ({exe})"),
        });
    }
    let compact = identity.stripped_name.replace(' ', "");
    if compact.len() < 4 {
        return None;
    }
    children.iter().find_map(|child| {
        let lower = child.to_lowercase();
        let is_config = [
            ".json", ".ini", ".xml", ".cfg", ".conf", ".db", ".dat", ".config",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext));
        (is_config && normalize_name(&lower).replace(' ', "").contains(&compact)).then_some(
            Evidence {
                signal: Signal::ContentCorroboration,
                detail: format!(
                    "Contains a configuration file named after the application ({child})"
                ),
            },
        )
    })
}

/// Add a corroboration to a match and re-classify it.
pub fn apply_corroboration(m: Match, evidence: Evidence, identity: &Identity) -> Match {
    let mut m = m;
    m.push(evidence.signal, weight(evidence.signal), evidence.detail);
    finalize(m, cap_for(identity, None), identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(name: &str, publisher: Option<&str>, location: Option<&str>) -> Identity {
        Identity::from_parts(name, publisher, location, None)
    }

    #[test]
    fn words_are_classified() {
        assert!(is_generic_word("runtime") && is_generic_word("studio"));
        assert!(is_publisher_stop_word("ltd") && is_publisher_stop_word("technologies"));
        assert!(is_noise_token("x64") && is_noise_token("2024") && is_noise_token("1.2.3"));
        assert!(!is_noise_token("zoom"));
        assert_eq!(
            distinctive_words("Microsoft Visual C++ 2015-2019 Redistributable (x64)"),
            Vec::<String>::new(),
            "visual/c++ runtime names are generic"
        );
        assert_eq!(distinctive_words("Zoom"), vec!["zoom"]);
        assert_eq!(significant_words("Notepad++ 8.1"), vec!["notepad++"]);
        assert_eq!(strip_noise("zoom 5 0 x64"), "zoom");
        assert_eq!(tokens("zoom-client.exe"), vec!["zoom", "client"]);
        assert_eq!(tokens("Zoom.exe"), vec!["zoom"]);
        assert_eq!(tokens("notepad++"), vec!["notepad++"]);
    }

    #[test]
    fn installation_directory_is_high_confidence() {
        let zoom = identity(
            "Zoom",
            Some("Zoom Video Communications"),
            Some(r"C:\Program Files\Zoom"),
        );
        let inside = score_path(
            &zoom,
            r"C:\Program Files\Zoom\bin\Zoom.exe",
            LocationKind::ProgramFiles,
            2,
        );
        assert_eq!(inside.confidence, Confidence::High);
        assert!(inside
            .evidence
            .iter()
            .any(|e| e.signal == Signal::InsideInstallLocation));
        let exact = score_path(
            &zoom,
            r"c:\program files\zoom",
            LocationKind::ProgramFiles,
            1,
        );
        assert!(exact
            .evidence
            .iter()
            .any(|e| e.signal == Signal::InstallLocation));
        assert_eq!(exact.score, 100);
        let sibling = score_path(
            &zoom,
            r"C:\Program Files\ZoomTools",
            LocationKind::ProgramFiles,
            1,
        );
        assert!(sibling.confidence <= Confidence::Medium);
    }

    #[test]
    fn exact_name_in_app_data_with_second_signal_is_high() {
        let zoom = identity("Zoom", Some("Zoom Video Communications"), None);
        let roaming = score_path(
            &zoom,
            r"C:\Users\u\AppData\Roaming\Zoom",
            LocationKind::ApplicationData,
            1,
        );
        assert_eq!(
            roaming.confidence,
            Confidence::High,
            "exact name + application data root bonus"
        );
        assert!(roaming
            .evidence
            .iter()
            .any(|e| e.signal == Signal::NameExact));
        let program_files = score_path(
            &zoom,
            r"C:\Program Files\Zoom",
            LocationKind::ProgramFiles,
            1,
        );
        assert_eq!(program_files.confidence, Confidence::High);
        assert_eq!(
            program_files
                .evidence
                .iter()
                .map(|e| e.signal)
                .collect::<Vec<_>>(),
            vec![Signal::NameExact, Signal::RegistryStructure],
            "a publisher word that is also a name word is not independent evidence"
        );
    }

    #[test]
    fn single_weak_signals_stay_low() {
        let zoom = identity("Zoom", Some("Zoom Video Communications"), None);
        let vendor = identity("Zoom", Some("Video Communications Inc"), None);
        let publisher_only = score_path(
            &vendor,
            r"C:\Program Files\Video Communications",
            LocationKind::ProgramFiles,
            1,
        );
        assert_eq!(
            publisher_only.confidence,
            Confidence::Low,
            "publisher alone never exceeds Low"
        );
        let substring = score_path(
            &zoom,
            r"C:\Program Files\Zoomify Tools",
            LocationKind::ProgramFiles,
            1,
        );
        assert_eq!(substring.confidence, Confidence::Low);
        let unrelated = score_path(
            &zoom,
            r"C:\Program Files\7-Zip",
            LocationKind::ProgramFiles,
            1,
        );
        assert!(!unrelated.is_match());
    }

    #[test]
    fn exact_name_alone_is_medium_in_neutral_places() {
        let app = identity("Obsidian", None, None);
        let other = score_path(&app, r"D:\Tools\Obsidian", LocationKind::Other, 1);
        assert_eq!(other.confidence, Confidence::Medium);
        let temp = score_path(
            &app,
            r"C:\Users\u\AppData\Local\Temp\Obsidian",
            LocationKind::Temp,
            1,
        );
        assert_eq!(
            temp.confidence,
            Confidence::Medium,
            "temp entries are capped at Medium"
        );
        let deeper = score_path(
            &app,
            r"C:\Users\u\AppData\Roaming\Obsidian\plugins",
            LocationKind::ApplicationData,
            2,
        );
        assert!(deeper.confidence <= Confidence::Medium);
    }

    #[test]
    fn vendor_structure_reaches_high() {
        let adobe = identity("Acrobat Reader DC", Some("Adobe"), None);
        let key = score_registry_key(&adobe, r"SOFTWARE\Adobe\Acrobat Reader DC");
        assert!(key
            .evidence
            .iter()
            .any(|e| e.signal == Signal::RegistryStructure));
        assert_eq!(key.confidence, Confidence::High);
        let vendor_only = score_registry_key(&adobe, r"SOFTWARE\Adobe");
        assert_eq!(vendor_only.confidence, Confidence::Low);
        let product_only = score_registry_key(&adobe, r"SOFTWARE\Acrobat Reader DC");
        assert_eq!(product_only.confidence, Confidence::Medium);
    }

    #[test]
    fn generic_identities_are_capped() {
        let runtime = identity(
            "Microsoft Visual C++ 2015-2019 Redistributable (x64)",
            Some("Microsoft Corporation"),
            None,
        );
        assert!(runtime.generic);
        let key = score_registry_key(
            &runtime,
            r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64",
        );
        assert!(key.confidence <= Confidence::Low);
        let path = score_path(
            &runtime,
            r"C:\Program Files\Microsoft Visual Studio",
            LocationKind::ProgramFiles,
            1,
        );
        assert!(path.confidence <= Confidence::Low);
    }

    #[test]
    fn product_codes_and_executable_references() {
        let code = "{01234567-89AB-CDEF-0123-456789ABCDEF}";
        let msi = Identity {
            product_code: Some(code.to_string()),
            ..identity(
                "Acme Tool",
                Some("Acme Ltd"),
                Some(r"C:\Program Files\Acme Tool"),
            )
        };
        let key = score_registry_key(
            &msi,
            &format!(r"SOFTWARE\Classes\Installer\Products\{code}"),
        );
        assert!(key.evidence.iter().any(|e| e.signal == Signal::ProductCode));
        assert_eq!(key.confidence, Confidence::High);
        let service = score_component(
            &msi,
            Some(r"C:\Program Files\Acme Tool\acme_svc.exe"),
            Some("Acme Service"),
        );
        assert_eq!(service.confidence, Confidence::High);
        let unknown_exe = score_component(
            &msi,
            Some(r"C:\Windows\System32\svchost.exe"),
            Some("Windows Service"),
        );
        assert!(!unknown_exe.is_match());
    }

    #[test]
    fn startup_and_shortcuts() {
        let zoom = identity(
            "Zoom",
            Some("Zoom Video Communications"),
            Some(r"C:\Program Files\Zoom"),
        );
        let run = score_registry_value(
            &zoom,
            "Zoom",
            Some(r"C:\Program Files\Zoom\Zoom.exe --autostart"),
        );
        assert_eq!(run.confidence, Confidence::High);
        let unrelated =
            score_registry_value(&zoom, "Something Else", Some(r"C:\Windows\notepad.exe"));
        assert!(!unrelated.is_match());
        let shortcut = score_shortcut(
            &zoom,
            "Zoom",
            Some(r"C:\Program Files\Zoom\Zoom.exe"),
            None,
            None,
        );
        assert_eq!(shortcut.confidence, Confidence::High);
        let dot_folder = score_path(&zoom, r"C:\Users\u\.zoom", LocationKind::UserProfile, 1);
        assert_eq!(dot_folder.confidence, Confidence::High);
    }

    #[test]
    fn corroboration_uses_executables_and_config_files() {
        let mut zoom = identity("Zoom", Some("Zoom Video Communications"), None);
        zoom.exe_names = vec!["zoom.exe".into()];
        assert!(corroborate(&zoom, &["zoom.exe".to_string()]).is_some());
        let obsidian = identity("Obsidian", None, None);
        assert!(corroborate(&obsidian, &["obsidian.json".to_string()]).is_some());
        assert!(corroborate(&obsidian, &["config.json".to_string()]).is_none());
        let alone = score_path(
            &obsidian,
            r"C:\Users\u\AppData\Roaming\Obsidian",
            LocationKind::ApplicationData,
            1,
        );
        let corroborated = apply_corroboration(
            alone.clone(),
            Evidence {
                signal: Signal::ContentCorroboration,
                detail: "x".into(),
            },
            &obsidian,
        );
        assert_eq!(corroborated.confidence, Confidence::High);
        assert!(alone.score < corroborated.score);
    }

    #[test]
    fn identity_from_app_collects_executables() {
        use crate::windows::registry::{RegRoot, RegView};
        let mut app = InstalledApp::new(
            "Acme Tool",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Acme Tool",
            RegRoot::Hklm,
            RegView::System64,
        );
        app.publisher = Some("Acme Ltd".into());
        app.uninstall_string = Some(r#""C:\Program Files\Acme Tool\uninstall.exe" /S"#.into());
        app.display_icon = Some(r"C:\Program Files\Acme Tool\acme.exe,0".into());
        app.install_location = Some(std::path::PathBuf::from(r"C:\Program Files\Acme Tool"));
        let identity = Identity::from_app(&app);
        assert_eq!(identity.exe_names, vec!["uninstall.exe", "acme.exe"]);
        assert_eq!(identity.publisher_words, vec!["acme"]);
        assert_eq!(identity.name_words, vec!["acme"]);
        let adhoc = Identity::adhoc("Obsidian", None, None, vec!["obsidian.md".into()]);
        assert!(adhoc.exe_names.contains(&"obsidian.exe".to_string()));
        assert_eq!(
            adhoc.keywords,
            vec!["obsidian"],
            "short words are not keywords"
        );
    }
}
